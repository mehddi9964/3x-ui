package controller

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"net"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type legacyAction struct {
	Action string `json:"action"`
	ID string `json:"id"`
	Fields map[string]json.RawMessage `json:"fields"`
}

type legacyOperation struct {
	Method string
	Suffix string
	Allowed string
	OwnerOnly bool
	Credentials bool
}

func legacyResolve(action legacyAction) (legacyOperation,error) {
	uid:=action.ID
	userFields:="name comment usage_limit_GB package_days enable mode owner_uuid reset_days reset_usage"
	adminFields:="name comment max_users max_active_users max_online_users max_total_usage_GB usage_mode parent_uuid can_add_admin"
	var v legacyOperation
	switch action.Action {
	case "user.create":
		v=legacyOperation{"POST","users/",userFields,false,false}
	case "user.edit":
		v=legacyOperation{"PATCH","users/"+uid+"/",userFields,false,false}
	case "user.delete":
		v=legacyOperation{"DELETE","users/"+uid+"/","",false,false}
	case "admin.create":
		v=legacyOperation{"POST","admins/",adminFields,false,true}
	case "admin.edit":
		v=legacyOperation{"PATCH","admins/"+uid+"/",adminFields,false,false}
	case "admin.delete":
		v=legacyOperation{"DELETE","admins/"+uid+"/","",false,false}
	case "psiphon.create":
		v=legacyOperation{"POST","outbounds/","region",true,false}
	case "psiphon.toggle":
		v=legacyOperation{"PATCH","outbounds/"+uid+"/","enabled",true,false}
	case "psiphon.delete":
		v=legacyOperation{"DELETE","outbounds/"+uid+"/","",true,false}
	case "admin.password":
		v=legacyOperation{"POST","admins/"+uid+"/reset-password/","",false,true}
	default:
		return v,errors.New("unknown action")
	}
	if strings.HasSuffix(action.Action,".create") {
		if uid!="" {return v,errors.New("unexpected ID")}
	} else if strings.HasPrefix(action.Action,"psiphon.") {
		if !legacyNumericID.MatchString(uid) {return v,errors.New("invalid outbound ID")}
	} else if !legacyKeyPattern.MatchString(uid) {
		return v,errors.New("invalid ID")
	}
	for name:=range action.Fields {
		allowed:=false
		for _,field:=range strings.Fields(v.Allowed) {if name==field {allowed=true;break}}
		if !allowed {return v,errors.New("unsupported field")}
		raw:=action.Fields[name]
		switch name {
		case "enable","enabled","reset_days","reset_usage","can_add_admin":
			if string(raw)!="true" && string(raw)!="false" {return v,errors.New("invalid boolean")}
		case "usage_limit_GB","package_days","max_users","max_active_users","max_online_users","max_total_usage_GB":
			var n float64
			if string(raw)=="null" || json.Unmarshal(raw,&n)!=nil || math.IsNaN(n) || math.IsInf(n,0) || n<0 {return v,errors.New("invalid number")}
			if name!="usage_limit_GB" && name!="max_total_usage_GB" && n!=math.Trunc(n) {return v,errors.New("integer required")}
		default:
			var str string
			if string(raw)=="null" || json.Unmarshal(raw,&str)!=nil || len(str)>2048 {return v,errors.New("invalid text")}
			if (name=="owner_uuid" || name=="parent_uuid") && str!="" && !legacyKeyPattern.MatchString(str) {return v,errors.New("invalid owner")}
		}
	}
	return v,nil
}

func legacyNewClient() *http.Client {
	return &http.Client{Timeout: 15*time.Second, Transport:&http.Transport{DisableKeepAlives:true},
		CheckRedirect:func(_ *http.Request,_ []*http.Request) error {return http.ErrUseLastResponse}}
}

func legacyIdentity(ctx context.Context,client *http.Client,base,key string)(legacyAccount,error) {
	var account legacyAccount
	if !legacyKeyPattern.MatchString(key) {return account,errors.New("invalid key")}
	if err:=legacyRead(ctx,client,base+"admins/me/",key,&account);err!=nil {return account,err}
	if account.UUID!=key || (account.Mode!="super_admin" && account.Mode!="admin" && account.Mode!="agent") {return account,errors.New("identity mismatch")}
	return account,nil
}

func legacyDoAction(ctx context.Context,client *http.Client,base,key string,action legacyAction)(map[string]string,error) {
	op,err:=legacyResolve(action)
	if err!=nil{return nil,err}
	account,err:=legacyIdentity(ctx,client,base,key)
	if err!=nil{return nil,err}
	if op.OwnerOnly && account.Mode!="super_admin"{return nil,errors.New("owner required")}
	if strings.HasPrefix(action.Action,"admin.") && action.ID==key {return nil,errors.New("self management denied")}
	fields:=action.Fields
	if fields==nil {fields=map[string]json.RawMessage{}}
	if (action.Action=="psiphon.toggle" || action.Action=="psiphon.delete") {
		if err:=legacyCheckPsiphonMutation(ctx,client,base,key,action);err!=nil{return nil,err}
	}
	if action.Action=="psiphon.create" {
		var region string
		if json.Unmarshal(fields["region"],&region)!=nil || !strings.Contains(" AT AU BE BG CA CH CZ DE DK EE ES FI FR GB HR HU IE IN IT JP LV NL NO PL PT RO RS SE SG SK US "," "+region+" ") || len(region)!=2 {return nil,errors.New("invalid Psiphon region")}
		config,_:=json.Marshal(map[string]string{"type":"psiphon","egress_region":region,"data_directory":"data/psiphon-"+strings.ToLower(region)})
		fields=map[string]json.RawMessage{}
		for k,v:=range map[string]any{"name":"Psiphon "+region,"mode":"core_outbound","enabled":false,"config":string(config)}{fields[k],_=json.Marshal(v)}
	}
	raw,err:=json.Marshal(fields)
	if err!=nil{return nil,err}
	req,err:=http.NewRequestWithContext(ctx,op.Method,base+op.Suffix,bytes.NewReader(raw))
	if err!=nil{return nil,err}
	req.Header.Set("Hiddify-API-Key",key)
	req.Header.Set("Accept","application/json")
	req.Header.Set("Content-Type","application/json")
	resp,err:=client.Do(req)
	if err!=nil{return nil,err}
	defer resp.Body.Close()
	if resp.StatusCode<200 || resp.StatusCode>=300{return nil,errors.New("legacy operation rejected")}
	const limit=2*1024*1024
	b,err:=io.ReadAll(io.LimitReader(resp.Body,limit+1))
	if err!=nil || len(b)>limit{return nil,errors.New("legacy result unavailable")}
	var result map[string]json.RawMessage
	if err=json.Unmarshal(b,&result);err!=nil{return nil,err}
	out:=map[string]string{}
	if op.Credentials {
		// Expose the password only as a result of an explicit create/reset.
		var password string
		if err=json.Unmarshal(result["password"],&password);err!=nil || password=="" {return nil,errors.New("credential response unavailable")}
		out["password"]=password
		var uuid string
		if json.Unmarshal(result["uuid"],&uuid)==nil && legacyKeyPattern.MatchString(uuid) {out["uuid"]=uuid}
	}
	return out,nil
}

func (a *XUIController) iranproLegacyManage(c *gin.Context) {
	c.Header("Cache-Control","no-store")
	c.Header("X-Content-Type-Options","nosniff")
	path:=os.Getenv("IRANPRO_LEGACY_ADMIN_PATH")
	key:=c.GetHeader("X-IranPro-Admin-Key")
	if !legacyPathPattern.MatchString(path) || !legacyKeyPattern.MatchString(key) {
		c.JSON(400,gin.H{"success":false,"msg":"Legacy access not configured"});return
	}
	c.Request.Body=http.MaxBytesReader(c.Writer,c.Request.Body,32768)
	var action legacyAction
	dec:=json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	if err:=dec.Decode(&action);err!=nil || dec.Decode(new(any))!=io.EOF {
		c.JSON(400,gin.H{"success":false,"msg":"Invalid request"});return
	}
	ctx,cancel:=context.WithTimeout(c.Request.Context(),30*time.Second)
	defer cancel()
	result,err:=legacyDoAction(ctx,legacyNewClient(),"http://127.0.0.1:9000/"+path+"/api/v2/admin/",key,action)
	if err!=nil {
		// A timeout may happen after a committed action: never retry a write.
		c.JSON(400,gin.H{"success":false,"msg":"Operation rejected or result unknown; refresh before retrying"});return
	}
	c.JSON(200,gin.H{"success":true,"obj":result})
}

type legacyAdmin struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	Mode string `json:"mode"`
	Parent string `json:"parent_name"`
	CanEdit bool `json:"can_edit"`
	CanDelete bool `json:"can_delete"`
	Limits map[string]json.RawMessage `json:"limits"`
}
type legacyAdminList struct {
	Me string `json:"me_uuid"`
	Admins []legacyAdmin `json:"admins"`
	CanCreate bool `json:"can_create"`
}
func (a *XUIController) iranproLegacyAdmins(c *gin.Context) {
	c.Header("Cache-Control","no-store")
	path:=os.Getenv("IRANPRO_LEGACY_ADMIN_PATH")
	key:=c.GetHeader("X-IranPro-Admin-Key")
	if !legacyPathPattern.MatchString(path) || !legacyKeyPattern.MatchString(key) {
		c.JSON(400,gin.H{"success":false});return
	}
	base:="http://127.0.0.1:9000/"+path+"/api/v2/admin/"
	client:=legacyNewClient()
	ctx,cancel:=context.WithTimeout(c.Request.Context(),30*time.Second)
	defer cancel()
	if _,err:=legacyIdentity(ctx,client,base,key);err!=nil {c.JSON(403,gin.H{"success":false});return}
	var page legacyAdminList
	if err:=legacyRead(ctx,client,base+"admins/",key,&page);err!=nil || page.Me!=key || page.Admins==nil {c.JSON(502,gin.H{"success":false});return}
	c.JSON(200,gin.H{"success":true,"obj":page})
}

type legacyBonding struct {
 TCPReady bool `json:"bonding_tcp_ready"`
 Metered bool `json:"metering_required"`
 WSSVerified bool `json:"public_wss_verified"`
 AppVerified bool `json:"app_pair_verified"`
 DenialVerified bool `json:"unauthenticated_denial_verified"`
 ProbeMS *int64 `json:"probe_ms"`
 PrivateWSSVerified bool `json:"private_wss_verified"`
 PrivateWSSConfigured bool `json:"private_wss_configured"`
}
type legacyServiceData struct {
 Bonding *legacyBonding `json:"bonding"`
 Outbounds []legacyServiceOutbound `json:"outbounds"`
}
type legacyServiceOutbound struct {
 ID int `json:"id"`
 Name string `json:"name"`
 Mode string `json:"mode"`
 Enabled bool `json:"enabled"`
 Default bool `json:"is_default"`
 Builtin bool `json:"is_builtin"`
 Region string `json:"region,omitempty"`
 // Config may contain credentials; custom unmarshalling inspects only provider and region.
}
func (o *legacyServiceOutbound) UnmarshalJSON(b []byte) error {
 type plain legacyServiceOutbound
 var p struct {
  plain
  Config string `json:"config"`
 }
 if err:=json.Unmarshal(b,&p);err!=nil{return err}
 *o=legacyServiceOutbound(p.plain)
 o.Region=""
 if o.Mode=="core_outbound" {
  var cfg struct { Type string `json:"type"`; Region string `json:"egress_region"` }
  if json.Unmarshal([]byte(p.Config),&cfg)==nil && cfg.Type=="psiphon" && len(cfg.Region)==2 {
   o.Region=cfg.Region
  }
 }
 return nil
}
func legacyCheckPsiphonMutation(ctx context.Context,client *http.Client,base,key string,action legacyAction) error {
 var page legacyServiceData
 if err:=legacyRead(ctx,client,base+"outbounds/",key,&page);err!=nil{return err}
 for _,out:=range page.Outbounds {
  if strconv.Itoa(out.ID)!=action.ID {continue}
  if out.Region=="" || out.Builtin || out.Default {return errors.New("not an editable non-default regional Psiphon")}
  if action.Action=="psiphon.delete" && out.Enabled {return errors.New("disable before deleting")}
  if action.Action=="psiphon.toggle" {
   var enabled bool
   if len(action.Fields)!=1 || json.Unmarshal(action.Fields["enabled"],&enabled)!=nil || enabled==out.Enabled {return errors.New("invalid or unchanged state")}
  }
  return nil
 }
 return errors.New("outbound not found")
}
func (a *XUIController) iranproLegacyServices(c *gin.Context) {
 c.Header("Cache-Control","no-store")
 path:=os.Getenv("IRANPRO_LEGACY_ADMIN_PATH")
 key:=c.GetHeader("X-IranPro-Admin-Key")
 if !legacyPathPattern.MatchString(path) || !legacyKeyPattern.MatchString(key) {c.JSON(400,gin.H{"success":false});return}
 origin:="http://127.0.0.1:9000/"+path+"/"
 ctx,cancel:=context.WithTimeout(c.Request.Context(),30*time.Second)
 defer cancel()
 client:=legacyNewClient()
 account,err:=legacyIdentity(ctx,client,origin+"api/v2/admin/",key)
 if err!=nil || account.Mode!="super_admin"{c.JSON(403,gin.H{"success":false});return}
 var p legacyServiceData
 if err:=legacyRead(ctx,client,origin+"api/v2/admin/outbounds/",key,&p);err!=nil {c.JSON(502,gin.H{"success":false});return}
 var b legacyBonding
 if err:=legacyRead(ctx,client,origin+"admin/iranpro-status/",key,&b);err==nil{
  // Health-only is not an authenticated end-to-end traffic test. Independently
  // check that the loopback origin rejects an unmetered WebSocket handshake.
  b.DenialVerified,b.ProbeMS=legacyBondingDenial(ctx,client,"http://127.0.0.1:18443/iranpro-bonding/v2")
  domain:=os.Getenv("IRANPRO_BONDING_DOMAIN")
  b.PrivateWSSConfigured=legacyBondingDomain.MatchString(domain)
  if b.PrivateWSSConfigured && b.Metered && b.DenialVerified {
   b.PrivateWSSVerified=legacyPrivateBondingCheck(ctx,domain)
  }
  p.Bonding=&b
 }
 c.JSON(200,gin.H{"success":true,"obj":p})
}
var legacyNumericID=regexp.MustCompile("^[1-9][0-9]{0,8}$")
func (a *XUIController) iranproLegacyProbe(c *gin.Context) {
 c.Header("Cache-Control","no-store")
 path:=os.Getenv("IRANPRO_LEGACY_ADMIN_PATH")
 key:=c.GetHeader("X-IranPro-Admin-Key")
 id:=c.Param("id")
 if !legacyPathPattern.MatchString(path) || !legacyKeyPattern.MatchString(key) || !legacyNumericID.MatchString(id) {c.JSON(400,gin.H{"success":false});return}
 base:="http://127.0.0.1:9000/"+path+"/api/v2/admin/"
 ctx,cancel:=context.WithTimeout(c.Request.Context(),30*time.Second)
 defer cancel()
 client:=legacyNewClient()
 account,err:=legacyIdentity(ctx,client,base,key)
 if err!=nil || account.Mode!="super_admin" {c.JSON(403,gin.H{"success":false});return}
 req,err:=http.NewRequestWithContext(ctx,"POST",base+"outbounds/"+id+"/probe/",strings.NewReader("{\"speed\":false}"))
 if err!=nil {c.JSON(502,gin.H{"success":false});return}
 req.Header.Set("Hiddify-API-Key",key)
 req.Header.Set("Content-Type","application/json")
 req.Header.Set("Accept","application/json")
 client.Timeout=25*time.Second
 resp,err:=client.Do(req)
 if err!=nil {c.JSON(502,gin.H{"success":false});return}
 defer resp.Body.Close()
 var p struct {
  Status string `json:"status"`
  Latency *float64 `json:"latency_ms"`
  Country *string `json:"country"`
 }
 if resp.StatusCode!=200 || json.NewDecoder(io.LimitReader(resp.Body,65536)).Decode(&p)!=nil {c.JSON(502,gin.H{"success":false});return}
 c.JSON(200,gin.H{"success":true,"obj":p})
}

func legacyBondingDenial(ctx context.Context,client *http.Client,endpoint string)(bool,*int64) {
 ctx,cancel:=context.WithTimeout(ctx,3*time.Second)
 defer cancel()
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,endpoint,nil)
 if err!=nil{return false,nil}
 req.Header.Set("Connection","Upgrade")
 req.Header.Set("Upgrade","websocket")
 req.Header.Set("Sec-WebSocket-Version","13")
 req.Header.Set("Sec-WebSocket-Key","dGhlIHNhbXBsZSBub25jZQ==")
 start:=time.Now()
 resp,err:=client.Do(req)
 if err!=nil{return false,nil}
 defer resp.Body.Close()
 elapsed:=time.Since(start).Milliseconds()
 return resp.StatusCode==http.StatusForbidden,&elapsed
}

var legacyBondingDomain=regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]{1,251}[A-Za-z0-9]$")

func legacyPrivateBondingCheck(ctx context.Context,domain string) bool {
 if !legacyBondingDomain.MatchString(domain) {return false}
 // Never dial a caller-controlled remote host. The private Hiddify listener
 // is fixed; the certificate and Host header still use the configured domain.
 transport:=&http.Transport{
  DisableKeepAlives:true,
  TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12,ServerName:domain},
  DialContext:func(ctx context.Context,network,addr string)(net.Conn,error){
   return (&net.Dialer{Timeout:3*time.Second}).DialContext(ctx,"tcp","127.0.0.1:18444")
  },
 }
 defer transport.CloseIdleConnections()
 client:=&http.Client{Transport:transport,Timeout:5*time.Second,
  CheckRedirect:func(_ *http.Request,_ []*http.Request)error{return http.ErrUseLastResponse}}
 return legacyBondingUpgrade(ctx,client,"https://"+domain+"/iranpro-bonding/v2")
}
func legacyBondingUpgrade(ctx context.Context,client *http.Client,endpoint string)bool{
 ctx,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 var nonce [16]byte
 if _,err:=rand.Read(nonce[:]);err!=nil{return false}
 key:=base64.StdEncoding.EncodeToString(nonce[:])
 expected:=sha1.Sum([]byte(key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,endpoint,nil)
 if err!=nil{return false}
 req.Header.Set("Connection","Upgrade")
 req.Header.Set("Upgrade","websocket")
 req.Header.Set("Sec-WebSocket-Version","13")
 req.Header.Set("Sec-WebSocket-Key",key)
 resp,err:=client.Do(req)
 if err!=nil{return false}
 defer resp.Body.Close()
 hasUpgrade:=false
 for _,value:=range strings.Split(resp.Header.Get("Connection"),","){
  if strings.EqualFold(strings.TrimSpace(value),"upgrade"){hasUpgrade=true}
 }
 return resp.StatusCode==http.StatusSwitchingProtocols && hasUpgrade &&
  strings.EqualFold(resp.Header.Get("Upgrade"),"websocket") &&
  resp.Header.Get("Sec-WebSocket-Accept")==base64.StdEncoding.EncodeToString(expected[:])
}
