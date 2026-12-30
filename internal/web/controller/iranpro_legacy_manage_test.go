package controller

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIranProLegacyManageNoUUIDChange(t *testing.T) {
	id:="b7872011-6398-4b89-a8fa-5a25ed9def45"
	a:=legacyAction{Action:"user.edit",ID:id,Fields:map[string]json.RawMessage{"uuid":json.RawMessage(`"new"`)}}
	if _,err:=legacyResolve(a);err==nil{t.Fatal("UUID change accepted")}
	a=legacyAction{Action:"user.edit",ID:"../admins/me"}
	if _,err:=legacyResolve(a);err==nil{t.Fatal("path traversal accepted")}
}
func TestIranProLegacyManageDelegatesScope(t *testing.T) {
	key:="b7872011-6398-4b89-a8fa-5a25ed9def45"
	target:="96daf40c-90d2-48dd-8db6-fa5d90b83fb7"
	writes:=0
	s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.Header.Get("Hiddify-API-Key")!=key{t.Error("wrong credential");w.WriteHeader(403);return}
		w.Header().Set("Content-Type","application/json")
		if r.URL.Path=="/admins/me/"{fmt.Fprintf(w,`{"uuid":%q,"mode":"agent"}`,key);return}
		if r.Method!="PATCH" || r.URL.Path!="/users/"+target+"/"{t.Error("wrong operation")}
		writes++
		w.WriteHeader(404)
	}))
	defer s.Close()
	_,err:=legacyDoAction(context.Background(),s.Client(),s.URL+"/",key,legacyAction{Action:"user.edit",ID:target,Fields:map[string]json.RawMessage{"name":json.RawMessage(`"test"`)}})
	if err==nil || writes!=1{t.Fatal("upstream scope denial not enforced")}
}

func TestIranProLegacyManageRejectsUnsafeFields(t *testing.T) {
	id:="b7872011-6398-4b89-a8fa-5a25ed9def45"
	for _,fields:=range []map[string]json.RawMessage{
		{"enable":json.RawMessage(`"false"`)},
		{"usage_limit_GB":json.RawMessage(`-1`)},
		{"package_days":json.RawMessage(`1.5`)},
		{"owner_uuid":json.RawMessage(`"not-a-uuid"`)},
	} {
		if _,err:=legacyResolve(legacyAction{Action:"user.edit",ID:id,Fields:fields});err==nil{t.Fatal("unsafe field accepted")}
	}
}

func TestIranProPsiphonMutationScope(t *testing.T) {
 key:="b7872011-6398-4b89-a8fa-5a25ed9def45"
 for _,tc:=range []struct{name,mode,row string; wantWrite bool}{
  {"agent","agent",`{"id":7,"mode":"core_outbound","config":"{\"type\":\"psiphon\",\"egress_region\":\"DE\"}"}`,false},
  {"direct","super_admin",`{"id":7,"mode":"direct","region":"DE"}`,false},
  {"default","super_admin",`{"id":7,"mode":"core_outbound","is_default":true,"config":"{\"type\":\"psiphon\",\"egress_region\":\"DE\"}"}`,false},
  {"regional","super_admin",`{"id":7,"mode":"core_outbound","config":"{\"type\":\"psiphon\",\"egress_region\":\"DE\"}"}`,true},
 }{
  t.Run(tc.name,func(t *testing.T){
   writes:=0
   s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    w.Header().Set("Content-Type","application/json")
    if r.URL.Path=="/admins/me/"{fmt.Fprintf(w,`{"uuid":%q,"mode":%q}`,key,tc.mode);return}
    if r.URL.Path=="/outbounds/"{fmt.Fprintf(w,`{"outbounds":[%s]}`,tc.row);return}
    if r.URL.Path!="/outbounds/7/"||r.Method!="PATCH"{t.Error("wrong mutation")}
    writes++;fmt.Fprint(w,`{"restart_mode":"apply_config"}`)
   }))
   defer s.Close()
   _,err:=legacyDoAction(context.Background(),s.Client(),s.URL+"/",key,legacyAction{Action:"psiphon.toggle",ID:"7",Fields:map[string]json.RawMessage{"enabled":json.RawMessage("true")}})
   if (err==nil)!=tc.wantWrite || (writes==1)!=tc.wantWrite{t.Fatal("unexpected write",writes,err)}
  })
 }
}

func TestIranProBondingDenialProbe(t *testing.T) {
 for _,status:=range []int{403,200,401,404}{
  s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if r.Header.Get("Upgrade")!="websocket" || r.Header.Get("X-IranPro-Metered")!="" {t.Error("not an unmetered WS probe")}
   w.WriteHeader(status)
  }))
  ok,elapsed:=legacyBondingDenial(context.Background(),s.Client(),s.URL)
  s.Close()
  if ok!=(status==403)||elapsed==nil{t.Fatal("incorrect probe status",status)}
 }
}

func TestIranProPrivateBondingUpgrade(t *testing.T) {
 for _,valid:=range []bool{false,true}{
  s:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   digest:=sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key")+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
   accept:=base64.StdEncoding.EncodeToString(digest[:])
   if !valid{accept="wrong"}
   w.Header().Set("Connection","Upgrade")
   w.Header().Set("Upgrade","websocket")
   w.Header().Set("Sec-WebSocket-Accept",accept)
   w.WriteHeader(101)
  }))
  ok:=legacyBondingUpgrade(context.Background(),s.Client(),s.URL)
  s.Close()
  if ok!=valid{t.Fatal("invalid handshake result",valid)}
 }
}

func TestIranProPsiphonToggleBoolean(t *testing.T) {
 for _,input:=range []string{"true","false","null",`"true"`,"1"}{
  _,err:=legacyResolve(legacyAction{Action:"psiphon.toggle",ID:"7",Fields:map[string]json.RawMessage{"enabled":json.RawMessage(input)}})
  if (err==nil)!=(input=="true"||input=="false"){t.Fatal("incorrect boolean validation",input)}
 }
}
