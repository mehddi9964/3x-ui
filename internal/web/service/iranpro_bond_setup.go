package service

import (
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "strconv"
 "strings"
 "sync"
 "time"

 "github.com/mhsanaei/3x-ui/v3/internal/database"
 "github.com/mhsanaei/3x-ui/v3/internal/database/model"
 "github.com/mhsanaei/3x-ui/v3/internal/iranpro/bondsetup"
 "github.com/mhsanaei/3x-ui/v3/internal/xray"
 "github.com/mhsanaei/3x-ui/v3/internal/util/outboundcompat"
 "gorm.io/gorm"
)

var iranProBondSetupMu sync.Mutex
const bondTemplateKey = "xrayTemplateConfig"

// IranProAutoBond adds a self-contained native template group, not normal customer inbounds.
// All existing database client rows and template entries are preserved. No forced restart.
func IranProAutoBond(host string) ([]bondsetup.Link,error) {
 iranProBondSetupMu.Lock()
 defer iranProBondSetupMu.Unlock()
 h,e:=bondsetup.Host(host);if e!=nil{return nil,e}
 db:=database.GetDB()
 if db==nil{return nil,errors.New("Database unavailable")}
 var rows []model.Setting
 if e=db.Where("key = ?",bondTemplateKey).Limit(2).Find(&rows).Error;e!=nil||len(rows)>1{return nil,errors.New("Cannot read unique Xray template")}
 ss:=&XraySettingService{}
 old,e:=ss.GetXrayConfigTemplate();if e!=nil{return nil,errors.New("Cannot read Xray template")}
 if len(rows)==1 {old=rows[0].Value}
 xs:=&XrayService{}
 if bondsetup.HasReserved(old) {
  links,e:=bondsetup.Existing(old,h);if e!=nil{return nil,e}
  if !xs.IsXrayRunning()||!bondSocketsReady(links){return nil,errors.New("Existing bonding configuration is not listening; check Xray status; no changes made")}
  return links,nil
 }
 if !xs.IsXrayRunning(){return nil,errors.New("Start the existing Xray normally before setup; nothing changed")}
 live,e:=xs.GetRedactedXrayConfig();if e!=nil||live==nil{return nil,errors.New("Cannot inspect all Xray entries; nothing changed")}
 liveRaw,e:=json.Marshal(live);if e!=nil||bondsetup.HasReserved(string(liveRaw)){return nil,errors.New("Existing bonding tags found; nothing changed")}
 reserved:=map[int]bool{}
 for _,in:=range live.InboundConfigs{reserved[in.Port]=true}
 var entries []model.Inbound
 if e=db.Find(&entries).Error;e!=nil{return nil,errors.New("Cannot inspect existing inbounds")}
 for _,in:=range entries{
  reserved[in.Port]=true
  if bondsetup.HasReserved(strconv.Quote(in.Tag))||bondsetup.HasReserved(in.Settings){return nil,errors.New("Existing bonding tag found in managed inbound")}
 }
 var listeners []net.Listener
 defer func(){for _,l:=range listeners{_ = l.Close()}}()
 hold:=func(port int,addr string)bool{
  if reserved[port]{return false}
  l,e:=net.Listen("tcp4",net.JoinHostPort(addr,strconv.Itoa(port)));if e!=nil{return false}
  listeners=append(listeners,l);return true
 }
 for _,p:=range []int{19547,19548,19549}{
  if !hold(p,"127.0.0.1"){return nil,fmt.Errorf("Internal port %d already in use; no changes made",p)}
 }
 var selected [2]int
 n:=0
 for _,p:=range bondsetup.Ports{
  if hold(p,"0.0.0.0"){selected[n]=p;n++;if n==2{break}}
 }
 if n!=2{return nil,errors.New("Two free Cloudflare HTTP ports required; no changes made")}
 candidate,links,e:=bondsetup.Build(old,h,selected);if e!=nil{return nil,e}
 if e=validateIranProBondCandidate(ss,candidate);e!=nil{return nil,e}
 // Apply only an additive candidate built from the same DB revision. Never overwrite another editor's changes.
 var rowID int
 e=db.Transaction(func(tx *gorm.DB)error{
  var current []model.Setting
  if e:=tx.Where("key = ?",bondTemplateKey).Limit(2).Find(&current).Error;e!=nil{return e}
  if len(current)!=len(rows){return errors.New("Xray template changed")}
  if len(rows)==0{
   row:=model.Setting{Key:bondTemplateKey,Value:candidate}
   if e:=tx.Create(&row).Error;e!=nil{return e};rowID=row.Id;return nil
  }
  if current[0].Id!=rows[0].Id||current[0].Value!=old{return errors.New("Xray template changed")}
  rowID=rows[0].Id
  upd:=tx.Model(&model.Setting{}).Where("id = ? AND value = ?",rowID,old).Update("value",candidate)
  if upd.Error!=nil{return upd.Error};if upd.RowsAffected!=1{return errors.New("Xray template changed")};return nil
 })
 if e!=nil{return nil,errors.New("Xray template changed or could not be saved; retry")}
 InvalidateSettingKey(bondTemplateKey);noteXraySettingChange(bondTemplateKey)
 for _,l:=range listeners{_ = l.Close()}
 listeners=nil
 rollback:=func()error{
  var res *gorm.DB
  q:=db.Where("id = ? AND value = ?",rowID,candidate)
  if len(rows)==0{res=q.Delete(&model.Setting{})}else{res=q.Model(&model.Setting{}).Update("value",old)}
  if res.Error!=nil||res.RowsAffected!=1{return errors.New("Automatic rollback blocked by a concurrent change; inspect Xray settings")}
  InvalidateSettingKey(bondTemplateKey);noteXraySettingChange(bondTemplateKey)
  if xs.IsXrayRunning(){if e:=xs.RestartXray(false);e!=nil{return errors.New("Template restored; Xray reconciliation needs checking")}}
  return errors.New("New listeners did not become ready; previous template restored")
 }
 // Existing lifecycle uses preflight and hot-apply where supported, otherwise its ordinary safe restart path.
 if e=xs.RestartXray(false);e!=nil{return nil,rollback()}
 for i:=0;i<20;i++{if xs.IsXrayRunning()&&bondSocketsReady(links){return links,nil};time.Sleep(250*time.Millisecond)}
 return nil,rollback()
}

func bondSocketsReady(links []bondsetup.Link)bool{
 if len(links)!=2{return false}
 for _,p:=range []int{links[0].Port,links[1].Port,19547,19548}{
  conn,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",strconv.Itoa(p)),500*time.Millisecond)
  if e!=nil{return false};_ = conn.Close()
 }
 return true
}

 // Validate the same compatibility-normalized representation as the native settings UI.
 // Do not rewrite any existing settings in storage. Only the additive candidate is committed.
 func validateIranProBondCandidate(ss *XraySettingService,candidate string)error{
  normalized,_:=outboundcompat.UpgradeTemplate(candidate,outboundcompat.Upgrade)
  var parsed xray.Config
  if e:=json.Unmarshal([]byte(normalized),&parsed);e!=nil{return errors.New("Xray template JSON rejected; no changes made")}
  if e:=xray.ValidateRouting(parsed.RouterConfig);e!=nil{return errors.New("Xray routing validation failed; no changes made")}
  if e:=ss.CheckXrayConfig(normalized);e!=nil{
   // Only fixed, non-secret tag names may be returned. Core errors may include credentials.
   for _,tag:=range []string{"iranpro-bond-portal-0","iranpro-bond-portal-1","bond-socks-0","bond-socks-1","bond-deny","iranpro-native-bond"}{
    if strings.Contains(e.Error(),tag){return fmt.Errorf("Xray rejected bonding component %s; no changes made",tag)}
   }
   return errors.New("Existing Xray template or bonding configuration rejected; no changes made")
  }
  return nil
 }
