package bondsetup

import (
 "crypto/ecdh"
 "crypto/rand"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "net/url"
 "regexp"
 "strconv"
 "strings"
)

var hostRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var uuidRE = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var Ports = []int{80,8080,2082,8880,2052,2086,2095}
var localPorts = []int{19547,19548}
var tags = []string{"iranpro-bond-portal-0","iranpro-bond-portal-1","iranpro-bond-lane-0","iranpro-bond-lane-1","bond-socks-0","bond-socks-1","bond-deny","iranpro-native-bond"}
type Obj = map[string]any
type Link struct {
 Port int `json:"port"`
 URL string `json:"url"`
}
func Host(raw string) (string,error) {
 h:=strings.ToLower(strings.TrimSpace(raw))
 if len(h)>253 || net.ParseIP(h)!=nil || !hostRE.MatchString(h) { return "",errors.New("Enter a DNS hostname without https, ports or paths") }
 return h,nil
}
func HasReserved(raw string) bool {
 for _,t:=range tags { if strings.Contains(raw,`"`+t+`"`) { return true } }
 return false
}
func IsPort(p int) bool { for _,n:=range Ports {if n==p{return true}};return false }
func decode(raw string)(Obj,error) {
 var c Obj
 d:=json.NewDecoder(strings.NewReader(raw));d.UseNumber()
 if d.Decode(&c)!=nil || c==nil {return nil,errors.New("Invalid Xray template")}
 return c,nil
}
func arr(c Obj,k string)([]any,error) {
 if c[k]==nil{return []any{},nil}
 a,ok:=c[k].([]any); if !ok{return nil,errors.New("Invalid Xray template array")};return a,nil
}
func makeLink(h string,p int,id,path,enc string) Link {
 v:=url.Values{"type":{"ws"},"security":{"none"},"encryption":{enc},"host":{h},"path":{path}}
 return Link{Port:p,URL:"vless://"+id+"@"+net.JoinHostPort(h,strconv.Itoa(p))+"?"+v.Encode()+"#IranPro-Bond-"+strconv.Itoa(p)}
}
func keyPair()(string,string,error) {
 p,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{return "","",e}
 return "mlkem768x25519plus.native.600s."+base64.RawURLEncoding.EncodeToString(p.Bytes()),"mlkem768x25519plus.native.1rtt."+base64.RawURLEncoding.EncodeToString(p.PublicKey().Bytes()),nil
}
func publicKey(dec string)(string,error) {
 const prefix="mlkem768x25519plus.native.600s."
 if !strings.HasPrefix(dec,prefix){return "",errors.New("Existing key not owned by automatic setup")}
 raw,e:=base64.RawURLEncoding.DecodeString(strings.TrimPrefix(dec,prefix));if e!=nil{return "",e}
 p,e:=ecdh.X25519().NewPrivateKey(raw);if e!=nil{return "",e}
 return "mlkem768x25519plus.native.1rtt."+base64.RawURLEncoding.EncodeToString(p.PublicKey().Bytes()),nil
}
func makeID()(string,error){
 var b [16]byte
 if _,e:=rand.Read(b[:]);e!=nil{return "",e}
 b[6]=(b[6]&15)|64;b[8]=(b[8]&63)|128
 return fmt.Sprintf("%x-%x-%x-%x-%x",b[:4],b[4:6],b[6:8],b[8:10],b[10:]),nil
}
func Build(old,host string,ports [2]int)(string,[]Link,error){
 h,e:=Host(host);if e!=nil{return "",nil,e}
 if !IsPort(ports[0])||!IsPort(ports[1])||ports[0]==ports[1]||HasReserved(old){return "",nil,errors.New("Port or bonding tag conflict")}
 c,e:=decode(old);if e!=nil{return "",nil,e}
 in,e:=arr(c,"inbounds");if e!=nil{return "",nil,e}
 out,e:=arr(c,"outbounds");if e!=nil||len(out)==0{return "",nil,errors.New("Existing default outbound required")}
 routing,ok:=c["routing"].(Obj);if !ok{return "",nil,errors.New("Existing routing required")}
 rules,e:=arr(routing,"rules");if e!=nil{return "",nil,e}
 var links []Link
 var added []any
 for i,p:=range ports {
  id,e:=makeID();if e!=nil{return "",nil,e}
  dec,enc,e:=keyPair();if e!=nil{return "",nil,e}
  path:=[]string{"/bond-a","/bond-b"}[i]
  lane:=fmt.Sprintf("iranpro-bond-lane-%d",i)
  socks:=fmt.Sprintf("bond-socks-%d",i)
  in=append(in,Obj{"tag":fmt.Sprintf("iranpro-bond-portal-%d",i),"listen":"0.0.0.0","port":p,"protocol":"vless","settings":Obj{"clients":[]any{Obj{"id":id,"email":fmt.Sprintf("iranpro-bond-lane-%d@internal.invalid",i),"reverse":Obj{"tag":lane}}},"decryption":dec},"streamSettings":Obj{"network":"ws","security":"none","wsSettings":Obj{"path":path,"host":h}}},Obj{"tag":socks,"listen":"127.0.0.1","port":localPorts[i],"protocol":"socks","settings":Obj{"auth":"noauth","udp":false}})
  added=append(added,Obj{"type":"field","inboundTag":[]string{socks},"domain":[]string{"full:iranpro-bond.internal"},"network":"tcp","port":"443","outboundTag":lane},Obj{"type":"field","inboundTag":[]string{socks},"outboundTag":"bond-deny"})
  links=append(links,makeLink(h,p,id,path,enc))
 }
 out=append(out,Obj{"tag":"bond-deny","protocol":"blackhole"},Obj{"tag":"iranpro-native-bond","protocol":"socks","settings":Obj{"servers":[]any{Obj{"address":"127.0.0.1","port":19549}}}})
 c["inbounds"]=in;c["outbounds"]=out;routing["rules"]=append(added,rules...)
 raw,e:=json.Marshal(c);return string(raw),links,e
}
// Existing only recovers links for the auto-owned portal entries. Never migrates or overwrites partial setups.
func Existing(raw,host string)([]Link,error){
 h,e:=Host(host);if e!=nil{return nil,e}
 c,e:=decode(raw);if e!=nil{return nil,e}
 in,e:=arr(c,"inbounds");if e!=nil{return nil,e}
 var links []Link
 for i:=0;i<2;i++{
  var entry Obj
  for _,v:=range in {o,_:=v.(Obj);if o["tag"]==fmt.Sprintf("iranpro-bond-portal-%d",i){if entry!=nil{return nil,errors.New("Duplicate bonding portal")};entry=o}}
  s,_:=entry["settings"].(Obj);stream,_:=entry["streamSettings"].(Obj);ws,_:=stream["wsSettings"].(Obj);clients,_:=s["clients"].([]any)
  num,_:=entry["port"].(json.Number); p,_:=num.Int64();path,_:=ws["path"].(string);dec,_:=s["decryption"].(string)
  if entry["protocol"]!="vless"||stream["network"]!="ws"||stream["security"]!="none"||ws["host"]!=h||path!=[]string{"/bond-a","/bond-b"}[i]||len(clients)!=1||!IsPort(int(p)) {return nil,errors.New("Existing or partial bonding configuration; not overwritten")}
  cl,_:=clients[0].(Obj);id,_:=cl["id"].(string);rev,_:=cl["reverse"].(Obj)
  if !uuidRE.MatchString(id)||rev["tag"]!=fmt.Sprintf("iranpro-bond-lane-%d",i){return nil,errors.New("Existing client differs; not overwritten")}
  enc,e:=publicKey(dec);if e!=nil{return nil,errors.New("Existing key differs; not overwritten")}
  links=append(links,makeLink(h,int(p),id,path,enc))
 }
 if links[0].Port==links[1].Port{return nil,errors.New("Existing ports conflict")}
 // Check all required tags exist; this is a read-only recovery, never a repair.
 for _,tag:=range tags{if !strings.Contains(raw,`"`+tag+`"`){return nil,errors.New("Partial bonding configuration")}}
 return links,nil
}
