package bondsetup

import (
 "encoding/json"
 "net/url"
 "reflect"
 "strings"
 "testing"
)
const base = `{"inbounds":[{"tag":"old-in","port":9999}],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["old-in"],"outboundTag":"direct"}]},"custom":{"large":9007199254740993}}`
func TestAutoBondPreservesExistingAndRecoversLinks(t *testing.T){
 c,links,e:=Build(base,"Bond.Example.com",[2]int{80,8080});if e!=nil{t.Fatal(e)}
 if len(links)!=2{t.Fatal("missing links")}
 old,_:=decode(base);next,_:=decode(c)
 origIn,_:=arr(old,"inbounds");newIn,_:=arr(next,"inbounds")
 origOut,_:=arr(old,"outbounds");newOut,_:=arr(next,"outbounds")
 origRules,_:=arr(old["routing"].(Obj),"rules");newRules,_:=arr(next["routing"].(Obj),"rules")
 if len(newIn)!=5||len(newOut)!=3||len(newRules)!=5||!reflect.DeepEqual(origIn,newIn[:1])||!reflect.DeepEqual(origOut,newOut[:1])||!reflect.DeepEqual(origRules,newRules[4:])||!reflect.DeepEqual(old["custom"],next["custom"]){t.Fatal("existing configuration changed")}
 socksOut:=newOut[len(newOut)-1].(Obj)["settings"].(Obj)
 if socksOut["address"]!="127.0.0.1"||socksOut["port"]!=json.Number("19549")||socksOut["servers"]!=nil{t.Fatal("non-native SOCKS outbound")}
 for i,l:=range links{
  u,e:=url.Parse(l.URL);if e!=nil||u.Hostname()!="bond.example.com"||u.Query().Get("security")!="none"||u.Query().Get("type")!="ws"||!strings.HasPrefix(u.Query().Get("encryption"),"mlkem768x25519plus.native.1rtt."){t.Fatal("invalid link")}
  portal:=newIn[1+i*2].(Obj);socks:=newIn[2+i*2].(Obj)
  if portal["protocol"]!="vless"||socks["listen"]!="127.0.0.1"||socks["settings"].(Obj)["udp"]!=false{t.Fatal("insecure listener")}
 }
 a,_:=url.Parse(links[0].URL);b,_:=url.Parse(links[1].URL)
 if a.User.Username()==b.User.Username()||a.Query().Get("encryption")==b.Query().Get("encryption"){t.Fatal("shared credentials")}
 got,e:=Existing(c,"bond.example.com");if e!=nil||!reflect.DeepEqual(links,got){t.Fatal("recovery failed")}
 if _,_,e=Build(c,"bond.example.com",[2]int{80,8080});e==nil{t.Fatal("existing config overwritten")}
 if _,e=Existing(c,"other.example.com");e==nil{t.Fatal("domain changed")}
 if !json.Valid([]byte(c)){t.Fatal("invalid JSON")}
}
func TestAutoBondRejectsInvalidInputs(t *testing.T){
 for _,h:=range []string{"","https://bond.example.com","127.0.0.1","bond.example.com:80","evil/path","-invalid.test"}{
  if _,_,e:=Build(base,h,[2]int{80,8080});e==nil{t.Error("accepted invalid hostname")}
 }
 for _,p:=range [][2]int{{80,80},{443,8080},{19547,80}}{
  if _,_,e:=Build(base,"bond.example.com",p);e==nil{t.Error("accepted invalid ports")}
 }
 if _,_,e:=Build(strings.Replace(base,"old-in","bond-socks-0",1),"bond.example.com",[2]int{80,8080});e==nil{t.Fatal("reserved tag overwritten")}
}
