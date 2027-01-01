package service

import (
    "encoding/json"
    "errors"
    "os"
    "path/filepath"
    "regexp"
    "slices"
    "sync"
    "time"

    "github.com/mhsanaei/3x-ui/v3/internal/database/model"
    "github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
    "github.com/mhsanaei/3x-ui/v3/internal/xray"
)

const iranProAutoDir = "/etc/iranpro-auto-peer"
const iranProAutoPrefix = "iranpro-auto-"
var iranProAutoID = regexp.MustCompile("^p[a-f0-9]{16}$")
var iranProAutoOnce sync.Once

type iranProAutoRoute struct {
    ID string `json:"id"`
    InboundID int `json:"inbound_id"`
    InboundTag string `json:"inbound_tag"`
    InboundPort int `json:"inbound_port"`
    RelayPort int `json:"relay_port"`
    UDP bool `json:"udp,omitempty"`
}

func IranProAutoInboundEligible(i *model.Inbound) bool {
    if i == nil || !i.Enable || i.NodeID != nil || i.Port <= 0 || i.Tag == "" || i.Tag == "api" { return false }
    switch string(i.Protocol) {
    case "vless","vmess","trojan","shadowsocks","mixed","http": return true
    }
    return false
}

func readIranProAutoRoutes(dir string) ([]iranProAutoRoute,error) {
    rows:=[]iranProAutoRoute{}
    entries,err:=os.ReadDir(dir)
    if os.IsNotExist(err) { return rows,nil }
    if err!=nil { return nil,err }
    for _,e:=range entries {
        if !e.IsDir() || !iranProAutoID.MatchString(e.Name()) { continue }
        data,err:=os.ReadFile(filepath.Join(dir,e.Name(),"route.json"))
        if os.IsNotExist(err) { continue }
        if err!=nil { return nil,err }
        var r iranProAutoRoute
        if len(data)>4096 || json.Unmarshal(data,&r)!=nil || r.ID!=e.Name() || r.InboundID<=0 || r.InboundTag=="" || r.InboundPort<1 || r.InboundPort>65535 || r.RelayPort<27800 || r.RelayPort>=28000 {
            return nil,errors.New("invalid IranPro managed route")
        }
        rows=append(rows,r)
    }
    if len(rows)>10 { return nil,errors.New("too many IranPro managed routes") }
    return rows,nil
}

// Only generated runtime config is changed. No client, inbound, template,
// existing rule or subscription rows are written. A missing/stopped relay
// yields a closed connection, never a freedom outbound.
func injectIranProAutoRoutes(cfg *xray.Config, inbounds []*model.Inbound, requested []iranProAutoRoute) error {
    if len(requested)==0 { return nil }
    var out []json.RawMessage
    if err:=json.Unmarshal(cfg.OutboundConfigs,&out);err!=nil { return err }
    tags:=map[string]bool{}
    for _,o:=range out { var v struct { Tag string `json:"tag"` }; if json.Unmarshal(o,&v)!=nil { return errors.New("invalid outbound") }; tags[v.Tag]=true }
    var router map[string]json.RawMessage
    if err:=json.Unmarshal(cfg.RouterConfig,&router);err!=nil { return err }
    if router==nil { router=map[string]json.RawMessage{} }
    var rules []json.RawMessage
    if raw:=router["rules"];len(raw)>0 { if err:=json.Unmarshal(raw,&rules);err!=nil{return err} }
    selected:=map[string]bool{}
    prefix:=[]json.RawMessage{}
    for _,r:=range requested {
        // Bind to the existing database ID, tag and port, not just a port
        // which may have been assigned to someone else after deletion.
        if !slices.ContainsFunc(inbounds,func(i *model.Inbound)bool{
            return IranProAutoInboundEligible(i)&&i.Id==r.InboundID&&i.Tag==r.InboundTag&&i.Port==r.InboundPort
        }) { continue }
        count:=0
        for _,i:=range cfg.InboundConfigs { if i.Tag==r.InboundTag {count++} }
        if count==0 { continue }
        if count!=1 || selected[r.InboundTag] { return errors.New("ambiguous IranPro inbound") }
        selected[r.InboundTag]=true
        tag:=iranProAutoPrefix+r.ID
        if tags[tag]||tags[tag+"-deny"] {return errors.New("IranPro outbound tag collision")}
        tags[tag]=true;tags[tag+"-deny"]=true
        o,_:=json.Marshal(map[string]any{"tag":tag,"protocol":"socks","settings":map[string]any{"address":"127.0.0.1","port":r.RelayPort}})
        deny,_:=json.Marshal(map[string]any{"tag":tag+"-deny","protocol":"blackhole"})
        out=append(out,o,deny)
        // TCP and independently verified UDP via the native lane; all other traffic from this
        // inbound explicitly denied. Other inbound rules retain their exact order.
        network:="tcp";if r.UDP {network="tcp,udp"}
        for _,rule:=range []map[string]any{
            {"type":"field","inboundTag":[]string{r.InboundTag},"network":network,"outboundTag":tag},
            {"type":"field","inboundTag":[]string{r.InboundTag},"outboundTag":tag+"-deny"},
        } { b,_:=json.Marshal(rule);prefix=append(prefix,b) }
    }
    if len(prefix)==0{return nil}
    encoded,err:=json.Marshal(append(prefix,rules...));if err!=nil{return err};router["rules"]=encoded
    b,err:=json.Marshal(router);if err!=nil{return err};o,err:=json.Marshal(out);if err!=nil{return err}
    cfg.RouterConfig=json_util.RawMessage(b);cfg.OutboundConfigs=json_util.RawMessage(o)
    return nil
}

func applyIranProAutoRoutes(cfg *xray.Config,inbounds []*model.Inbound) error {
    r,err:=readIranProAutoRoutes(iranProAutoDir);if err!=nil{return err}
    return injectIranProAutoRoutes(cfg,inbounds,r)
}

// Report only whether the installed running core has the exact tagged rule.
func IranProAutoApplied(id string) bool {
    if !iranProAutoID.MatchString(id){return false}
    p:=currentXrayProcess()
    if p==nil || !p.IsRunning(){return false}
    cfg:=p.GetConfig()
    if cfg==nil{return false}
    var r struct { Rules []struct { OutboundTag string `json:"outboundTag"` } `json:"rules"` }
    if json.Unmarshal(cfg.RouterConfig,&r)!=nil{return false}
    return slices.ContainsFunc(r.Rules,func(rule struct{OutboundTag string `json:"outboundTag"`})bool{return rule.OutboundTag==iranProAutoPrefix+id})
}

// The service watches desired, root-owned route overlays, not transient ping
// measurements. A selected native lane or UDP capability change reloads Xray.
func StartIranProAutoReconciler() {
    iranProAutoOnce.Do(func(){go func(){
        tick:=time.NewTicker(10*time.Second);defer tick.Stop()
        var previous string
        var s XrayService
        for range tick.C {
            rows,err:=readIranProAutoRoutes(iranProAutoDir);if err!=nil{continue}
            raw,_:=json.Marshal(rows);desired:=string(raw)
            if desired==previous{continue}
            if previous==""&&len(rows)==0{previous=desired;continue}
            if !s.IsXrayRunning(){continue}
            if s.RestartXray(false)==nil {previous=desired}
        }
    }()})
}
