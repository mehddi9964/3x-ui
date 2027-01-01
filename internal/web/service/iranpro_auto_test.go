package service

import (
    "encoding/json"
    "testing"
    "github.com/mhsanaei/3x-ui/v3/internal/database/model"
    "github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
    "github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestIranProAutoRouteIsolation(t *testing.T) {
    i:=&model.Inbound{Id:1,Tag:"in-443",Port:443,Enable:true,Protocol:model.VLESS}
    j:=&model.Inbound{Id:2,Tag:"in-444",Port:444,Enable:true,Protocol:model.VLESS}
    cfg:=&xray.Config{InboundConfigs:[]xray.InboundConfig{{Tag:i.Tag},{Tag:j.Tag}},OutboundConfigs:json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"}]`),RouterConfig:json_util.RawMessage(`{"domainStrategy":"AsIs","rules":[{"inboundTag":["in-444"],"outboundTag":"direct"}]}`)}
    r:=iranProAutoRoute{ID:"p0000000000000001",InboundID:1,InboundTag:i.Tag,InboundPort:i.Port,RelayPort:27800}
    if err:=injectIranProAutoRoutes(cfg,[]*model.Inbound{i,j},[]iranProAutoRoute{r});err!=nil{t.Fatal(err)}
    var got struct{Rules []struct{InboundTag []string `json:"inboundTag"`; OutboundTag string `json:"outboundTag"`; Network string `json:"network"`} `json:"rules"`}
    if err:=json.Unmarshal(cfg.RouterConfig,&got);err!=nil{t.Fatal(err)}
    if len(got.Rules)!=3||got.Rules[0].InboundTag[0]!=i.Tag||got.Rules[1].OutboundTag!=iranProAutoPrefix+r.ID+"-deny"||got.Rules[2].InboundTag[0]!=j.Tag||got.Rules[2].OutboundTag!="direct"{t.Fatal("unexpected route change")}
    if got.Rules[0].Network!="tcp"{t.Fatal("unverified UDP enabled")}
    clone:=&xray.Config{InboundConfigs:cfg.InboundConfigs,OutboundConfigs:json_util.RawMessage(`[{"tag":"direct","protocol":"freedom"}]`),RouterConfig:json_util.RawMessage(`{"rules":[]}`)}
    r.UDP=true;r.RelayPort=27801
    if err:=injectIranProAutoRoutes(clone,[]*model.Inbound{i,j},[]iranProAutoRoute{r});err!=nil{t.Fatal(err)}
    if err:=json.Unmarshal(clone.RouterConfig,&got);err!=nil||got.Rules[0].Network!="tcp,udp"||got.Rules[1].OutboundTag!=iranProAutoPrefix+r.ID+"-deny"{t.Fatal("verified UDP route missing")}
    if err:=xray.ValidateRouting(json.RawMessage(cfg.RouterConfig));err!=nil{t.Fatal(err)}
    // An old binding cannot attach to a different database identity.
    r.InboundID=99;before:=string(cfg.RouterConfig)
    if err:=injectIranProAutoRoutes(cfg,[]*model.Inbound{i,j},[]iranProAutoRoute{r});err!=nil||string(cfg.RouterConfig)!=before{t.Fatal("stale selection altered config")}
}
