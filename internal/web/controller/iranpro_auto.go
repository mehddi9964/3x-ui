package controller

import (
    "bytes"
    "context"
    "encoding/json"
    "errors"
    "io"
    "net/http"
    "net/url"
    "strings"
    "os/exec"
    "strconv"
    "time"

    "github.com/gin-gonic/gin"
    "github.com/mhsanaei/3x-ui/v3/internal/web/service"
    "github.com/mhsanaei/3x-ui/v3/internal/web/session"
)

const iranProAutoHelper = "/usr/local/libexec/iranpro-auto-peer/auto_peer.py"

func (a *XraySettingController) iranproAuto(c *gin.Context) {
    c.Header("Cache-Control","no-store")
    if !session.IsLogin(c) || c.GetBool("api_authed") { c.AbortWithStatus(http.StatusForbidden);return }
    var req struct{ Action string `json:"action"`; Link string `json:"link"`; Domain string `json:"domain"`; InboundID int `json:"inbound_id"`; ID string `json:"id"`; Policy string `json:"policy"` }
    raw,err:=io.ReadAll(http.MaxBytesReader(c.Writer,c.Request.Body,8192));defer clear(raw)
    decoder:=json.NewDecoder(bytes.NewReader(raw));decoder.DisallowUnknownFields()
    if err!=nil || !json.Valid(raw) || decoder.Decode(&req)!=nil {jsonObj(c,nil,errors.New("invalid Reverse request"));return}
    user:=session.GetLoginUser(c)
    rows,err:=a.InboundService.GetInbounds(user.Id)
    if err!=nil {jsonObj(c,nil,errors.New("inbound list unavailable"));return}
    options:=[]map[string]any{}
    args:=map[string]string{"action":req.Action}
    for _,i:=range rows {
        if !service.IranProAutoInboundEligible(i){continue}
        options=append(options,map[string]any{"id":i.Id,"tag":i.Tag,"port":i.Port,"remark":i.Remark})
        if req.Action=="start"&&i.Id==req.InboundID {
            args["inbound_id"]=strconv.Itoa(i.Id);args["inbound_tag"]=i.Tag;args["inbound_port"]=strconv.Itoa(i.Port)
        }
    }
    switch req.Action {
    case "status":
    case "start":
        origin,originErr:=url.Parse(c.GetHeader("Origin"))
        if originErr!=nil || origin.Scheme!="https" || !strings.EqualFold(origin.Host,c.Request.Host) {jsonObj(c,nil,errors.New("Reverse pairing needs same-origin HTTPS"));return}
        if args["inbound_id"]=="" || len(req.Link)>2048 || len(req.Domain)>253 {jsonObj(c,nil,errors.New("select an enabled local inbound and provide its scoped pairing link"));return}
        args["link"]=req.Link;args["domain"]=req.Domain
        args["cert"],_=a.SettingService.GetCertFile();args["key"],_=a.SettingService.GetKeyFile()
    case "policy","repin":
        origin,originErr:=url.Parse(c.GetHeader("Origin"))
        if originErr!=nil || origin.Scheme!="https" || !strings.EqualFold(origin.Host,c.Request.Host) {jsonObj(c,nil,errors.New("Reverse policy needs same-origin HTTPS"));return}
        args["id"]=req.ID
        if req.Action=="policy" {
            switch req.Policy {case "legacy","auto","speed","gaming","streaming","stable":args["policy"]=req.Policy
            default:jsonObj(c,nil,errors.New("invalid Reverse policy"));return}
        }
    case "retest","arm","rollback","stop","forget":
        if (req.Action=="stop" || req.Action=="forget")&&service.IranProAutoApplied(req.ID){jsonObj(c,nil,errors.New("rollback is not yet applied to the running Xray"));return}
        args["id"]=req.ID
    default:jsonObj(c,nil,errors.New("invalid Reverse action"));return
    }
    input,err:=json.Marshal(args);if err!=nil{jsonObj(c,nil,errors.New("invalid Reverse request"));return};defer clear(input)
    ctx,cancel:=context.WithTimeout(c.Request.Context(),65*time.Second);defer cancel()
    cmd:=exec.CommandContext(ctx,"/usr/bin/python3","-Es",iranProAutoHelper)
    cmd.Stdin=bytes.NewReader(input)
    result,err:=cmd.Output()
    unavailable:=func()bool{
        if req.Action!="status"{return false}
        jsonObj(c,map[string]any{"profiles":[]any{},"inbounds":options,"helper_error":true},nil)
        return true
    }
    if err!=nil||len(result)>131072 {if unavailable(){return};jsonObj(c,nil,errors.New("Reverse helper unavailable; install the matching candidate"));return}
    var response struct { OK bool `json:"ok"`; Error string `json:"error"`; Profiles []map[string]any `json:"profiles"`; Network map[string]any `json:"network"` }
    if json.Unmarshal(result,&response)!=nil {if unavailable(){return};jsonObj(c,nil,errors.New("invalid Reverse helper response"));return}
    if !response.OK {if unavailable(){return};jsonObj(c,nil,errors.New("Reverse action refused; check selected inbound, profile state, pairing and ports"));return}
    for _,p:=range response.Profiles {if id,ok:=p["pair_id"].(string);ok {p["route_applied"]=service.IranProAutoApplied(id)}}
    jsonObj(c,map[string]any{"profiles":response.Profiles,"inbounds":options,"network":response.Network},nil)
}

