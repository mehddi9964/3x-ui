package controller

import (
 "net/http"
 "net"
 "os"
 "strings"
 "net/url"

 "github.com/gin-gonic/gin"
)

// Explicit opt-in; the public-facing operator page never establishes a native
// 3x-ui session. Every API request is authenticated against Hiddify itself.
var iranproAgentSlots = make(chan struct{}, 4)

func (a *XUIController) registerIranProAgent(g *gin.RouterGroup) {
 if os.Getenv("IRANPRO_AGENT_ACCESS") != "1" { return }
 agent := g.Group("/panel/iranpro-agent")
 agent.GET("", func(c *gin.Context) {
  c.Header("Cache-Control", "no-store")
  c.Header("Referrer-Policy", "no-referrer")
  a.panelSPA(c)
 })
 api := agent.Group("", iranproAgentGuard)
 api.GET("/data", a.iranproLegacyData)
 api.GET("/admins", a.iranproLegacyAdmins)
 api.GET("/services", a.iranproLegacyServices)
 api.POST("/manage", a.iranproLegacyManage)
 api.POST("/probe/:id", a.iranproLegacyProbe)
}

func iranproAgentGuard(c *gin.Context) {
 c.Header("Cache-Control", "no-store")
 c.Header("X-Content-Type-Options", "nosniff")
 c.Header("Referrer-Policy", "no-referrer")
 // Only a non-cookie bearer key is accepted. Same-origin browsers may send
 // custom headers; no CORS allowance and no authentication from query strings.
 host,_,_:=net.SplitHostPort(c.Request.RemoteAddr)
 peer:=net.ParseIP(host)
 if c.Request.TLS==nil && (peer==nil || !peer.IsLoopback()) {
  c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"success":false});return
 }
 if !legacyKeyPattern.MatchString(c.GetHeader("X-IranPro-Admin-Key")) {
  c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"success":false});return
 }
 if site:=c.GetHeader("Sec-Fetch-Site");site!="" && site!="same-origin" && site!="none" {
  c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"success":false});return
 }
 if origin:=c.GetHeader("Origin");origin!="" {
  u,err:=url.Parse(origin)
  loopback:=strings.EqualFold(c.Request.Host,"localhost") || strings.HasPrefix(c.Request.Host,"localhost:") || strings.HasPrefix(c.Request.Host,"127.0.0.1:")
  if err!=nil || !strings.EqualFold(u.Host,c.Request.Host) || (u.Scheme!="https" && !(loopback && u.Scheme=="http")) {
   c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"success":false});return
  }
 }
 if c.Request.Method==http.MethodPost && !strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")),"application/json") {
  c.AbortWithStatusJSON(http.StatusUnsupportedMediaType,gin.H{"success":false});return
 }
 select {
 case iranproAgentSlots<-struct{}{}:
  defer func(){<-iranproAgentSlots}()
  c.Next()
 default:
  c.AbortWithStatusJSON(http.StatusTooManyRequests,gin.H{"success":false})
 }
}
