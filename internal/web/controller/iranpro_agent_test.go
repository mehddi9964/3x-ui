package controller

import (
 "net/http"
 "net/http/httptest"
 "testing"

 "github.com/gin-gonic/gin"
)

func TestIranProAgentGuard(t *testing.T) {
 r:=gin.New()
 r.POST("/manage",iranproAgentGuard,func(c *gin.Context){c.Status(204)})
 for _,tc:=range []struct{name,key,site,origin,contentType string;status int}{
  {"missing key","","same-origin","https://panel.example","application/json",403},
  {"cross site","b7872011-6398-4b89-a8fa-5a25ed9def45","cross-site","https://panel.example","application/json",403},
  {"wrong origin","b7872011-6398-4b89-a8fa-5a25ed9def45","same-origin","https://other.example","application/json",403},
  {"invalid type","b7872011-6398-4b89-a8fa-5a25ed9def45","same-origin","https://panel.example","text/plain",415},
  {"same origin bearer","b7872011-6398-4b89-a8fa-5a25ed9def45","same-origin","https://panel.example","application/json",204},
 }{
  t.Run(tc.name,func(t *testing.T){
   req:=httptest.NewRequest(http.MethodPost,"https://panel.example/manage",nil)
   req.Header.Set("X-IranPro-Admin-Key",tc.key)
   req.Header.Set("Sec-Fetch-Site",tc.site)
   req.Header.Set("Origin",tc.origin)
   req.Header.Set("Content-Type",tc.contentType)
   w:=httptest.NewRecorder()
   r.ServeHTTP(w,req)
   if w.Code!=tc.status{t.Fatalf("got %d want %d",w.Code,tc.status)}
  })
 }
}
