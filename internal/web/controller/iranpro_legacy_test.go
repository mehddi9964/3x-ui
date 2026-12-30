package controller

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIranProLegacyDashboard(t *testing.T) {
	key:="b7872011-6398-4b89-a8fa-5a25ed9def45"
	s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.Method!="GET" || r.Header.Get("Hiddify-API-Key")!=key { t.Error("unexpected request"); w.WriteHeader(403);return }
		w.Header().Set("Content-Type","application/json")
		switch r.URL.Path {
		case "/test/api/v2/admin/admins/me/":
			fmt.Fprintf(w,`{"uuid":%q,"mode":"agent","name":"Agent","login_link":"secret"}`,key)
		case "/test/api/v2/admin/users/":
			fmt.Fprintf(w,`{"me_uuid":%q,"users":[{"name":"User","owner_name":"Agent","status":"active","current_usage_GB":1.5,"usage_limit_GB":10,"remaining_days":12,"uuid":"secret"}],"outbounds":[{"name":"Psiphon","mode":"psiphon","enabled":true}]}`,key)
		default: t.Error("unexpected path"); w.WriteHeader(404)
		}
	}))
	defer s.Close()
	v,err:=legacyLoad(context.Background(),s.Client(),s.URL,"test",key)
	if err!=nil || v.Role!="agent" || len(v.Users)!=1 || v.Users[0].Usage!=1.5 || len(v.Outbounds)!=1 { t.Fatalf("unexpected result: %v",err) }
	if _,err:=legacyLoad(context.Background(),s.Client(),s.URL,"../test",key); err==nil {t.Fatal("traversal accepted")}
}

func TestIranProLegacyIdentityMismatch(t *testing.T) {
	key:="b7872011-6398-4b89-a8fa-5a25ed9def45"
	s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		w.Header().Set("Content-Type","application/json")
		if strings.HasSuffix(r.URL.Path,"/users/") {t.Error("list fetched after wrong identity")}
		fmt.Fprint(w,`{"uuid":"wrong","mode":"super_admin"}`)
	}))
	defer s.Close()
	if _,err:=legacyLoad(context.Background(),s.Client(),s.URL,"test",key); err==nil {t.Fatal("wrong identity accepted")}
}
