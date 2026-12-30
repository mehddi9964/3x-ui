package controller

import (
	"context"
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
