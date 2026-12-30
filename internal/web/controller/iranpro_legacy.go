package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

var legacyPathPattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")
var legacyKeyPattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

type legacyUser struct {
	UUID string `json:"uuid"`
	PackageDays int `json:"package_days"`
	Enable bool `json:"enable"`
	OwnerUUID string `json:"owner_uuid"`
	Name string `json:"name"`
	Owner string `json:"owner_name"`
	Status string `json:"status"`
	Usage float64 `json:"current_usage_GB"`
	Limit float64 `json:"usage_limit_GB"`
	RemainingDays int `json:"remaining_days"`
}
type legacyOutbound struct {
	Name string `json:"name"`
	Mode string `json:"mode"`
	Enabled bool `json:"enabled"`
}
type legacyPageData struct {
	Me string `json:"me_uuid"`
	Users []legacyUser `json:"users"`
	Outbounds []legacyOutbound `json:"outbounds"`
}
type legacyAccount struct {
	UUID string `json:"uuid"`
	Mode string `json:"mode"`
	Name string `json:"name"`
}
type legacyDashboard struct {
	Role string `json:"role"`
	Name string `json:"name"`
	Users []legacyUser `json:"users"`
	Outbounds []legacyOutbound `json:"outbounds"`
}

func legacyRead(ctx context.Context, client *http.Client, url string, key string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil { return err }
	req.Header.Set("Hiddify-API-Key", key)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil { return err }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		return errors.New("legacy request rejected")
	}
	const limit = 16 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw)>limit { return errors.New("legacy response exceeds limit") }
	return json.Unmarshal(raw, dst)
}

func legacyLoad(ctx context.Context, client *http.Client, origin string, path string, key string) (legacyDashboard,error) {
	var result legacyDashboard
	if !legacyPathPattern.MatchString(path) || !legacyKeyPattern.MatchString(key) {
		return result,errors.New("invalid credentials or configuration")
	}
	base := origin+"/"+path+"/api/v2/admin/"
	var account legacyAccount
	if err:=legacyRead(ctx,client,base+"admins/me/",key,&account); err!=nil { return result,err }
	if account.UUID!=key || (account.Mode!="super_admin" && account.Mode!="admin" && account.Mode!="agent") {
		return result,errors.New("legacy identity mismatch")
	}
	var page legacyPageData
	if err:=legacyRead(ctx,client,base+"users/",key,&page); err!=nil { return result,err }
	if page.Me!=key || page.Users==nil { return result,errors.New("legacy scope mismatch") }
	return legacyDashboard{Role:account.Mode,Name:account.Name,Users:page.Users,Outbounds:page.Outbounds},nil
}

// The native panel session is required by the parent router. The legacy key
// is per-operator and is never persisted. Hiddify enforces its own role scope.
// No arbitrary remote URLs, redirects, write APIs, service control or imports.
func (a *XUIController) iranproLegacyData(c *gin.Context) {
	c.Header("Cache-Control","no-store")
	c.Header("X-Content-Type-Options","nosniff")
	client:=&http.Client{
		Timeout: 12*time.Second,
		Transport: &http.Transport{DisableKeepAlives:true},
		CheckRedirect:func(_ *http.Request,_ []*http.Request) error {return http.ErrUseLastResponse},
	}
	ctx,cancel:=context.WithTimeout(c.Request.Context(),15*time.Second)
	defer cancel()
	result,err:=legacyLoad(ctx,client,"http://127.0.0.1:9000",os.Getenv("IRANPRO_LEGACY_ADMIN_PATH"),c.GetHeader("X-IranPro-Admin-Key"))
	if err!=nil {
		c.JSON(http.StatusBadGateway,gin.H{"success":false,"msg":"Legacy panel unavailable or access denied"})
		return
	}
	c.JSON(http.StatusOK,gin.H{"success":true,"obj":result})
}
