package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v3/internal/web/middleware"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

// RegisterIranProNativeBond installs a session-only, CSRF-protected endpoint.
// Standalone connector actions use the fixed helper; explicit setup adds native template entries.
func RegisterIranProNativeBond(g *gin.RouterGroup) {
	base := &BaseController{}
	g.GET("/panel/iranpro-native-bond", base.checkLogin, func(c *gin.Context) { serveDistPage(c, "index.html") })
	g.POST("/panel/iranpro-native-bond/control",
		middleware.MaxBodyBytes(32768), middleware.CSRFMiddleware(getRemoteIp), iranproNativeBondControl)
}

func iranproNativeBondControl(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	if !session.IsLogin(c) {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	origin, err := url.Parse(c.GetHeader("Origin"))
	if err != nil || origin.Scheme != "https" || !strings.EqualFold(origin.Host,c.Request.Host) ||
		c.GetHeader("X-IranPro-Bond") != "1" ||
		(c.GetHeader("Sec-Fetch-Site") != "" && c.GetHeader("Sec-Fetch-Site") != "same-origin") ||
		c.ContentType() != "application/json" {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	var body map[string]any
	if err := c.ShouldBindJSON(&body); err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	action, _ := body["action"].(string)
	if action == "setup" {
        host, ok := body["domain"].(string)
        if !ok || len(body) != 2 {
            c.AbortWithStatus(http.StatusBadRequest)
            return
        }
        links, setupErr := service.IranProAutoBond(host)
        if setupErr != nil {
            c.JSON(http.StatusOK, gin.H{"success":false,"msg":setupErr.Error()})
            return
        }
        c.JSON(http.StatusOK, gin.H{"success":true,"obj":gin.H{"ok":true,"links":links}})
        return
    }
    switch action {
	case "status", "snippet", "import", "start", "stop", "test":
	default:
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	raw, err := json.Marshal(body)
	if err != nil || len(raw)>32768 {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 85*time.Second)
	defer cancel()
	// The x-ui service has ProtectSystem=full. Use a fixed transient service
	// managed by systemd for the standalone helper, rather than weakening x-ui.
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--service-type=exec", "--property=RuntimeMaxSec=75s", "--property=UMask=0077", "--", "/usr/local/libexec/iranpro-native-bond-ui/control.py", "iran")
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.Output()
	var result map[string]any
	if err != nil || json.Unmarshal(out, &result) != nil || result == nil {
		c.JSON(http.StatusOK, gin.H{"success":false,"msg":"Native Bond helper unavailable"})
		return
	}
	if result["ok"] != true {
		c.JSON(http.StatusOK, gin.H{"success":false,"msg":"Native Bond operation failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success":true,"obj":result})
}
