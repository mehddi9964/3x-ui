package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/iranpro/bondsetup"
	xraygeodata "github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// The embedded default template references geoip:private in the direct outbound.
// CI has no installed Xray assets. Give the real validator a disposable geodata
// database instead of removing that rule or bypassing validation.
func TestIranProAutomaticBondPassesPanelPreflight(t *testing.T) {
	dir := t.TempDir()
	data, err := proto.Marshal(&xraygeodata.GeoIPList{
		Entry: []*xraygeodata.GeoIP{{
			Code: "PRIVATE",
			Cidr: []*xraygeodata.CIDR{
				{Ip: []byte{10, 0, 0, 0}, Prefix: 8},
				{Ip: []byte{127, 0, 0, 0}, Prefix: 8},
				{Ip: []byte{172, 16, 0, 0}, Prefix: 12},
				{Ip: []byte{192, 168, 0, 0}, Prefix: 16},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	t.Setenv("xray.location.asset", dir)

	ss := &XraySettingService{}
	old := xrayTemplateConfig
	if err := ss.CheckXrayConfig(old); err != nil {
		t.Fatalf("unmodified default template rejected: %v", err)
	}
	candidate, _, err := bondsetup.Build(old, "bond.example.test", [2]int{80, 8080})
	if err != nil {
		t.Fatal(err)
	}
	// The inputs are synthetic, so expose the actual underlying error in CI
	// while preserving sanitized error messages in the live panel.
	if err := ss.CheckXrayConfig(candidate); err != nil {
		t.Fatalf("fresh automatic template rejected: %v", err)
	}
	if err := validateIranProBondCandidate(ss, candidate); err != nil {
		t.Fatal(err)
	}
}
