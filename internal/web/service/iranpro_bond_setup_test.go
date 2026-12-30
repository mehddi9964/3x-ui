package service

import (
 "testing"

 "github.com/mhsanaei/3x-ui/v3/internal/iranpro/bondsetup"
)

// Regression: the fresh panel must accept the full generated template using the actual
// panel validator (not a loopback subset that omits the connector outbound).
func TestIranProAutomaticBondPassesPanelPreflight(t *testing.T){
 ss:=&XraySettingService{}
 old:=xrayTemplateConfig
 candidate,_,e:=bondsetup.Build(old,"bond.example.test",[2]int{80,8080});if e!=nil{t.Fatal(e)}
 if e=validateIranProBondCandidate(ss,candidate);e!=nil{t.Fatal(e)}
 // The generated outbound is already native, even before legacy-template upgrading.
 if e=ss.CheckXrayConfig(candidate);e!=nil{t.Fatalf("fresh automatic template rejected: %v",e)}
}
