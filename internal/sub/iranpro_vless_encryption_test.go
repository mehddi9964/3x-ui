package sub

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"testing"
)

func TestIranProVlessEncryptionDerivedFromInbound(t *testing.T) {
	for _, size := range []int{32, 64} {
		seed := bytes.Repeat([]byte{0x42}, size)
		var pub []byte
		if size == 32 {
			k, err := ecdh.X25519().NewPrivateKey(seed)
			if err != nil {
				t.Fatal(err)
			}
			pub = k.PublicKey().Bytes()
		} else {
			k, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				t.Fatal(err)
			}
			pub = k.EncapsulationKey().Bytes()
		}
		dec := "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(seed)
		enc := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(pub)
		settings := map[string]any{
			"decryption": dec,
			"encryption": "mlkem768x25519plus.random.0rtt.STALE",
		}
		if got := vlessClientEncryption(settings); got != enc {
			t.Fatal("exported encryption does not match inbound key")
		}
		if settings["decryption"] != dec {
			t.Fatal("private inbound settings were changed")
		}
		delete(settings, "encryption")
		if got := vlessClientEncryption(settings); got != "mlkem768x25519plus.native.1rtt."+base64.RawURLEncoding.EncodeToString(pub) {
			t.Fatal("missing public key was not repaired")
		}
	}
}

func TestIranProVlessEncryptionLegacyUnchanged(t *testing.T) {
	for _, dec := range []string{"", "none", "invalid", "mlkem768x25519plus.native.600s.padding.key"} {
		if got := vlessClientEncryption(map[string]any{"decryption": dec, "encryption": "existing"}); got != "existing" {
			t.Fatal("unsupported or legacy config was changed")
		}
	}
}
