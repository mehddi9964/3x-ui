package sub

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"strings"
)

// deriveVlessClientEncryption repairs the standard single-key Xray vlessenc
// form without changing or exposing the inbound private key. Leave custom
// padding/relay forms to their existing configuration; never guess their syntax.
func deriveVlessClientEncryption(decryption, previous string) (string, bool) {
	parts := strings.Split(decryption, ".")
	if len(parts) != 4 || parts[0] != "mlkem768x25519plus" {
		return "", false
	}
	switch parts[1] {
	case "native", "xorpub", "random":
	default:
		return "", false
	}
	seed, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return "", false
	}
	var public []byte
	switch len(seed) {
	case 32:
		key, err := ecdh.X25519().NewPrivateKey(seed)
		if err != nil {
			return "", false
		}
		public = key.PublicKey().Bytes()
	case 64:
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return "", false
		}
		public = key.EncapsulationKey().Bytes()
	default:
		return "", false
	}
	// Keep the user's valid client RTT preference. For missing/stale metadata
	// use the conservative full handshake rather than enabling resumption.
	rtt := "1rtt"
	old := strings.Split(previous, ".")
	if len(old) == 4 && old[0] == parts[0] && old[2] == "0rtt" {
		rtt = "0rtt"
	}
	return strings.Join([]string{parts[0], parts[1], rtt, base64.RawURLEncoding.EncodeToString(public)}, "."), true
}
