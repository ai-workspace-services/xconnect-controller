package agentserver

import (
	"strings"
	"testing"
)

func TestVlessConnectionProfileValidation(t *testing.T) {
	const uuid = "11111111-1111-4111-8111-111111111111"
	base := "vless://" + uuid + "@" + vlessConnectionProfileHost + ":443?"
	reality := base + "type=raw&security=reality&flow=xtls-rprx-vision&sni=cover.example.test&pbk=synthetic"
	encrypted := base + "type=xhttp&security=tls&flow=xtls-rprx-vision&path=%2Fsplit&encryption=mlkem768x25519plus.native.0rtt.synthetic"
	for _, tc := range []struct {
		name     string
		kind     string
		uri      string
		accepted bool
	}{
		{"valid reality", "raw-reality-vision", reality, true},
		{"valid encrypted", "xhttp-encryption-vision", encrypted, true},
		{"unknown kind", "unknown", reality, false},
		{"other account", "raw-reality-vision", strings.Replace(reality, uuid, "other", 1), false},
		{"other host", "raw-reality-vision", strings.Replace(reality, vlessConnectionProfileHost, "other.example.test", 1), false},
		{"other port", "raw-reality-vision", strings.Replace(reality, ":443", ":1443", 1), false},
		{"uppercase scheme", "raw-reality-vision", strings.Replace(reality, "vless", "VLESS", 1), false},
		{"password", "raw-reality-vision", strings.Replace(reality, "@", ":@", 1), false},
		{"missing SNI", "raw-reality-vision", strings.Replace(reality, "sni=cover.example.test&", "", 1), false},
		{"duplicate query key", "raw-reality-vision", reality + "&%74ype=ws", false},
		{"invalid query encoding", "raw-reality-vision", reality + "&extra=%QF", false},
		{"wrong XHTTP path", "xhttp-encryption-vision", strings.Replace(encrypted, "split", "other", 1), false},
		{"prefix alone", "xhttp-encryption-vision", strings.Replace(encrypted, "native.0rtt.synthetic", "", 1), false},
		{"truncated encryption", "xhttp-encryption-vision", strings.Replace(encrypted, "0rtt.synthetic", "0rtt.", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := vlessConnectionProfile{Kind: tc.kind, URI: tc.uri}
			if got := profile.matches(uuid); got != tc.accepted {
				t.Fatalf("matches() = %v, want %v", got, tc.accepted)
			}
		})
	}
}
