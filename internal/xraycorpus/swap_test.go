package xraycorpus

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/sharelink"
)

// The swap must touch the plaintext VLESS of the corpus and nothing else: a TLS outbound keeps its address, or the corpus would
// stop judging the fragment the converter wrote.
func TestPlaintextToDomainTouchesOnlyPlaintextIPs(t *testing.T) {
	const id = "5783a3e7-e373-51cd-8642-c83782b807c5"
	cases := []struct {
		link    string
		swapped bool
	}{
		{"vless://" + id + "@203.0.113.7:80?encryption=none&security=none&type=tcp", true},
		{"vless://" + id + "@a.example:80?encryption=none&security=none&type=tcp", false},
		{"vless://" + id + "@203.0.113.7:443?encryption=none&security=tls&sni=a.example", false},
		{"ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTptYWRlLXVwLXBhc3N3b3JkQGEuZXhhbXBsZTo4Mzg4#x", false},
	}
	for _, c := range cases {
		frag, _, _, err := sharelink.Convert(c.link)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]json.RawMessage
		if err := json.Unmarshal(frag, &cfg); err != nil {
			t.Fatal(err)
		}
		if err := plaintextToDomain(cfg); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(cfg["outbounds"]), "plain.example"); got != c.swapped {
			t.Errorf("%.40s: swapped = %v, want %v", c.link, got, c.swapped)
		}
	}
}
