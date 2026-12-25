package passkey

import "testing"

// The origin is https on the served host in the spelling a browser sends, and the RP ID covers a host only at a dot boundary.
// Mutations: an origin built from the raw configured string fails the spellings; a plain suffix test accepts
// "ample.ir" for panel.example.ir; an RP ID compared with the port refuses a panel on :8443.
func TestOriginAndCovers(t *testing.T) {
	for host, want := range map[string]string{
		"panel.example.ir":       "https://panel.example.ir",
		"Panel.Example.IR.":      "https://panel.example.ir",
		"PANEL.example.ir.:8443": "https://panel.example.ir:8443",
	} {
		if got := Origin(host); got != want {
			t.Errorf("Origin(%q) = %q, want %q", host, got, want)
		}
	}
	for _, c := range []struct {
		rp, host string
		want     bool
	}{
		{"panel.example.ir", "panel.example.ir", true},
		{"example.ir", "Panel.Example.IR.:8443", true},
		{"ample.ir", "panel.example.ir", false},
		{"panel.example.ir", "cp.example.ir", false},
		{"example.ir", "panel.other.ir", false},
		{"cp.panel.example.ir", "panel.example.ir", false},
	} {
		if got := Covers(c.rp, c.host); got != c.want {
			t.Errorf("Covers(%q, %q) = %v, want %v", c.rp, c.host, got, c.want)
		}
	}
}
