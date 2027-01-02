package setup

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const (
	tCAPEM    = "-----BEGIN CERTIFICATE-----\nQUJD+/8=\n-----END CERTIFICATE-----\n"
	tPrevZone = "dns.old.example.com"
)

// decodeLinuxCode gives back the JSON line of a setup code.
func decodeLinuxCode(t *testing.T, code string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSuffix(code, "\n"))
	if err != nil {
		t.Fatalf("the setup code is not base64url: %v", err)
	}
	return string(raw)
}

func trustView(t *testing.T) ResolverView {
	t.Helper()
	v, err := View(Input{
		ResolverID: tRID, DoHToken: tToken, Client: "kid", Zone: "dns.example.com",
		Primary: netip.MustParseAddr("203.0.113.10"), Fallback: netip.MustParseAddr("203.0.113.20"),
		ZoneCAPEM: tCAPEM, PrevZone: tPrevZone,
	})
	if err != nil || !v.Ready {
		t.Fatalf("view: ready=%v err=%v", v.Ready, err)
	}
	return v
}

// The exact text of both codes (p6-ops 9.9). Catches: a key renamed, added or reordered (the fallback before the primary), the DoH path in the
// DoT code, the path lost from the DoH code, a second line, or the padding and alphabet of another base64.
func TestLinuxSetupCodeText(t *testing.T) {
	const host = tRID + "-kid.dns.example.com"
	ca := `,"ca_pem":"-----BEGIN CERTIFICATE-----\nQUJD+/8=\n-----END CERTIFICATE-----\n","prev_zone":"` + tPrevZone + `"}`
	head := `{"v":1,"host":"` + host + `","primary":"203.0.113.10","fallback":"203.0.113.20"`
	v := trustView(t)
	for _, c := range []struct {
		name string
		run  func(ResolverView) (string, error)
		want string
	}{
		{"linux-dot", LinuxDoTCode, head + ca},
		{"linux-doh", LinuxDoHCode, head + `,"doh_path":"/` + tToken + `"` + ca},
	} {
		out, err := c.run(v)
		if err != nil {
			t.Fatal(c.name, err)
		}
		if got := decodeLinuxCode(t, out); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
		if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
			t.Errorf("%s: the code is not one line", c.name)
		}
	}

	// Without a zone CA the two optional keys are absent, not empty: the script refuses a key with no value shape it knows.
	plain := readyView(t)
	out, err := LinuxDoTCode(plain)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeLinuxCode(t, out)
	for _, key := range []string{"doh_path", "ca_pem", "prev_zone"} {
		if strings.Contains(doc, key) {
			t.Errorf("a DoT code without a CA holds %q: %s", key, doc)
		}
	}
	if strings.Contains(doc, tToken) {
		t.Error("the DoT code carries the DoH token, which DoT has no use for")
	}
}

func TestLinuxSetupCodeNotReady(t *testing.T) {
	for _, run := range []func(ResolverView) (string, error){LinuxDoTCode, LinuxDoHCode} {
		if out, err := run(ResolverView{}); !errors.Is(err, ErrNotReady) || out != "" {
			t.Errorf("a code from a view that is not ready: %q, %v", out, err)
		}
	}
}

// The two values of the script stay out of what the API and the share page serialize: those are the JSON of the view. Catches: a json tag other
// than "-", which would add keys to the 9.3 schema and put the certificate on a page without a session.
func TestZoneTrustIsNotInTheViewJSON(t *testing.T) {
	v := trustView(t)
	if v.ZoneCAPEM != tCAPEM || v.PrevZone != tPrevZone {
		t.Fatal("View dropped the zone CA values, so this test would prove nothing")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, hidden := range []string{"CERTIFICATE", tPrevZone, "ZoneCAPEM", "PrevZone", "ca_pem", "prev_zone"} {
		if strings.Contains(string(raw), hidden) {
			t.Errorf("the view's JSON holds %q", hidden)
		}
	}
	// A view that is not ready holds nothing to generate from, these two included.
	off, err := View(Input{ResolverID: tRID, DoHToken: tToken, ZoneCAPEM: tCAPEM, PrevZone: tPrevZone})
	if err != nil || off.Ready || off.ZoneCAPEM != "" || off.PrevZone != "" {
		t.Errorf("a not-ready view holds the zone CA values (err %v)", err)
	}
}

// base64Code is the encoding of linux.go over any text, for the refusals.
func base64Code(doc string) string { return base64.RawURLEncoding.EncodeToString([]byte(doc)) }
