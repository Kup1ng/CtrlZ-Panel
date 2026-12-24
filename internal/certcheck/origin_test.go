package certcheck_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// VerifyOrigin is what domain-apply writes and what the admin compares it with (p4-nodes 10.3). Mutations: listing a zone
// without asking Choose writes an origin for an uncovered zone; taking one row for every zone loses the second; refusing a row
// in revocation when it is the only one drops an origin the hub still serves with a public certificate.
func TestVerifyOriginListsTheCoveredZonesInOrder(t *testing.T) {
	c := newCA(t)
	row := func(zone string, life time.Duration, revoked bool) certcheck.Row {
		chain, _ := c.issue(t, leafSpec{names: certcheck.ZoneNames(zone), after: life})
		return certcheck.Row{ID: uuid.Must(uuid.NewV7()), State: "active", ChainPEM: chain, Revoked: revoked}
	}
	a, b := row("dns.a.ir", 30*24*time.Hour, false), row("dns.b.ir", 30*24*time.Hour, false)
	o := certcheck.Options{Roots: c.pool}
	for name, tc := range map[string]struct {
		rows  []certcheck.Row
		zones []string
		want  string
	}{
		"both zones":               {[]certcheck.Row{b, a}, []string{"dns.a.ir", "dns.b.ir"}, "https://*.verify.dns.a.ir,https://*.verify.dns.b.ir"},
		"one covered":              {[]certcheck.Row{b}, []string{"dns.a.ir", "dns.b.ir"}, "https://*.verify.dns.b.ir"},
		"a zone that is not live":  {[]certcheck.Row{a, b}, []string{"dns.a.ir"}, "https://*.verify.dns.a.ir"},
		"an ended chain":           {[]certcheck.Row{row("dns.a.ir", -time.Minute, false)}, []string{"dns.a.ir"}, ""},
		"only a row in revocation": {[]certcheck.Row{row("dns.a.ir", 30*24*time.Hour, true)}, []string{"dns.a.ir"}, "https://*.verify.dns.a.ir"},
		"no zone":                  {[]certcheck.Row{a}, nil, ""},
		"no row":                   {nil, []string{"dns.a.ir"}, ""},
	} {
		if got := certcheck.VerifyOrigin(tc.rows, tc.zones, now, o); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// ClaimHost drops the panel's own label and never climbs into a registry (J46-trust2-4). Mutations: dropping "panel." whatever is left
// gives verify.ir and verify.co.ir, which anyone can register; asking the list without the dot test keeps verify.panel.localhost, which is
// not the name Compose serves by default.
func TestClaimHostStaysUnderTheOwnersDomain(t *testing.T) {
	for panel, want := range map[string]string{
		"panel.example.ir":    "verify.example.ir",
		"panel.example.co.ir": "verify.example.co.ir",
		"panel.cp.example.ir": "verify.cp.example.ir",
		"panel.localhost":     "verify.localhost",
		"panel.ir":            "verify.panel.ir",
		"panel.co.ir":         "verify.panel.co.ir",
		"panel.github.io":     "verify.panel.github.io",
		"example.ir":          "verify.example.ir",
		"cp.example.ir":       "verify.cp.example.ir",
	} {
		if got := certcheck.ClaimHost(panel); got != want {
			t.Errorf("ClaimHost(%q) = %q, want %q", panel, got, want)
		}
	}
}
