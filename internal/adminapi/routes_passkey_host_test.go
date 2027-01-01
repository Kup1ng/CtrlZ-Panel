package adminapi

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

// T-105 (10.5): the panel host of a server installed from a release is named only in the file of variables that `ctrlz install`
// writes, and domain-apply records no applied host for a name nobody requested, so applied_panel_host stays NULL for good while
// a public certificate serves. Passkey turns on there, over a row the panel issued itself, and afterwards its origin follows
// the panel to a new host with no save of the Passkey settings. Mutations: a guard that asks for an applied host refuses step
// 2; one that drops apply_pending accepts step 3; a card that shows the stored allowed_origins keeps the old origin at step 5;
// an origin shown for an RP ID that does not cover the host fails step 6.
func TestPasskeyOnAPanelHostFromTheInstall(t *testing.T) {
	r := newIntakeRig(t)
	b, _ := r.admin(t)
	const day = 24 * time.Hour
	production := func(installed string) http.Handler {
		return r.handler(t, func(d *Deps) { d.Env, d.certRoots, d.PanelHost = EnvProduction, r.ca.pool, installed })
	}
	prod := production("panel.example.ir")
	enable := func(h http.Handler) *aresp {
		return b.callOn(h, adminHost, "PUT", "/settings/webauthn", map[string]any{"rp_id": "example.ir", "enabled": true})
	}
	card := func(wantOrigins []string, step string) {
		t.Helper()
		var v struct {
			Enabled bool     `json:"enabled"`
			Origins []string `json:"allowed_origins"`
		}
		b.callOn(prod, adminHost, "GET", "/settings/webauthn", nil).want(200, "").json(&v)
		if !v.Enabled || !slices.Equal(v.Origins, wantOrigins) {
			t.Fatalf("%s: enabled=%v origins=%v, want the switch on with %v", step, v.Enabled, v.Origins, wantOrigins)
		}
	}
	domain := func(body map[string]any) {
		t.Helper()
		b.callOn(prod, adminHost, "PUT", "/settings/domain", body).want(200, "")
	}
	apply := r.hostApplyOn(t, "CTRLZ_ENV_FORMAT_3=1\nCTRLZ_PANEL_HOST=panel.example.ir\n")

	// 1. The zone alone is saved, as the Domain page advises for hosts that stay; nothing was applied yet.
	domain(map[string]any{"dns_zone": "dns.example.ir"})
	enable(prod).want(422, "cert_not_public")

	// 2. The panel issued its certificate and the apply ran: no applied host is recorded, and Passkey turns on.
	r.issueRow(t, "panel", 60*day, "panel.example.ir")
	apply()
	if n := r.count(t, `SELECT count(*) FROM ctrlz.domain_settings WHERE applied_panel_host IS NULL AND applied_panel_cert_id IS NOT NULL`); n != 1 {
		t.Fatal("this test needs an applied certificate with no applied host, the state of a release install")
	}
	enable(prod).want(200, "")
	card([]string{"https://panel.example.ir"}, "after enabling")

	// 3. The variable names a host that the installed row does not cover: what serves there is not known to be public.
	enable(production("other.example.ir")).want(422, "cert_not_public")

	// 4. A new host is requested but not applied: the old one still serves, so its origin is still the accepted one.
	domain(map[string]any{"dns_zone": "dns.example.ir", "panel_host": "cp.example.ir"})
	card([]string{"https://panel.example.ir"}, "before the apply of the new host")

	// 5. Applied: the origin moved with the host, though the stored column still holds the host of the last save.
	r.issueRow(t, "panel", 60*day, "cp.example.ir")
	apply()
	card([]string{"https://cp.example.ir"}, "after the apply of the new host")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.webauthn_config WHERE allowed_origins = ARRAY['https://panel.example.ir']`); n != 1 {
		t.Fatal("nothing saved the Passkey settings again, so the stored origin should be the old one")
	}

	// 6. A host outside the RP ID: no ceremony can succeed, and the card gets no origin to show beside the switch.
	domain(map[string]any{"dns_zone": "dns.example.ir", "panel_host": "panel.other.ir"})
	r.issueRow(t, "panel", 60*day, "panel.other.ir")
	apply()
	card([]string{}, "after a host outside the RP ID")
}
