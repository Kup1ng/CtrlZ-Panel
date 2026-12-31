package adminapi

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// VERIFY-ISSUED: apply_pending follows the wildcards the worker issues (p4-nodes 10.3), through the real route, the grants of the
// admin, the rows as the worker's own methods write them and the real apply step. A first issuance must show; the worker's own
// upkeep of a zone that stays covered, and the rows of a zone that is gone, must not, or the flag would be up most of the time and
// Passkey refused with it. Each step that matters names the mutation it catches.
func TestApplyPendingFollowsTheIssuedWildcards(t *testing.T) {
	r := newIntakeRig(t)
	b, _ := r.admin(t)
	worker := r.env.Worker(t)
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.example.ir", "panel_host": "panel.example.ir", "admin_host": "admin.example.ir"}).want(200, "")
	applied := r.hostApply(t)
	write := func(fn func(g store.GlobalTx) error) {
		t.Helper()
		if err := worker.WithGlobal(r.env.Ctx, store.TxOpts{}, fn); err != nil {
			t.Fatal(err)
		}
	}
	issue := func(zone string) uuid.UUID {
		t.Helper()
		return r.issueRow(t, "wildcard", 60*24*time.Hour, certcheck.ZoneNames(zone)...)
	}
	setState := func(id uuid.UUID, state string) {
		t.Helper()
		write(func(g store.GlobalTx) error {
			_, err := g.CertSetState(id, state)
			return err
		})
	}
	expect := func(want bool, step string) {
		t.Helper()
		var v struct {
			ApplyPending bool `json:"apply_pending"`
		}
		b.get("/settings/domain").want(200, "").json(&v)
		if v.ApplyPending != want {
			t.Fatalf("%s: apply_pending is %v, want %v", step, v.ApplyPending, want)
		}
	}

	applied()
	expect(false, "no wildcard yet")
	first := issue("dns.example.ir")
	expect(true, "the first issuance")
	applied()
	expect(false, "after the apply that saw it") // `source = 'uploaded'` back in qDomainApplyCerts records no origin

	// A certificate the last run did not list is pending however old its row is: it may have arrived between the read the .env
	// was made from and the write of applied_at. Judging by the rows' times instead of the recorded value misses it for good.
	r.env.Exec(t, `UPDATE ctrlz.domain_settings SET applied_verify_origin = NULL, applied_at = now()`)
	expect(true, "a row older than applied_at that the .env does not list")
	applied()

	write(func(g store.GlobalTx) error {
		now := time.Now()
		_, err := g.CertSetAriStart(first, &now)
		return err
	})
	expect(false, "the daily ARI write")
	renewed := issue("dns.example.ir")
	expect(false, "a renewal of a covered zone")
	setState(first, "retired")
	expect(false, "the replaced row retired")
	setState(renewed, "revoked")
	expect(true, "the zone lost its cover")
	applied()
	expect(false, "after the apply that saw the loss")
	old := issue("dns.example.ir")
	expect(true, "an issuance for a zone that was not covered")
	applied()

	// A second live zone: the cover of the old one says nothing about the new one.
	r.env.Exec(t, `UPDATE ctrlz.domain_settings SET dns_zone = 'dns.new.ir', prev_dns_zone = 'dns.example.ir', transition_until = now() + interval '1 day',
		changed_at = now() - interval '1 hour'`)
	applied()
	expect(false, "after the apply of the zone change")
	issue("dns.new.ir")
	expect(true, "the first certificate of the new zone")
	applied()
	expect(false, "after the apply that saw the new zone's certificate")

	// The transition ends: the old zone leaves the origin, and a run is asked for once.
	r.env.Exec(t, `UPDATE ctrlz.domain_settings SET applied_at = now() - interval '1 hour', changed_at = now() - interval '2 hours',
		transition_until = now() - interval '30 minutes'`)
	expect(true, "the transition ended")
	applied()
	expect(false, "after the apply that dropped the old zone")

	// The old zone's wildcard runs out weeks later, and the worker retires it. Neither can move the origin: counting every
	// wildcard row, live zone or not, asks for a host step that changes nothing.
	ended, _ := r.ca.leaf(t, -30*time.Minute, certcheck.ZoneNames("dns.example.ir")...)
	r.env.Exec(t, `UPDATE ctrlz.certificates SET chain_pem = $2, not_after = now() - interval '30 minutes' WHERE id = $1`, old, ended)
	expect(false, "the old zone's certificate ran out")
	setState(old, "retired")
	expect(false, "the old zone's certificate retired")

	chain, key := r.ca.leaf(t, 60*24*time.Hour, certcheck.ZoneNames("dns.new.ir")...)
	b.post("/certificates", certBody("wildcard", chain, key)).want(201, "")
	expect(false, "an upload over a covered zone")
}
