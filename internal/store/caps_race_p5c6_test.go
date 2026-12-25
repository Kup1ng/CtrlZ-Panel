package store_test

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The race driver of P5 C6 (docs/specs/p5-analytics.md 10.2 step 1): more spenders than the two places a tenant has for running Domain Tests,
// on a barrier against the real database, each as the route runs it (the quota lock, then the statement). Exactly the places that were free
// get through, and the other tenant's places are its own.

func p5c6Drivers() map[string]func(*testing.T, *raceEnv) {
	return map[string]func(*testing.T, *raceEnv){
		"domain_test.running": driveDomainTestCap,
	}
}

func driveDomainTestCap(t *testing.T, e *raceEnv) {
	e.exec(t, `DELETE FROM ctrlz.domain_tests WHERE tenant_id = $1 OR tenant_id = $2`, e.A.Tenant, e.B.Tenant)
	// One test of A is running already, so one place is free; an ended one (a done test, and a queued one past its 5 seconds) takes none.
	e.exec(t, `INSERT INTO ctrlz.domain_tests (tenant_id, endpoint_id, qname, qtype) VALUES ($1, $2, 'running.example', 1)`, e.A.Tenant, e.A.Endpoint)
	e.exec(t, `INSERT INTO ctrlz.domain_tests (tenant_id, endpoint_id, qname, qtype, state) VALUES ($1, $2, 'done.example', 1, 'done')`, e.A.Tenant, e.A.Endpoint)
	e.exec(t, `INSERT INTO ctrlz.domain_tests (tenant_id, endpoint_id, qname, qtype, created_at) VALUES ($1, $2, 'old.example', 1, now() - interval '20 seconds')`, e.A.Tenant, e.A.Endpoint)
	settle := newBarrier(spenders, 400*time.Millisecond)
	got := wins(t, spenders, func(i int, hold func()) (bool, error) {
		won := false
		err := e.tenant.WithTenant(e.ctx, e.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			hold()
			if err := tx.QuotaLock(); err != nil {
				return err
			}
			_, w, err := tx.DomainTestCreate(store.DomainTestNew{Endpoint: e.A.Endpoint, QName: "raced.example", QType: 1})
			settle()
			if err != nil {
				return err
			}
			if w.Yes() {
				won = true
			}
			return nil
		})
		return won, err
	})
	if got != 1 {
		t.Errorf("%d tests were accepted into 1 free place", got)
	}
	if n := e.count(t, `SELECT count(*) FROM ctrlz.domain_tests WHERE tenant_id = $1 AND state = 'queued' AND created_at > now() - interval '5 seconds'`, e.A.Tenant); n != store.MaxRunningDomainTests {
		t.Errorf("the tenant has %d running tests, want %d", n, store.MaxRunningDomainTests)
	}
	// B's two places are its own.
	for i := 0; i < store.MaxRunningDomainTests; i++ {
		if err := e.tenant.WithTenant(e.ctx, e.B.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			if err := tx.QuotaLock(); err != nil {
				return err
			}
			_, w, err := tx.DomainTestCreate(store.DomainTestNew{Endpoint: e.B.Endpoint, QName: "b.example", QType: 28})
			if err == nil && !w.Yes() {
				t.Errorf("tenant B is refused place %d with A full", i+1)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}
