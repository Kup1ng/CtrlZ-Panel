package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/caps"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The race driver of the plans (docs/specs/p7-admin-ops.md 7.1): of the creators that race for the last places, exactly the free
// places are taken and the table never holds more than caps.MaxPlans.

func p7b4Drivers() map[string]func(*testing.T, *raceEnv) {
	return map[string]func(*testing.T, *raceEnv){
		"plans.count": drivePlansCount,
	}
}

func drivePlansCount(t *testing.T, e *raceEnv) {
	const free = 3
	have := e.count(t, `SELECT count(*) FROM ctrlz.plans`)
	fill := caps.MaxPlans - free - have
	if fill < 0 {
		t.Fatalf("the seed already holds %d plans", have)
	}
	e.exec(t, `INSERT INTO ctrlz.plans (name, description, is_default, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips,
  max_api_tokens, max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims)
SELECT 'filler-' || g, '', false, p.max_profiles, p.max_endpoints, p.max_clients_per_endpoint, p.max_authorized_ips, p.max_api_tokens,
  p.max_rules_per_request, p.max_rules_per_profile, p.max_wildcards_per_profile, p.max_realtime_sessions, p.max_publishes_per_hour, p.max_ip_claims
FROM ctrlz.plans p, generate_series(1, $1::int) g WHERE p.is_default`, fill)
	settle := newBarrier(spenders, 400*time.Millisecond)
	got := wins(t, spenders, func(i int, hold func()) (bool, error) {
		var w store.Won
		err := e.globalErr(e.admin, func(g store.GlobalTx) (err error) {
			hold()
			_, w, err = g.PlanInsert(store.PlanWriteIn{Name: fmt.Sprintf("race-%d", i), Limits: store.Limits{MaxProfiles: 1}})
			settle()
			return err
		})
		return w.Yes(), err
	})
	if got != free {
		t.Errorf("%d plans were created into %d free places", got, free)
	}
	if n := e.count(t, `SELECT count(*) FROM ctrlz.plans`); n != caps.MaxPlans {
		t.Errorf("the table holds %d plans, want %d", n, caps.MaxPlans)
	}
}
