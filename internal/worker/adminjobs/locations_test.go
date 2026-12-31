package adminjobs_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/adminjobs"
)

const (
	seedLoc1 = "00000000-0000-7000-8000-0000000000a1" // DE Frankfurt, the seed's location
	seedLoc2 = "00000000-0000-7000-8000-0000000000a2"
)

// config makes an enabled Xray config of a location on a node, as the admin route will; the database trigger makes the location
// available on the node.
func (r *rig) config(node, loc, tag string) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.node_location_configs (node_id, location_id, tag, fragment, schema_version) VALUES ($1, $2, $3, '{}'::jsonb, 'v26.11.9')`, node, loc, tag)
}

func (r *rig) defaultFlag(profile any) bool {
	r.t.Helper()
	return r.count(`SELECT count(*) FROM ctrlz.profile_options WHERE profile_id = $1 AND default_location_unavailable`, profile) == 1
}

// locations_changed (P4b 6.3): a profile's Default Rule that redirects to a location is flagged while the location is not on both
// nodes of the pair, the flag is cleared when it is, each tenant is judged against its own profile only, and a profile with a
// location target is marked for the compiler whenever availability moves.
func TestLocationsChangedFlagsAndClearsPerProfileAndMarksTheCompiler(t *testing.T) {
	r := newRig(t, adminjobs.Config{})
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `INSERT INTO ctrlz.locations (id, wire_id, country_code, city) VALUES ($1, 2, 'NL', 'Amsterdam')`, seedLoc2)
	// B's Default Rule redirects to the second location; A's stays on the seed's first.
	r.env.Exec(t, `UPDATE ctrlz.profile_options SET default_target_location_id = $2 WHERE profile_id = $1`, b.Profile, seedLoc2)
	// The first location is on node 1 only; the second on both.
	r.config(seedNode1, seedLoc1, "de-1")
	r.config(seedNode1, seedLoc2, "nl-1")
	r.config(seedNode2, seedLoc2, "nl-2")
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)

	id := r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	if n := r.runOnce(); n != 1 {
		t.Fatalf("ran %d jobs", n)
	}
	if state, _ := r.job(id); state != "done" {
		t.Fatalf("job state %s", state)
	}
	if !r.defaultFlag(a.Profile) {
		t.Error("A's Default Rule to a location on one node only was not flagged")
	}
	if r.defaultFlag(b.Profile) {
		t.Error("B's Default Rule to a location on both nodes was flagged")
	}
	for _, p := range []any{a.Profile, b.Profile} {
		if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE aggregate_type = 'profile' AND aggregate_id = $1`, p) == 0 {
			t.Errorf("profile %v holds a location target and was not marked", p)
		}
	}

	// The first location comes to node 2: A's flag is cleared, B's profile is judged again and stays clear.
	r.config(seedNode2, seedLoc1, "de-2")
	r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	r.runOnce()
	if r.defaultFlag(a.Profile) || r.defaultFlag(b.Profile) {
		t.Error("a flag stayed after the location was on both nodes")
	}

	// And leaves again: flagged again, for A only (B does not use it).
	r.env.Exec(t, `DELETE FROM ctrlz.node_location_configs WHERE node_id = $1 AND tag = 'de-2'`, seedNode2)
	r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	r.runOnce()
	if !r.defaultFlag(a.Profile) || r.defaultFlag(b.Profile) {
		t.Error("the flag did not follow the location back out")
	}
}

// p4b-proxy 13.1 (T404-loc-1): after a confirmed change of the global pair the profiles that lost a location are flagged exactly as
// after a delete of an exit, each tenant's own. The pair routes queue this job; here the change is the rows they write. Mutation
// caught: a job that judges availability on anything but the global pair as it is now.
func TestLocationsChangedFlagsEveryTenantAfterTheGlobalPairMoves(t *testing.T) {
	r := newRig(t, adminjobs.Config{})
	a, b := r.env.A, r.env.B
	r.config(seedNode1, seedLoc1, "de-1")
	r.config(seedNode2, seedLoc1, "de-2")
	r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	r.runOnce()
	if r.defaultFlag(a.Profile) || r.defaultFlag(b.Profile) {
		t.Fatal("a location on both nodes of the global pair was flagged")
	}

	// A node with no exit takes the place of node 2.
	var fresh, pair string
	r.env.Scan(t, `INSERT INTO ctrlz.nodes (slot, name, status, dns_advertised_ip) VALUES (3, 'node-3', 'active', '192.0.2.3') RETURNING id::text`, nil, &fresh)
	r.env.Scan(t, `UPDATE ctrlz.node_pairs SET fallback_node_id = $1::uuid WHERE id = (SELECT global_pair_id FROM ctrlz.public_settings) RETURNING id::text`, []any{fresh}, &pair)
	r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	r.runOnce()
	if !r.defaultFlag(a.Profile) || !r.defaultFlag(b.Profile) {
		t.Error("a profile that lost its location to the new pair was not flagged")
	}
}

// T404-loc-2: nothing but locations_changed carries a change of availability into the flags, so five runs lost to a lock race do not end
// it: it stays running, an admin is told once, and the sixth run finishes it. Mutation caught: the kind left out of p4Kind (the job ends
// failed after the fifth run, with no alert).
func TestLocationsChangedSurvivesFiveLostLockRacesAndAlerts(t *testing.T) {
	calls := 0
	r := newRig(t, adminjobs.Config{Backoff: []time.Duration{time.Nanosecond}, Handlers: map[string]adminjobs.Handler{
		adminjobs.KindLocationsChanged: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) {
			calls++
			if calls <= 5 {
				return nil, store.ErrRetry
			}
			return adminjobs.LocationsProgress{}, nil
		},
	}})
	id := r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	for i := 0; i < 5; i++ {
		_, _ = r.runner.RunOnce(r.env.Ctx)
		time.Sleep(2 * time.Millisecond)
	}
	if state, _ := r.job(id); state != "running" || calls != 5 {
		t.Fatalf("the job is %s after %d runs of lost races, want running after 5", state, calls)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'locations_changed' AND params ->> 'reason' = 'job_stuck'`); n != 1 {
		t.Errorf("%d job_stuck alerts, want 1", n)
	}
	_, _ = r.runner.RunOnce(r.env.Ctx)
	if state, _ := r.job(id); state != "done" {
		t.Errorf("the job is %s after the race cleared, want done", state)
	}
	// Mutation caught: no close after a job that recovered, or a worker_alert_close that does not take the kind (0219).
	if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'locations_changed' AND resolved_at IS NULL`); n != 0 {
		t.Errorf("%d locations_changed alerts are still open after the job is done", n)
	}
}

// A stuck job that a newer change replaces between two runs is never picked up again, so the newer one closes its alert when it has
// walked every tenant. Mutation caught: the close only in the run of the job itself (the alert stays open for ever).
//
// The close takes that one alert and no other (GP-X-3): the job_failed alert of an earlier job waits for an admin, and a stuck job of
// another kind keeps its alert and stays remembered. Mutations caught: a close by kind of alert and not by job; the kind no longer
// compared, which forgets the other job, so that it runs again before its backoff is over.
func TestANewerLocationsJobClosesTheStuckAlertOfTheOneItReplaced(t *testing.T) {
	fault := errors.New("the walk broke")
	planRuns := 0
	// The clock is the test's, so that a job still backing off can be told from one that was forgotten.
	clock := time.Now()
	r := newRig(t, adminjobs.Config{MaxFailures: 2, Backoff: []time.Duration{time.Minute}, Now: func() time.Time { return clock },
		Handlers: map[string]adminjobs.Handler{
			adminjobs.KindLocationsChanged: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) {
				if fault != nil {
					return nil, fault
				}
				return adminjobs.LocationsProgress{}, nil
			},
			adminjobs.KindPlanChange: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) {
				planRuns++
				return nil, store.ErrRetry
			},
		}})
	twoRuns := func() {
		for i := 0; i < 2; i++ {
			clock = clock.Add(2 * time.Minute)
			_, _ = r.runner.RunOnce(r.env.Ctx)
		}
	}
	const open = `SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'reason' = $2 AND resolved_at IS NULL`
	alerts := func(when, kind, reason string, want int) {
		t.Helper()
		if n := r.count(open, kind, reason); n != want {
			t.Fatalf("%s: %d open %s alerts of %s, want %d", when, n, reason, kind, want)
		}
	}

	r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	twoRuns()
	alerts("after the failed job", adminjobs.KindLocationsChanged, "job_failed", 1)

	fault = store.ErrRetry
	r.queue(adminjobs.KindPlanChange, map[string]string{})
	r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	twoRuns()
	alerts("before the newer job", adminjobs.KindLocationsChanged, "job_stuck", 1)
	alerts("before the newer job", adminjobs.KindPlanChange, "job_stuck", 1)

	if err := r.admin.WithGlobal(r.env.Ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.AdminJobsSupersede(adminjobs.KindLocationsChanged)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fault = nil
	next := r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	_, _ = r.runner.RunOnce(r.env.Ctx) // the clock stands: the plan job is still backing off
	if state, _ := r.job(next); state != "done" {
		t.Fatalf("the newer job is %s, want done", state)
	}
	alerts("after the newer job", adminjobs.KindLocationsChanged, "job_stuck", 0)
	alerts("after the newer job", adminjobs.KindLocationsChanged, "job_failed", 1)
	alerts("after the newer job", adminjobs.KindPlanChange, "job_stuck", 1)
	ran := planRuns
	_, _ = r.runner.RunOnce(r.env.Ctx)
	if planRuns != ran {
		t.Error("the stuck job of the other kind ran before its backoff was over, so the newer job made the worker forget it")
	}
}

// A walk that fails for another reason does end, and says so. Mutation caught: locations_changed outside p4Kind (no job_failed alert).
func TestLocationsChangedThatFailsOtherwiseRaisesAnAlert(t *testing.T) {
	r := newRig(t, adminjobs.Config{MaxFailures: 2, Backoff: []time.Duration{time.Nanosecond}, Handlers: map[string]adminjobs.Handler{
		adminjobs.KindLocationsChanged: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) {
			return nil, errors.New("the walk broke")
		},
	}})
	id := r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	for i := 0; i < 3; i++ {
		_, _ = r.runner.RunOnce(r.env.Ctx)
		time.Sleep(2 * time.Millisecond)
	}
	if state, _ := r.job(id); state != "failed" {
		t.Errorf("the job ended as %s, want failed", state)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'locations_changed' AND params ->> 'reason' = 'job_failed'`); n != 1 {
		t.Errorf("%d job_failed alerts, want 1", n)
	}
}
