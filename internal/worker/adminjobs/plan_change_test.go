package adminjobs_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/adminjobs"
)

// plan makes a plan with the default plan's limits and returns its id.
func (r *rig) plan(name string) string {
	r.t.Helper()
	var id string
	r.env.Scan(r.t, `INSERT INTO ctrlz.plans (name, description, is_default, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens,
  max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims)
SELECT $1::text, '', false, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens, max_rules_per_request,
  max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims FROM ctrlz.plans WHERE is_default RETURNING id::text`, []any{name}, &id)
	return id
}

// plan_change (P7 7.2): every tenant of the plans the job names is marked for the compiler's endpoint_set, and no tenant of another plan is.
// The job pages one tenant at a time here (Page is 1), so the paging by id is exercised, and a plan the job does not name is left alone.
func TestPlanChangeMarksTheTenantsOfTheNamedPlansOnly(t *testing.T) {
	r := newRig(t, adminjobs.Config{})
	a, b := r.env.A, r.env.B
	named, other := r.plan("named"), r.plan("other")
	r.env.Exec(t, `UPDATE ctrlz.tenants SET plan_id = $2 WHERE id = $1`, a.Tenant, named)
	r.env.Exec(t, `UPDATE ctrlz.tenants SET plan_id = $2 WHERE id = $1`, b.Tenant, other)
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)

	id := r.queue(adminjobs.KindPlanChange, map[string][]string{"plans": {named}})
	if n := r.runOnce(); n != 1 {
		t.Fatalf("ran %d jobs", n)
	}
	state, progress := r.job(id)
	if state != "done" || progress["tenants"] != float64(1) || progress["plans"] != float64(1) {
		t.Fatalf("job %s, progress %v", state, progress)
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set' AND aggregate_id = $1`, a.Tenant) != 1 {
		t.Error("A is on the named plan and was not marked")
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, b.Tenant) != 0 {
		t.Error("B is on another plan and was marked")
	}

	// Run again: the mark is idempotent, so a repeated walk adds no row.
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
	id = r.queue(adminjobs.KindPlanChange, map[string][]string{"plans": {named, other}})
	r.runOnce()
	if state, _ := r.job(id); state != "done" {
		t.Fatalf("job %s", state)
	}
	if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE aggregate_type = 'endpoint_set'`) != 2 {
		t.Error("both plans were named and both tenants should be marked once")
	}
}

// A job with no plan, or with parameters that are not ours, cannot be run again to any use: it ends as failed at once.
func TestPlanChangeWithBadParametersFails(t *testing.T) {
	r := newRig(t, adminjobs.Config{})
	id := r.queue(adminjobs.KindPlanChange, map[string][]string{"plans": {}})
	_, _ = r.runner.RunOnce(r.env.Ctx)
	if state, _ := r.job(id); state != "failed" {
		t.Fatalf("job %s", state)
	}
}

// P7B4-r1-2: plan_change is the only carrier of a plan's new client cap to its tenants, so a walk that keeps losing lock races or its connection
// is not given up, and an admin is told; a walk that fails otherwise ends as failed with an alert.
func TestAPlanChangeThatKeepsLosingRacesStaysRunningAndAlertsOnce(t *testing.T) {
	calls := 0
	r := newRig(t, adminjobs.Config{MaxFailures: 2, Backoff: []time.Duration{time.Nanosecond}, Handlers: map[string]adminjobs.Handler{
		adminjobs.KindPlanChange: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) {
			calls++
			return nil, store.ErrRetry
		},
	}})
	id := r.queue(adminjobs.KindPlanChange, map[string][]string{"plans": {r.plan("racing")}})
	for i := 0; i < 5; i++ {
		_, _ = r.runner.RunOnce(r.env.Ctx)
		time.Sleep(2 * time.Millisecond)
	}
	if state, _ := r.job(id); state != "running" || calls < 3 {
		t.Errorf("the plan change ended as %s after %d runs of lost races", state, calls)
	}
	if r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'plan_change' AND params ->> 'reason' = 'job_stuck'`) != 1 {
		t.Error("no single alert for the stuck plan change")
	}
}

// P7B4-r2-3: a plan change whose walk fails for another reason than a lost race or a lost connection ends as failed after its runs, with one
// job_failed alert and none for a stuck job.
func TestAPlanChangeThatFailsOtherwiseEndsFailedWithOneAlert(t *testing.T) {
	r := newRig(t, adminjobs.Config{MaxFailures: 2, Backoff: []time.Duration{time.Nanosecond}, Handlers: map[string]adminjobs.Handler{
		adminjobs.KindPlanChange: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) {
			return nil, errors.New("the walk broke")
		},
	}})
	id := r.queue(adminjobs.KindPlanChange, map[string][]string{"plans": {r.plan("broken")}})
	for i := 0; i < 5; i++ {
		_, _ = r.runner.RunOnce(r.env.Ctx)
		time.Sleep(2 * time.Millisecond)
	}
	if state, _ := r.job(id); state != "failed" {
		t.Errorf("the plan change ended as %s, want failed", state)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'plan_change' AND params ->> 'reason' = 'job_failed'`); n != 1 {
		t.Errorf("%d job_failed alerts, want 1", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'plan_change' AND params ->> 'reason' = 'job_stuck'`); n != 0 {
		t.Errorf("%d job_stuck alerts for a job that failed", n)
	}
}

// P7B2F: the stuck alert names a condition, a walk that loses races. When the same job then finishes, the worker closes that alert itself
// (worker_alert_close lists plan_change since 0164); an alert left open would send an admin to a job that is done. A job that ends failed
// keeps its job_failed alert for an admin to acknowledge, so the close touches the stuck one only.
func TestAPlanChangeThatRecoversClosesItsStuckAlert(t *testing.T) {
	calls := 0
	r := newRig(t, adminjobs.Config{MaxFailures: 2, Backoff: []time.Duration{time.Nanosecond}, Handlers: map[string]adminjobs.Handler{
		adminjobs.KindPlanChange: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) {
			calls++
			if calls <= 2 {
				return nil, store.ErrRetry
			}
			return map[string]int{"tenants": 0}, nil
		},
	}})
	id := r.queue(adminjobs.KindPlanChange, map[string][]string{"plans": {r.plan("recovering")}})
	for i := 0; i < 8; i++ {
		_, _ = r.runner.RunOnce(r.env.Ctx)
		time.Sleep(2 * time.Millisecond)
	}
	if state, _ := r.job(id); state != "done" {
		t.Fatalf("the plan change ended as %s after %d runs, want done", state, calls)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'plan_change' AND params ->> 'reason' = 'job_stuck'`); n != 1 {
		t.Fatalf("%d stuck alerts were raised, want 1 (the test would prove nothing without it)", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'plan_change' AND resolved_at IS NULL`); n != 0 {
		t.Errorf("%d plan_change alerts are still open after the job is done", n)
	}
}

// P7B2F-r1-2: a walk that raised job_stuck and is then superseded by a newer edit ends through the superseded branch, not through
// "done". The newer job has another id, so only this branch can close the alert of the old one. Both kinds whose alert the worker ends
// are run; mutation caught: either kind left out of that branch.
func TestASupersededPlanChangeClosesItsStuckAlert(t *testing.T) {
	for _, kind := range []string{adminjobs.KindPlanChange, adminjobs.KindLocationsChanged} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			r := newRig(t, adminjobs.Config{MaxFailures: 2, Backoff: []time.Duration{time.Nanosecond}, Handlers: map[string]adminjobs.Handler{
				kind: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) {
					calls++
					if calls <= 2 {
						return nil, store.ErrRetry
					}
					return nil, adminjobs.ErrSuperseded
				},
			}})
			// The handler is replaced, so the parameters are never read.
			r.queue(kind, map[string]string{})
			for i := 0; i < 8 && calls < 3; i++ {
				_, _ = r.runner.RunOnce(r.env.Ctx)
				time.Sleep(2 * time.Millisecond)
			}
			if calls < 3 {
				t.Fatalf("the handler ran %d times, want the third (the superseded one)", calls)
			}
			if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'reason' = 'job_stuck'`, kind); n != 1 {
				t.Fatalf("%d stuck alerts were raised, want 1 (the test would prove nothing without it)", n)
			}
			if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND resolved_at IS NULL`, kind); n != 0 {
				t.Errorf("%d %s alerts are still open after the job was superseded", n, kind)
			}
		})
	}
}

// GP-X-1: a job that raised job_stuck can also end as failed, or be superseded between the reading of the job list and its start.
// Neither run reaches "done" or the superseded walk, so each has to close the alert itself. Mutations caught: either close left out.
func TestAStuckJobThatEndsClosesItsStuckAlert(t *testing.T) {
	for _, kind := range []string{adminjobs.KindPlanChange, adminjobs.KindLocationsChanged} {
		for _, end := range []string{"failed", "superseded before its start"} {
			t.Run(kind+"/"+end, func(t *testing.T) {
				var r *rig
				fault := store.ErrRetry
				supersede := false
				r = newRig(t, adminjobs.Config{MaxFailures: 2, Backoff: []time.Duration{time.Nanosecond},
					BeforeStart: func(store.AdminJob) {
						if !supersede {
							return
						}
						if err := r.admin.WithGlobal(r.env.Ctx, store.TxOpts{}, func(g store.GlobalTx) error {
							_, err := g.AdminJobsSupersede(kind)
							return err
						}); err != nil {
							t.Fatal(err)
						}
					},
					Handlers: map[string]adminjobs.Handler{
						kind: func(context.Context, store.AdminJob, adminjobs.Report) (any, error) { return nil, fault },
					}})
				id := r.queue(kind, map[string]string{})
				for i := 0; i < 2; i++ {
					_, _ = r.runner.RunOnce(r.env.Ctx)
					time.Sleep(2 * time.Millisecond)
				}
				const stuck = `SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'reason' = 'job_stuck' AND resolved_at IS NULL`
				if n := r.count(stuck, kind); n != 1 {
					t.Fatalf("%d open stuck alerts, want 1 (the test would prove nothing without it)", n)
				}
				wantFailedAlerts := 0
				if end == "failed" {
					fault, wantFailedAlerts = errors.New("the walk broke"), 1
				} else {
					supersede = true
				}
				_, _ = r.runner.RunOnce(r.env.Ctx)
				if state, _ := r.job(id); state != "failed" {
					t.Fatalf("the job is %s, want failed", state)
				}
				if n := r.count(stuck, kind); n != 0 {
					t.Errorf("%d job_stuck alerts are still open after the job ended", n)
				}
				if n := r.count(`SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'reason' = 'job_failed' AND resolved_at IS NULL`, kind); n != wantFailedAlerts {
					t.Errorf("%d open job_failed alerts, want %d", n, wantFailedAlerts)
				}
			})
		}
	}
}
