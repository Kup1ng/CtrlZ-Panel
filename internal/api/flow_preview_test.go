package api

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The filter mode preview routes (docs/specs/p5-analytics.md 9.1, 9.3; T-151 to T-153). The worker's side is in
// internal/worker/preview/dbtest; here the job is ended by hand, as the worker would, so what the routes ask and answer is the test.
//
// The catalogue seed gives each tenant one queued job on its profile and the filter `ads-trackers` at `strict`, the tenant's one place,
// so a test frees it first.

const previewDoneResult = `{"from_mode":"strict","to_mode":"balanced","from":1,"to":2,"catalog_version":0,"truncated":false,"names":1,"queries":2,
"changed":1,"changed_queries":2,"share":1,"decided_by_rule":0,"items_truncated":false,"covered_share":0.9,"reasons":[],
"items":[{"name":"a.example","qtype":1,"queries":2,"before":{"action":"block","stage":"filter"},"after":{"action":"bypass","stage":"default"},"approximate":false}],
"series":[{"t":1,"queries":2}]}`

func previewPath(profile uuid.UUID) string {
	return "/profiles/" + profile.String() + "/filters/ads-trackers/preview"
}

type previewAnswer struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Stale  bool   `json:"stale"`
	Error  string `json:"error"`
	Result *struct {
		Changed uint64 `json:"changed"`
		Items   []struct {
			Name string `json:"name"`
		} `json:"items"`
	} `json:"result"`
}

// endSeedJob ends the seeded job of a tenant, which frees its one place.
func endSeedJob(f *frig, tenant uuid.UUID) {
	f.env.Exec(f.t, `UPDATE ctrlz.filter_preview_jobs SET status = 'done' WHERE tenant_id = $1`, tenant)
}

func TestAPreviewIsAskedCheckedAndQueuedOnce(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	endSeedJob(f, A.Tenant)
	a := f.makeSession(A.Tenant, A.User)
	ask := func(target string, days int) *resp {
		return a.post(previewPath(A.Profile), map[string]any{"target_mode": target, "window_days": days})
	}

	// What the route refuses: another tenant's profile and a filter that does not exist are 404; the state the filter is in, a mode it
	// does not have, `on` for a filter that has several, and a window the retention does not cover are 422 with their field.
	b := f.makeSession(B.Tenant, B.User)
	b.post(previewPath(A.Profile), map[string]any{"target_mode": "balanced", "window_days": 1}).want(404, "not_found")
	a.post("/profiles/"+A.Profile.String()+"/filters/no-such-filter/preview", map[string]any{"target_mode": "off", "window_days": 1}).want(404, "not_found")
	for name, c := range map[string]struct {
		target string
		days   int
		field  string
	}{
		"the mode it is in":                {"strict", 1, "/target_mode"},
		"a mode it does not have":          {"wild", 1, "/target_mode"},
		"on for a filter that has several": {"on", 1, "/target_mode"},
	} {
		got := ask(c.target, c.days)
		got.want(422, "validation_failed")
		if !containsField(got.Body, c.field) {
			t.Errorf("%s: %s", name, got.Body)
		}
	}
	f.env.Exec(t, `UPDATE ctrlz.tenants SET raw_retention_days = 3 WHERE id = $1`, A.Tenant)
	got := ask("balanced", 5)
	got.want(422, "validation_failed")
	if !containsField(got.Body, "/window_days") {
		t.Errorf("window: %s", got.Body)
	}
	f.env.Exec(t, `UPDATE ctrlz.tenants SET raw_retention_days = 7 WHERE id = $1`, A.Tenant)
	if got := ask("balanced", 8); got.Code != 422 && got.Code != 400 {
		t.Errorf("a window of 8 days: %d %s", got.Code, got.Body)
	}

	// No Endpoint of the profile logs at the Full level: nothing to judge.
	f.env.Exec(t, `UPDATE ctrlz.endpoints SET analytics_level = 'some' WHERE tenant_id = $1`, A.Tenant)
	ask("balanced", 1).want(409, "preview_unavailable")
	f.env.Exec(t, `UPDATE ctrlz.endpoints SET analytics_level = 'full' WHERE tenant_id = $1`, A.Tenant)
	if n := f.count(`SELECT count(*) FROM ctrlz.filter_preview_jobs WHERE tenant_id = $1 AND status = 'queued'`, A.Tenant); n != 0 {
		t.Fatalf("a refused ask queued %d jobs", n)
	}

	// A good ask queues a job and its outbox row; a second is job_running until the first ends.
	var first struct {
		JobID string `json:"job_id"`
	}
	ask("balanced", 2).want(202, "").json(&first)
	if n := f.count(`SELECT count(*) FROM ctrlz.job_outbox WHERE tenant_id = $1 AND kind = 'filter_preview' AND args->>'job_id' = $2`, A.Tenant, first.JobID); n != 1 {
		t.Fatalf("%d outbox rows for the job", n)
	}
	var from, to string
	var days int
	f.env.Scan(t, `SELECT from_mode, to_mode, window_days FROM ctrlz.filter_preview_jobs WHERE id = $1`, []any{first.JobID}, &from, &to, &days)
	if from != "strict" || to != "balanced" || days != 2 {
		t.Fatalf("the job is %q to %q over %d days", from, to, days)
	}
	ask("relaxed", 1).want(409, "job_running")
	// Another tenant's place is its own.
	endSeedJob(f, B.Tenant)
	b.post(previewPath(B.Profile), map[string]any{"target_mode": "balanced", "window_days": 1}).want(202, "")
	f.env.Exec(t, `UPDATE ctrlz.filter_preview_jobs SET status = 'failed', error = 'internal' WHERE id = $1`, first.JobID)
	ask("off", 1).want(202, "")
}

// A preview writes no profile content, so it runs on a locked profile (P2 7.3).
func TestAPreviewRunsOnALockedProfile(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	endSeedJob(f, A.Tenant)
	f.env.Exec(t, `UPDATE ctrlz.profiles SET lock_state = 'locked', lock_password_hash = 'x', locked_by = $3, locked_at = now() WHERE tenant_id = $1 AND id = $2`, A.Tenant, A.Profile, A.User)
	a := f.makeSession(A.Tenant, A.User)
	a.post(previewPath(A.Profile), map[string]any{"target_mode": "off", "window_days": 1}).want(202, "")
}

// The state of a job: queued, then done with its result, and stale by each of the three causes of 9.2 step 6.
func TestAPreviewJobIsReadWithItsResultOrStale(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	endSeedJob(f, A.Tenant)
	a := f.makeSession(A.Tenant, A.User)
	var started struct {
		JobID string `json:"job_id"`
	}
	a.post(previewPath(A.Profile), map[string]any{"target_mode": "balanced", "window_days": 1}).want(202, "").json(&started)
	path := previewPath(A.Profile) + "/" + started.JobID
	var got previewAnswer
	a.get(path).want(200, "").json(&got)
	if got.Status != "queued" || got.Stale || got.Result != nil || got.ID != started.JobID {
		t.Fatalf("a queued job: %+v", got)
	}

	// The worker's end: done at the profile's version, with the result row.
	finish := func() {
		f.env.Exec(t, `DELETE FROM ctrlz.filter_preview_results WHERE job_id = $1`, started.JobID)
		f.env.Exec(t, `UPDATE ctrlz.filter_preview_jobs SET status = 'done', covered_share = 0.9,
			profile_version = (SELECT version FROM ctrlz.profiles WHERE tenant_id = $1 AND id = $2) WHERE id = $3`, A.Tenant, A.Profile, started.JobID)
		f.env.Exec(t, `INSERT INTO ctrlz.filter_preview_results (tenant_id, job_id, result) VALUES ($1, $2, $3::jsonb)`, A.Tenant, started.JobID, previewDoneResult)
	}
	finish()
	got = previewAnswer{}
	a.get(path).want(200, "").json(&got)
	if got.Status != "done" || got.Stale || got.Result == nil || got.Result.Changed != 1 || len(got.Result.Items) != 1 || got.Result.Items[0].Name != "a.example" {
		t.Fatalf("a done job: %+v", got)
	}

	stale := func(why string) {
		t.Helper()
		got = previewAnswer{}
		a.get(path).want(200, "").json(&got)
		if got.Status != "done" || !got.Stale || got.Result != nil {
			t.Fatalf("%s: %+v", why, got)
		}
	}
	// The profile changed.
	f.env.Exec(t, `UPDATE ctrlz.profiles SET version = version + 1 WHERE tenant_id = $1 AND id = $2`, A.Tenant, A.Profile)
	stale("a new version of the profile")
	finish()
	// A Clear or a decrease hid rows after the job was asked for. The floor the seed made is older than the job and is no cause.
	f.env.Exec(t, `INSERT INTO ctrlz.analytics_read_floors (tenant_id, scope, set_at) VALUES ($1, 'all', now() + interval '1 minute')`, A.Tenant)
	stale("a floor written after the job")
	f.env.Exec(t, `DELETE FROM ctrlz.analytics_read_floors WHERE tenant_id = $1 AND endpoint_id IS NULL`, A.Tenant)
	got = previewAnswer{}
	a.get(path).want(200, "").json(&got)
	if got.Stale || got.Result == nil {
		t.Fatalf("a floor older than the job is no cause: %+v", got)
	}
	// The result is gone (an hour, or a crash of the database that emptied the unlogged table).
	f.env.Exec(t, `DELETE FROM ctrlz.filter_preview_results WHERE job_id = $1`, started.JobID)
	stale("no result row")

	// Ids that do not fit the path are ids that do not exist: another profile, another filter, another tenant's job and session.
	a.get("/profiles/"+A.Profile2.String()+"/filters/ads-trackers/preview/"+started.JobID).want(404, "not_found")
	a.get("/profiles/"+A.Profile.String()+"/filters/malware/preview/"+started.JobID).want(404, "not_found")
	a.get(previewPath(A.Profile)+"/"+uuid.NewString()).want(404, "not_found")
	f.makeSession(B.Tenant, B.User).get(path).want(404, "not_found")
	f.makeSession(B.Tenant, B.User).get(previewPath(B.Profile)+"/"+started.JobID).want(404, "not_found")
}

// 20 a day for the tenant, whichever session asks; the next day it is back.
func TestAPreviewHasADayBudgetPerTenant(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	endSeedJob(f, A.Tenant)
	a := f.makeSession(A.Tenant, A.User)
	ask := func(c *client) *resp {
		f.ck.add(2 * time.Second)
		return c.post(previewPath(A.Profile), map[string]any{"target_mode": "balanced", "window_days": 1})
	}
	free := func() {
		f.env.Exec(t, `UPDATE ctrlz.filter_preview_jobs SET status = 'failed', error = 'internal' WHERE tenant_id = $1 AND status = 'queued'`, A.Tenant)
	}
	for i := 0; i < 20; i++ {
		ask(a).want(202, "")
		free()
	}
	ask(a).want(429, "rate_limited")
	ask(f.makeSession(A.Tenant, A.User)).want(429, "rate_limited")
	f.ck.add(25 * time.Hour)
	ask(f.makeSession(A.Tenant, A.User)).want(202, "")
}

// containsField says an error body names the field.
func containsField(body []byte, field string) bool {
	return bytes.Contains(body, []byte(`"`+field+`"`))
}
