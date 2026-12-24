package api

import (
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
)

// The isolation fixtures of the filter mode preview routes (docs/specs/p5-analytics.md 9.1, 11.1, rule isolation-success-coverage). They
// are in a file of their own, as the block page's are.
//
// The seed gives each tenant one queued preview job on its profile and the filter `ads-trackers` (strict), which is also the tenant's one
// place for a job: a start needs the place free, so its Arrange ends the seed's job. Reset puts the two tables back (isolation.contentTables).
func (e *isoEnv) previewFixtures() map[string]isolation.Fixture {
	f := e.f
	var job [2]uuid.UUID
	seed := func(w isolation.Who) (tenant, profile uuid.UUID) {
		if w == isolation.A {
			return f.env.A.Tenant, f.env.A.Profile
		}
		return f.env.B.Tenant, f.env.B.Profile
	}
	b := func() *tn { return e.n[isolation.B] }
	base := func(w isolation.Who) {
		tenant, _ := seed(w)
		n := e.n[w]
		n.sess = e.session(n, false)
		f.env.Scan(f.t, `SELECT id FROM ctrlz.filter_preview_jobs WHERE tenant_id = $1`, []any{tenant}, &job[w])
		n.note(job[w].String())
	}
	free := func(w isolation.Who) {
		base(w)
		tenant, _ := seed(w)
		f.env.Exec(f.t, `UPDATE ctrlz.filter_preview_jobs SET status = 'done' WHERE tenant_id = $1`, tenant)
	}
	path := func(w isolation.Who) string {
		_, profile := seed(w)
		return "/profiles/" + profile.String() + "/filters/ads-trackers/preview"
	}
	body := map[string]any{"target_mode": "balanced", "window_days": 1}

	return map[string]isolation.Fixture{
		// The one place the start takes an id is the profile in the path: A's profile is a 404 for B, and nothing is queued.
		"startFilterPreview": {Effect: isolation.Changes, Status: 202, Arrange: free,
			Call:        func() isolation.Result { return result(b().sess.post(path(isolation.B), e.forged(body))) },
			CrossStatus: 404,
			Cross:       func() isolation.Result { return result(b().sess.post(path(isolation.A), body)) }},
		// The two places a read takes a row id are the profile and the job, sorted: the profile first. Each of A's ids is a 404 for B,
		// and so is B's job under A's profile, which the job row does not name.
		"getFilterPreview": {Effect: isolation.Shows, Status: 200, Arrange: base,
			Sees: func() []string { return []string{job[isolation.B].String()} },
			Call: func() isolation.Result {
				return result(b().sess.get(path(isolation.B) + "/" + job[isolation.B].String()))
			},
			CrossStatus: 404,
			Cross: func() isolation.Result {
				return result(b().sess.get(path(isolation.A) + "/" + job[isolation.B].String()))
			},
			CrossAt: map[string]func() isolation.Result{
				"path:job_id": func() isolation.Result {
					return result(b().sess.get(path(isolation.B) + "/" + job[isolation.A].String()))
				},
			}},
	}
}
