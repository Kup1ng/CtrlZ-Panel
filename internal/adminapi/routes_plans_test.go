package adminapi

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The tests of the plan and caps routes (p7-admin-ops 7, T-563, T-336). They run against Postgres through the real handler, the real grants
// and the real triggers, as the node routes do.

type planDoc struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	IsDefault   bool   `json:"is_default"`
	Tenants     int    `json:"tenants"`
	MaxProfiles int    `json:"max_profiles"`
}

// planWithCap is a plan body that differs from planBody in the one limit a test reads back.
func planWithCap(name string, profiles int) map[string]any {
	b := planBody(name)
	b["max_profiles"] = profiles
	return b
}

func (r *rig) planIsDefault(t *testing.T, id string) bool {
	t.Helper()
	return r.count(t, `SELECT count(*) FROM ctrlz.plans WHERE id = $1 AND is_default`, id) == 1
}

// TestPlansFlow follows one plan through every route: made, listed, edited (and the job it queues), made the default, refused delete as the
// default and as a plan in use, and deleted.
func TestPlansFlow(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)

	// Create: never the default, listed with no tenants, one audit row with the limits.
	var made planDoc
	b.post("/plans", planWithCap("flow-plan", 5)).want(201, "").json(&made)
	if made.ID == "" || made.IsDefault || made.Tenants != 0 || made.MaxProfiles != 5 || made.Name != "flow-plan" {
		t.Fatalf("created plan %+v", made)
	}
	if r.auditCount(t, "plan.create") != 1 {
		t.Fatal("no audit row of the creation")
	}
	b.post("/plans", planWithCap("flow-plan", 6)).want(409, "conflict")

	var list struct {
		Items []planDoc `json:"items"`
	}
	b.get("/plans").want(200, "").json(&list)
	var defaults int
	found := false
	for _, p := range list.Items {
		if p.IsDefault {
			defaults++
		}
		found = found || p.ID == made.ID
	}
	if !found || defaults != 1 {
		t.Fatalf("the list holds the new plan: %v, defaults: %d", found, defaults)
	}

	// Update: the whole row. An edit that leaves max_clients_per_endpoint alone (a rename, another limit) queues no plan_change job, because
	// no tenant's compiled client cap can move with it (P7B4-r1-1).
	var upd planDoc
	body := planWithCap("flow-plan-2", 9)
	body["description"] = "Edited"
	b.put("/plans/"+made.ID, body).want(200, "").json(&upd)
	if upd.Name != "flow-plan-2" || upd.MaxProfiles != 9 || upd.Description != "Edited" {
		t.Fatalf("updated plan %+v", upd)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'plan_change'`); n != 0 {
		t.Fatalf("%d plan_change jobs after an edit that did not touch the client cap", n)
	}
	// An edit that moves it queues the job, and it names the plan.
	body["max_clients_per_endpoint"] = 8
	b.put("/plans/"+made.ID, body).want(200, "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'plan_change' AND state IN ('queued', 'running') AND params::text LIKE '%' || $1 || '%'`, made.ID); n != 1 {
		t.Fatalf("%d active plan_change jobs name the plan, want 1", n)
	}
	// A second such edit supersedes the unfinished job and keeps the plan of the first: one active job, naming both.
	var other planDoc
	b.post("/plans", planWithCap("flow-other", 3)).want(201, "").json(&other)
	moved := planWithCap("flow-other", 4)
	moved["max_clients_per_endpoint"] = 9
	b.put("/plans/"+other.ID, moved).want(200, "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'plan_change' AND state IN ('queued', 'running')`); n != 1 {
		t.Fatalf("%d active plan_change jobs, want 1", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'plan_change' AND state IN ('queued', 'running')
AND params::text LIKE '%' || $1 || '%' AND params::text LIKE '%' || $2 || '%'`, made.ID, other.ID); n != 1 {
		t.Fatal("the job that replaced the unfinished one lost its plan")
	}
	b.put("/plans/"+uuid.NewString(), planBody("nobody")).want(404, "not_found")
	b.put("/plans/"+made.ID, planBody("flow-other")).want(409, "conflict")

	// Make default: the old default is demoted in the same transaction, and the audit row says which it was.
	oldDefault := ""
	for _, p := range list.Items {
		if p.IsDefault {
			oldDefault = p.ID
		}
	}
	b.post("/plans/"+made.ID+":make-default", nil).want(200, "")
	if !r.planIsDefault(t, made.ID) || r.planIsDefault(t, oldDefault) {
		t.Fatal("the default marker did not move")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.plans WHERE is_default`); n != 1 {
		t.Fatalf("%d default plans", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'plan.default' AND params->>'previous' = $1`, oldDefault); n != 1 {
		t.Fatal("the audit row of the default does not name the plan it replaced")
	}
	b.post("/plans/"+uuid.NewString()+":make-default", nil).want(404, "not_found")

	// Delete: the default and a plan with accounts are refused by name; a free plan goes.
	b.call("DELETE", "/plans/"+made.ID, nil).want(409, "plan_default")
	b.call("DELETE", "/plans/"+oldDefault, nil).want(409, "plan_in_use")
	b.call("DELETE", "/plans/"+other.ID, nil).want(204, "")
	if r.auditCount(t, "plan.delete") != 1 {
		t.Fatal("no audit row of the delete")
	}
	b.call("DELETE", "/plans/"+other.ID, nil).want(404, "not_found")
}

// TestPlanCountIsCapped makes plans until the fiftieth place is taken, and the next is refused with plan_limit and no audit row.
func TestPlanCountIsCapped(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	for i := 0; ; i++ {
		have := r.count(t, `SELECT count(*) FROM ctrlz.plans`)
		if have >= 50 {
			break
		}
		b.post("/plans", planBody("cap-"+uuid.NewString()[:8])).want(201, "")
		if i > 60 {
			t.Fatal("never reached the cap")
		}
	}
	before := r.auditCount(t, "plan.create")
	b.post("/plans", planBody("one-too-many")).want(409, "plan_limit")
	if r.auditCount(t, "plan.create") != before {
		t.Fatal("a refused creation wrote an audit row")
	}
}

// TestPlanMaximaAreRefused: a limit above its maximum is a 400 from the schema, never a database error.
func TestPlanMaximaAreRefused(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	body := planBody("too-big")
	body["max_realtime_sessions"] = 21
	b.post("/plans", body).want(400, "bad_request")
	body = planBody("negative")
	body["max_profiles"] = -1
	b.post("/plans", body).want(400, "bad_request")
}

// TestTenantPlanAndCaps moves a tenant between plans and sets its own limits, and reads back what each route leaves: the row, the event with
// its reason and note, the audit row, and the recompile mark that follows the one compiled limit.
func TestTenantPlanAndCaps(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	A, B := r.env.A.Tenant.String(), r.env.B.Tenant.String()
	var target planDoc
	pb := planWithCap("move-to", 30)
	pb["max_clients_per_endpoint"] = 77
	b.post("/plans", pb).want(201, "").json(&target)

	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox WHERE tenant_id = $1`, A)
	var view struct {
		PlanID       string `json:"plan_id"`
		PlanName     string `json:"plan_name"`
		HasOverrides bool   `json:"has_overrides"`
		Limits       []struct {
			Key    string `json:"key"`
			Limit  int    `json:"limit"`
			Custom bool   `json:"custom"`
		} `json:"limits"`
	}
	r.plantClaim(t, r.env.A.Tenant, r.env.A.Endpoint, "198.51.100.77/32", "link")
	// The answer is the whole support page (INT22-r1-1): the same document GET /tenants/{id} gives, with the Endpoint and the claim the
	// tenant holds, so the web hook that caches the answer cannot replace the page's data with a stripped view.
	planAnswer := b.put("/tenants/"+A+"/plan", map[string]any{"plan_id": target.ID, "reason": "payment", "note": "upgrade by phone"}).want(200, "")
	planAnswer.json(&view)
	sameAsTheTenantPage(t, b, A, planAnswer)
	if view.PlanID != target.ID || view.PlanName != "move-to" {
		t.Fatalf("view %+v", view)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND plan_id = $2`, A, target.ID); n != 1 {
		t.Fatal("the tenant is not on the plan")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action = 'tenant.plan_change' AND reason = 'payment' AND note = 'upgrade by phone'`, A); n != 1 {
		t.Fatal("no event with the reason and the note")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.plan_change' AND target = $1`, "tenant:"+A); n != 1 {
		t.Fatal("no audit row of the plan change")
	}
	// The note never reaches the audit chain.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE params::text LIKE '%upgrade%'`); n != 0 {
		t.Fatal("the note is in an audit row")
	}
	// max_clients_per_endpoint moved with the plan, so the tenant's Endpoint records are marked for compilation.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, A); n != 1 {
		t.Fatalf("%d endpoint_set marks, want 1", n)
	}
	// The same plan again is still an act of an admin that is written, and it marks too: the read of the cap before the write is not locked, so
	// the route cannot know that a concurrent write did not move it in between (P7B4-r1-5). The compile of an unmoved cap writes nothing.
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox WHERE tenant_id = $1`, A)
	b.put("/tenants/"+A+"/plan", map[string]any{"plan_id": target.ID, "reason": "support"}).want(200, "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, A); n != 1 {
		t.Fatalf("%d endpoint_set marks for a repeated plan, want 1", n)
	}
	b.put("/tenants/"+A+"/plan", map[string]any{"plan_id": uuid.NewString(), "reason": "support"}).want(404, "not_found")
	b.put("/tenants/"+uuid.NewString()+"/plan", map[string]any{"plan_id": target.ID, "reason": "support"}).want(404, "not_found")
	b.put("/tenants/"+A+"/plan", map[string]any{"plan_id": target.ID, "reason": "because"}).want(400, "bad_request")

	// Entitlements: the whole row; a null follows the plan; the effective value is the own one.
	// 7.2: an own max_clients_per_endpoint is the one compiled limit, so PUT /entitlements marks endpoint_set for A (and for no other tenant). The
	// marks are cleared first so that a mark left by the plan calls above cannot satisfy the count.
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
	capsAnswer := b.put("/tenants/"+A+"/entitlements", entitlementsBody(map[string]any{"max_profiles": 7, "max_clients_per_endpoint": 10})).want(200, "")
	capsAnswer.json(&view)
	sameAsTheTenantPage(t, b, A, capsAnswer)
	if !view.HasOverrides {
		t.Fatal("has_overrides is false after an override")
	}
	for _, l := range view.Limits {
		switch l.Key {
		case "max_profiles":
			if l.Limit != 7 || !l.Custom {
				t.Fatalf("max_profiles %+v", l)
			}
		case "max_endpoints":
			if l.Custom {
				t.Fatalf("max_endpoints is custom: %+v", l)
			}
		}
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, A); n != 1 {
		t.Fatalf("%d endpoint_set marks after PUT /entitlements, want 1 (an own client cap moves the compiled record)", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id <> $1`, A); n != 0 {
		t.Fatalf("PUT /entitlements of A marked %d rows of other tenants", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.caps_change' AND params->'fields' @> '["max_profiles","max_clients_per_endpoint"]'::jsonb`); n != 1 {
		t.Fatal("the caps audit row does not name the two fields")
	}
	// All null again: the plan's values are back, and no own limit is left.
	b.put("/tenants/"+A+"/entitlements", entitlementsBody(nil)).want(200, "").json(&view)
	if view.HasOverrides {
		t.Fatal("has_overrides after clearing every override")
	}
	over := entitlementsBody(map[string]any{"max_realtime_sessions": 21})
	b.put("/tenants/"+A+"/entitlements", over).want(400, "bad_request")

	// Two tenants: everything above acted on A and left B as it was.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND plan_id = $2`, B, target.ID); n != 0 {
		t.Fatal("B moved to the plan with A")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action IN ('tenant.plan_change', 'tenant.caps_change')`, B); n != 0 {
		t.Fatal("B has an event of A's acts")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_entitlements WHERE tenant_id = $1 AND (max_profiles IS NOT NULL OR max_clients_per_endpoint IS NOT NULL)`, B); n != 0 {
		t.Fatal("B has A's own limits")
	}
}

// sameAsTheTenantPage fails unless the answer of a write is the document GET /tenants/{id} gives now, and unless that document is not the
// stripped one (an Endpoint and a claim are in it).
func sameAsTheTenantPage(t *testing.T, b *browser, tenant string, answer *aresp) {
	t.Helper()
	var got, want map[string]any
	answer.json(&got)
	b.get("/tenants/"+tenant).want(200, "").json(&want)
	// delete_undo_until is "seven days from this answer" on the database clock, so two reads differ by the time between them. It is in
	// both, the later read is not earlier, and then it is left out of the comparison of the rest.
	var ends [2]time.Time
	for i, doc := range []map[string]any{got, want} {
		text, _ := doc["delete_undo_until"].(string)
		at, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			t.Fatalf("delete_undo_until %q of an answer: %v", text, err)
		}
		ends[i] = at
		delete(doc, "delete_undo_until")
	}
	if d := ends[1].Sub(ends[0]); d < 0 || d > time.Minute {
		t.Fatalf("delete_undo_until moved by %v between the write and the read", d)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the answer of the write differs from the support page:\n answer %v\n page   %v", got, want)
	}
	if eps, _ := want["endpoints"].([]any); len(eps) == 0 {
		t.Fatal("the support page holds no Endpoint, so the comparison proves nothing")
	}
	if cl, _ := want["claims"].([]any); len(cl) == 0 {
		t.Fatal("the support page holds no claim, so the comparison proves nothing")
	}
}

// TestMergePlanJob keeps the plans of the job a new one replaces, once each and in a fixed order.
func TestMergePlanJob(t *testing.T) {
	a, b, c := uuid.MustParse("00000000-0000-7000-8000-000000000001"), uuid.MustParse("00000000-0000-7000-8000-000000000002"), uuid.MustParse("00000000-0000-7000-8000-000000000003")
	got, err := mergePlanJob(c, [][]byte{[]byte(`{"plans":["` + b.String() + `","` + a.String() + `"]}`), []byte(`{"plans":["` + a.String() + `"]}`), []byte(`not json`)})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"plans":["` + a.String() + `","` + b.String() + `","` + c.String() + `"]}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// TestCapFieldsChanged names a limit that moved to or from the plan's value and one that changed, and not one that stayed.
func TestCapFieldsChanged(t *testing.T) {
	five, six := 5, 6
	got := capFieldsChanged(store.LimitOverrides{MaxProfiles: &five, MaxEndpoints: &five, MaxIPClaims: &five},
		store.LimitOverrides{MaxProfiles: &five, MaxEndpoints: &six, MaxAPITokens: &five, MaxLogRowsPerDay: &six})
	var names []string
	for _, f := range got {
		names = append(names, string(f))
	}
	if strings.Join(names, ",") != "max_endpoints,max_api_tokens,max_ip_claims,max_log_rows_per_day" {
		t.Fatalf("fields %v", names)
	}
	if got := capFieldsChanged(store.LimitOverrides{}, store.LimitOverrides{}); got == nil || len(got) != 0 {
		t.Fatalf("no change must be an empty list, not %v", got)
	}
}

// P7B4-r2-3: an edit that sees the cap unmoved (so queues no job) and then finds, once it holds the row, that another edit moved it, must not
// write: it would put the old cap back with no plan_change job and leave every tenant compiled with the other edit's cap. It is answered
// 503 (repeat) and the row stays as the other edit left it.
func TestAPlanEditThatLostTheCapRaceIsToldToRepeat(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	var made planDoc
	b.post("/plans", planBody("race-cap")).want(201, "").json(&made)
	// The other edit has moved the cap from 7 to 11 and not committed. The rename below reads the committed 7, so it is "unmoved", and then
	// waits for the row.
	release := r.holdUpdate(t, `UPDATE ctrlz.plans SET max_clients_per_endpoint = 11 WHERE id = $1`, made.ID)
	done := make(chan *aresp, 1)
	go func() { done <- b.put("/plans/"+made.ID, planBody("race-cap-renamed")) }()
	r.waitBlocked(t)
	release()
	if res := <-done; res.Code != 503 {
		t.Fatalf("the edit that lost the cap race: %d %s, want 503", res.Code, res.Body)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.plans WHERE id = $1 AND name = 'race-cap' AND max_clients_per_endpoint = 11`, made.ID); n != 1 {
		t.Fatal("the lost edit wrote the row")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'plan_change'`); n != 0 {
		t.Fatalf("%d plan_change jobs from an edit that wrote nothing", n)
	}
}

// P7B4-r2-1: two cap-moving edits at once. The second inserts its plan_change job while the first's is uncommitted, waits on the one-active
// index and loses when the first commits. That is a lost race (503, repeat), not 409 conflict, and the repeat succeeds and supersedes the job.
func TestTwoCapMovingEditsAtOnceTellTheSecondToRepeat(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	var made planDoc
	b.post("/plans", planBody("race-jobs")).want(201, "").json(&made)
	// The first edit's job, inserted and not committed.
	release := r.holdUpdate(t, `INSERT INTO ctrlz.admin_jobs (kind, params) VALUES ('plan_change', '{"plans":[]}'::jsonb)`)
	moved := planBody("race-jobs")
	moved["max_clients_per_endpoint"] = 12
	done := make(chan *aresp, 1)
	go func() { done <- b.put("/plans/"+made.ID, moved) }()
	r.waitBlocked(t)
	release()
	if res := <-done; res.Code != 503 {
		t.Fatalf("the second cap-moving edit: %d %s, want 503", res.Code, res.Body)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.plans WHERE id = $1 AND max_clients_per_endpoint = 7`, made.ID); n != 1 {
		t.Fatal("the lost edit wrote the row")
	}
	b.put("/plans/"+made.ID, moved).want(200, "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'plan_change' AND state IN ('queued', 'running') AND params::text LIKE '%' || $1 || '%'`, made.ID); n != 1 {
		t.Fatalf("%d active plan_change jobs name the plan after the repeat, want 1", n)
	}
}

// TestTenantCapsEventAndBadReason is the gap of T-336 in 7.5: PUT /tenants/{id}/entitlements writes one tenant_admin_events row of
// `tenant.caps_change` with the reason and the note for A and none for B, keeps the note out of the audit chain (an audit row outlives the
// account, the note does not), and a reason outside the list is 400 with nothing written. It fails when the route drops AdminEventAdd (no row),
// writes the event under another tenant (B's count, A's count), puts the note into audit params, or reads the reason after the write.
func TestTenantCapsEventAndBadReason(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	A, B := r.env.A.Tenant.String(), r.env.B.Tenant.String()
	events := func(tenant string) int {
		return r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action = 'tenant.caps_change'`, tenant)
	}
	audits := func() int {
		return r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.caps_change'`)
	}

	body := entitlementsBody(map[string]any{"max_profiles": 7})
	body["reason"], body["note"] = "payment", "paid-by-phone-9f3"
	b.put("/tenants/"+A+"/entitlements", body).want(200, "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action = 'tenant.caps_change' AND reason = 'payment' AND note = 'paid-by-phone-9f3'`, A); n != 1 {
		t.Fatalf("%d caps events of A with the reason and the note, want 1", n)
	}
	if n := events(B); n != 0 {
		t.Fatalf("B has %d caps events of A's act", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE params::text LIKE '%paid-by-phone%'`); n != 0 {
		t.Fatal("the note is in an audit row")
	}
	if audits() != 1 {
		t.Fatalf("%d caps audit rows, want 1", audits())
	}

	// A reason that is not in the list is a bad request, and the own limit, the event and the audit row stay as they were.
	bad := entitlementsBody(map[string]any{"max_profiles": 9})
	bad["reason"] = "because"
	b.put("/tenants/"+A+"/entitlements", bad).want(400, "bad_request")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_entitlements WHERE tenant_id = $1 AND max_profiles = 7`, A); n != 1 {
		t.Fatal("the refused call moved A's own limit")
	}
	if events(A) != 1 || audits() != 1 || events(B) != 0 {
		t.Fatalf("the refused call wrote rows: %d events of A, %d of B, %d audit rows", events(A), events(B), audits())
	}
}
