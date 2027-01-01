package adminapi

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The flow tests of package B5 (p7-admin-ops 8.1, 8.2, 8.3): announcements, the maintenance banner and the feedback inbox. They drive the
// real routes over one database. Two tenants are made in every test that reads a tenant's rows, because the guarantee of 13.1 is that an id
// of one tenant never opens a row of the other.

func ts(d time.Duration) string { return time.Now().UTC().Add(d).Format(time.RFC3339) }

type annOut struct {
	ID        uuid.UUID  `json:"id"`
	Audience  string     `json:"audience"`
	State     string     `json:"state"`
	Banner    bool       `json:"banner"`
	Severity  string     `json:"severity"`
	StartsAt  time.Time  `json:"starts_at"`
	EndsAt    *time.Time `json:"ends_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
}

func annBody(audience string, extra map[string]any) map[string]any {
	b := map[string]any{"audience": audience, "severity": "info", "banner": true, "title": "Planned work", "body": "The panel is read only tonight.", "starts_at": ts(-time.Minute)}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func (r *rig) annCount(t *testing.T) int {
	return r.count(t, `SELECT count(*) FROM ctrlz.announcements WHERE cancelled_at IS NULL AND (ends_at IS NULL OR ends_at > now())`)
}

// visibleTo is what the tenant's own read of the announcements reaches: the function the tenant role is given, run with the tenant set.
func (r *rig) visibleTo(t *testing.T, tenant uuid.UUID) []string {
	t.Helper()
	var out []string
	r.env.Scan(t, `SELECT coalesce(array_agg(a.body ORDER BY a.body), '{}') FROM (SELECT set_config('ctrlz.tenant_id', $1, true)) c, LATERAL ctrlz_fn.announcements_for_tenant() a`, []any{tenant.String()}, &out)
	return out
}

func TestAnnouncementLifecycle(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.clearNoticeSeed(t)

	// Validation: a start in the past, an end before the start, a plan with no plan_id, a tenant id on an "all".
	b.post("/announcements", annBody("all", map[string]any{"starts_at": ts(-2 * time.Hour)})).want(422, "validation_failed")
	b.post("/announcements", annBody("all", map[string]any{"ends_at": ts(-2 * time.Minute)})).want(422, "validation_failed")
	b.post("/announcements", annBody("plan", nil)).want(422, "validation_failed")
	b.post("/announcements", annBody("all", map[string]any{"tenant_id": uuid.NewString()})).want(422, "validation_failed")
	b.post("/announcements", annBody("tenant", map[string]any{"tenant_id": uuid.NewString()})).want(404, "not_found")
	b.post("/announcements", annBody("plan", map[string]any{"plan_id": uuid.NewString()})).want(404, "not_found")
	if n := r.annCount(t); n != 0 {
		t.Fatalf("a refused create left %d rows", n)
	}

	// A live one, then a scheduled one.
	var live, later annOut
	b.post("/announcements", annBody("all", map[string]any{"body": "live now"})).want(201, "").json(&live)
	if live.State != "live" || !live.Banner || live.Severity != "info" {
		t.Fatalf("created = %+v", live)
	}
	b.post("/announcements", annBody("all", map[string]any{"body": "tomorrow", "starts_at": ts(24 * time.Hour)})).want(201, "").json(&later)
	if later.State != "scheduled" {
		t.Fatalf("scheduled one is %q", later.State)
	}

	// The list filters by state and pages.
	var page struct {
		Items []annOut `json:"items"`
		Next  *string  `json:"next_cursor"`
	}
	b.get("/announcements?state=scheduled").want(200, "").json(&page)
	if len(page.Items) != 1 || page.Items[0].ID != later.ID {
		t.Fatalf("scheduled list = %+v", page.Items)
	}
	b.get("/announcements?limit=1").want(200, "").json(&page)
	if len(page.Items) != 1 || page.Next == nil {
		t.Fatalf("first page = %+v next %v", page.Items, page.Next)
	}
	// A value outside the enum breaks the schema, which the validator answers before any handler runs (bad_request, no detail).
	b.get("/announcements?state=nonsense").want(400, "bad_request")

	// A live one changes its texts and its end only. Anything about who or when is announcement_started.
	var edited annOut
	b.put(annPath(live.ID), annBody("all", map[string]any{"body": "live now, edited", "starts_at": live.StartsAt.Format(time.RFC3339Nano), "ends_at": ts(2 * time.Hour)})).want(200, "").json(&edited)
	if edited.Body != "live now, edited" || edited.EndsAt == nil {
		t.Fatalf("edit = %+v", edited)
	}
	b.put(annPath(live.ID), annBody("all", map[string]any{"starts_at": live.StartsAt.Format(time.RFC3339Nano), "severity": "warning"})).want(409, "announcement_started")
	b.put(annPath(live.ID), annBody("all", map[string]any{"starts_at": ts(time.Hour)})).want(409, "announcement_started")
	b.put(annPath(live.ID), annBody("all", map[string]any{"starts_at": live.StartsAt.Format(time.RFC3339Nano), "ends_at": ts(-time.Minute)})).want(422, "validation_failed")
	// A scheduled one changes everything, and a bad edit changes nothing.
	b.put(annPath(later.ID), annBody("all", map[string]any{"body": "tomorrow, moved", "starts_at": ts(48 * time.Hour), "severity": "warning"})).want(200, "")
	b.put(annPath(later.ID), annBody("all", map[string]any{"starts_at": ts(-3 * time.Hour)})).want(422, "validation_failed")
	b.put(annPath(uuid.New()), annBody("all", nil)).want(404, "not_found")
	var body string
	r.env.Scan(t, `SELECT body FROM ctrlz.announcements WHERE id = $1`, []any{later.ID}, &body)
	if body != "tomorrow, moved" {
		t.Fatalf("scheduled body = %q", body)
	}

	// Cancel ends it at once, and a second cancel is a conflict. An ended one cannot be edited.
	b.post(annCancelPath(later.ID), map[string]any{}).want(200, "")
	b.post(annCancelPath(later.ID), map[string]any{}).want(409, "conflict")
	b.post(annCancelPath(uuid.New()), map[string]any{}).want(404, "not_found")
	b.put(annPath(later.ID), annBody("all", nil)).want(409, "announcement_started")

	// The audit rows carry ids and words, no text of an announcement.
	for _, a := range []string{"announcement.create", "announcement.update", "announcement.cancel"} {
		if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = $1`, a); n == 0 {
			t.Errorf("no audit row %q", a)
		}
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action LIKE 'announcement.%' AND params::text LIKE '%live now%'`); n != 0 {
		t.Fatalf("an audit row holds announcement text")
	}
}

// TestAnnouncementLimit is the cap of 20 live or scheduled announcements (D31): the twenty-first is announcement_limit, and one that ended or
// was cancelled no longer counts.
func TestAnnouncementLimit(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.clearNoticeSeed(t)
	for i := 0; i < 20; i++ {
		r.env.Exec(t, `INSERT INTO ctrlz.announcements (audience, body, title, severity, banner) VALUES ('all', $1, 't', 'info', true)`, fmt.Sprintf("seed %d", i))
	}
	b.post("/announcements", annBody("all", nil)).want(409, "announcement_limit")
	r.env.Exec(t, `UPDATE ctrlz.announcements SET cancelled_at = now() WHERE body = 'seed 0'`)
	b.post("/announcements", annBody("all", nil)).want(201, "")
	b.post("/announcements", annBody("all", nil)).want(409, "announcement_limit")
}

// TestAnnouncementReachAndPlanDelivery is the two-tenant test of 8.1: a notice for a plan reaches the tenants of that plan, a notice for a
// tenant reaches that tenant alone, and a change of plan moves the delivery with it.
func TestAnnouncementReachAndPlanDelivery(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.clearNoticeSeed(t)
	a, c := r.newOTUser(t, b), r.newOTUser(t, b)
	var planA, planB uuid.UUID
	r.env.Scan(t, `SELECT plan_id FROM ctrlz.tenants WHERE id = $1`, []any{a.Tenant}, &planA)
	r.env.Exec(t, `INSERT INTO ctrlz.plans (name, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens, max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims)
		SELECT 'other', max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens, max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims FROM ctrlz.plans WHERE id = $1`, planA)
	r.env.Scan(t, `SELECT id FROM ctrlz.plans WHERE name = 'other'`, nil, &planB)
	r.env.Exec(t, `UPDATE ctrlz.tenants SET plan_id = $2 WHERE id = $1`, c.Tenant, planB)

	reach := func(q string) int {
		var out struct {
			Tenants int `json:"tenants"`
		}
		b.get("/announcements/reach?"+q).want(200, "").json(&out)
		return out.Tenants
	}
	total := r.count(t, `SELECT count(*) FROM ctrlz.tenants WHERE status = 'active'`)
	if got := reach("audience=all"); got != total {
		t.Fatalf("all reaches %d of %d", got, total)
	}
	if got := reach("audience=plan&plan_id=" + planB.String()); got != 1 {
		t.Fatalf("plan B reaches %d", got)
	}
	if got := reach("audience=tenant&tenant_id=" + a.Tenant.String()); got != 1 {
		t.Fatalf("tenant reaches %d", got)
	}
	b.get("/announcements/reach?audience=tenant").want(422, "validation_failed")
	b.get("/announcements/reach?audience=plan&plan_id="+planB.String()+"&tenant_id="+a.Tenant.String()).want(422, "validation_failed")
	b.get("/announcements/reach?audience=plan&plan_id="+uuid.NewString()).want(404, "not_found")

	b.post("/announcements", annBody("plan", map[string]any{"plan_id": planB.String(), "body": "for plan B"})).want(201, "")
	b.post("/announcements", annBody("tenant", map[string]any{"tenant_id": a.Tenant.String(), "body": "for tenant A"})).want(201, "")
	if got := strings.Join(r.visibleTo(t, a.Tenant), ","); got != "for tenant A" {
		t.Fatalf("tenant A sees %q", got)
	}
	if got := strings.Join(r.visibleTo(t, c.Tenant), ","); got != "for plan B" {
		t.Fatalf("tenant C sees %q", got)
	}
	// The plan changes: the notice follows the plan, not the tenant it was first read by.
	r.env.Exec(t, `UPDATE ctrlz.tenants SET plan_id = $2 WHERE id = $1`, a.Tenant, planB)
	if got := strings.Join(r.visibleTo(t, a.Tenant), ","); got != "for plan B,for tenant A" {
		t.Fatalf("tenant A after the plan change sees %q", got)
	}
}

func TestMaintenanceBanner(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	type settings struct {
		Analytics bool       `json:"analytics"`
		Active    bool       `json:"active"`
		TextFa    string     `json:"text_fa"`
		TextEn    string     `json:"text_en"`
		Until     *time.Time `json:"until"`
	}
	var got settings
	b.get("/settings/maintenance").want(200, "").json(&got)
	if got.Analytics || got.Active {
		t.Fatalf("fresh = %+v", got)
	}
	// On needs a text, and an end more than 7 days away is refused.
	b.put("/settings/maintenance", map[string]any{"analytics": true}).want(422, "validation_failed")
	b.put("/settings/maintenance", map[string]any{"analytics": true, "text_fa": "x", "until": ts(8 * 24 * time.Hour)}).want(422, "validation_failed")
	b.put("/settings/maintenance", map[string]any{"analytics": true, "text_fa": "x", "until": ts(-time.Hour)}).want(422, "validation_failed")
	// On with no end gets the longest one.
	b.put("/settings/maintenance", map[string]any{"analytics": true, "text_fa": "Statistics are paused", "text_en": "Statistics are paused"}).want(200, "").json(&got)
	if !got.Active || got.Until == nil || time.Until(*got.Until) < 6*24*time.Hour || time.Until(*got.Until) > 7*24*time.Hour {
		t.Fatalf("on = %+v", got)
	}
	// Off with nothing else keeps the texts; an end in the past reads as inactive and keeps them too.
	b.put("/settings/maintenance", map[string]any{"analytics": false}).want(200, "").json(&got)
	if got.Active || got.TextFa == "" {
		t.Fatalf("off = %+v", got)
	}
	r.env.Exec(t, `UPDATE ctrlz.maintenance_settings SET analytics = true, until_at = now() - interval '1 minute'`)
	b.get("/settings/maintenance").want(200, "").json(&got)
	if !got.Analytics || got.Active || got.TextFa == "" {
		t.Fatalf("expired = %+v", got)
	}
	// Two saves were written: the refused ones and the direct UPDATE of the table above leave no audit row.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'settings.maintenance'`); n != 2 {
		t.Fatalf("%d maintenance audit rows, want 2", n)
	}
}

// ---------------------------------------------------------------------------
// Feedback

func (r *rig) newFeedback(t *testing.T, tenant uuid.UUID, kind, body string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	r.env.Scan(t, `INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, context) VALUES ($1, $2, $3, '{"domain": "example.com", "action": "block", "stage": 3}'::jsonb) RETURNING id`,
		[]any{tenant, kind, body}, &id)
	return id
}

type fbOut struct {
	TenantID   uuid.UUID `json:"tenant_id"`
	ID         uuid.UUID `json:"id"`
	Kind       string    `json:"kind"`
	Status     string    `json:"status"`
	Body       string    `json:"body"`
	AdminReply *string   `json:"admin_reply"`
	UpdatedAt  string    `json:"updated_at"`
	Context    *struct {
		ReportedDomain string `json:"reported_domain"`
		Action         string `json:"action"`
		Stage          int    `json:"stage"`
	} `json:"context"`
}

func fbPath(tenant, id uuid.UUID) string {
	return "/tenants/" + tenant.String() + "/feedback/" + id.String()
}

func TestFeedbackInboxStatusAndReply(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.clearNoticeSeed(t)
	a, c := r.newOTUser(t, b), r.newOTUser(t, b)
	fa := r.newFeedback(t, a.Tenant, "false_positive", strings.Repeat("long ", 80))
	fc := r.newFeedback(t, c.Tenant, "contact", "from C")

	// The inbox lists both tenants, with an excerpt and no context, and filters.
	var inbox struct {
		Items []struct {
			TenantID uuid.UUID `json:"tenant_id"`
			ID       uuid.UUID `json:"id"`
			Excerpt  string    `json:"excerpt"`
		} `json:"items"`
		Next *string `json:"next_cursor"`
	}
	res := b.get("/feedback").want(200, "")
	res.json(&inbox)
	if len(inbox.Items) != 2 {
		t.Fatalf("inbox = %+v", inbox.Items)
	}
	for _, it := range inbox.Items {
		if len([]rune(it.Excerpt)) > 200 {
			t.Fatalf("excerpt of %d characters", len([]rune(it.Excerpt)))
		}
	}
	if strings.Contains(string(res.Body), "example.com") {
		t.Fatalf("the inbox carries a context")
	}
	b.get("/feedback?kind=contact").want(200, "").json(&inbox)
	if len(inbox.Items) != 1 || inbox.Items[0].ID != fc {
		t.Fatalf("kind filter = %+v", inbox.Items)
	}
	b.get("/feedback?tenant_id="+a.Tenant.String()).want(200, "").json(&inbox)
	if len(inbox.Items) != 1 || inbox.Items[0].ID != fa {
		t.Fatalf("tenant filter = %+v", inbox.Items)
	}
	b.get("/feedback?limit=1").want(200, "").json(&inbox)
	if len(inbox.Items) != 1 || inbox.Next == nil {
		t.Fatalf("page = %+v", inbox.Items)
	}
	var second struct {
		Items []struct {
			ID uuid.UUID `json:"id"`
		} `json:"items"`
	}
	b.get("/feedback?limit=1&cursor="+url.QueryEscape(*inbox.Next)).want(200, "").json(&second)
	if len(second.Items) != 1 || second.Items[0].ID == inbox.Items[0].ID {
		t.Fatalf("second page = %+v", second.Items)
	}
	b.get("/feedback?kind=nonsense").want(400, "bad_request")

	// The item reads with its context, and the stored key domain is named reported_domain.
	var item fbOut
	res = b.get(fbPath(a.Tenant, fa)).want(200, "")
	res.json(&item)
	if item.Context == nil || item.Context.ReportedDomain != "example.com" || item.Context.Action != "block" || item.Context.Stage != 3 {
		t.Fatalf("context = %+v", item.Context)
	}
	var raw map[string]json.RawMessage
	res.json(&raw)
	if strings.Contains(string(raw["context"]), `"domain"`) {
		t.Fatalf("the admin response carries the key domain: %s", raw["context"])
	}
	// An item of tenant C under the id of tenant A is not found, on every route of the item (two-tenant, 13.1).
	b.get(fbPath(a.Tenant, fc)).want(404, "not_found")
	b.put(fbPath(a.Tenant, fc), map[string]any{"status": "read", "updated_at": item.UpdatedAt}).want(404, "not_found")
	b.post(fbReplyPath(a.Tenant, fc), map[string]any{"text": "hello", "updated_at": item.UpdatedAt}).want(404, "not_found")

	// new -> read; a stale stamp, the same state and a move the table has no row for are conflicts.
	stale := item.UpdatedAt
	b.put(fbPath(a.Tenant, fa), map[string]any{"status": "read", "updated_at": stale}).want(200, "").json(&item)
	if item.Status != "read" || item.UpdatedAt == stale {
		t.Fatalf("after read = %+v", item)
	}
	b.put(fbPath(a.Tenant, fa), map[string]any{"status": "closed", "updated_at": stale}).want(409, "conflict")
	b.put(fbPath(a.Tenant, fa), map[string]any{"status": "read", "updated_at": item.UpdatedAt}).want(409, "conflict")
	b.put(fbPath(a.Tenant, fa), map[string]any{"status": "nonsense", "updated_at": item.UpdatedAt}).want(400, "bad_request")

	// A reply: the item is replied, the tenant gets the notice with the link, the other tenant gets nothing.
	b.post(fbReplyPath(a.Tenant, fa), map[string]any{"text": "thanks", "updated_at": stale}).want(409, "conflict")
	b.post(fbReplyPath(a.Tenant, fa), map[string]any{"text": "", "updated_at": item.UpdatedAt}).want(400, "bad_request")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE kind = 'feedback_replied'`); n != 0 {
		t.Fatalf("a refused reply left %d notices", n)
	}
	b.post(fbReplyPath(a.Tenant, fa), map[string]any{"text": "thanks\r\nfixed", "updated_at": item.UpdatedAt}).want(200, "").json(&item)
	if item.Status != "replied" || item.AdminReply == nil || *item.AdminReply != "thanks\nfixed" {
		t.Fatalf("after reply = %+v", item)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'feedback_replied' AND link = '/support'`, a.Tenant); n != 1 {
		t.Fatalf("tenant A has %d reply notices", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'feedback_replied'`, c.Tenant); n != 0 {
		t.Fatalf("tenant C has %d reply notices", n)
	}
	// replied -> closed -> read; a second reply is allowed in every state.
	b.put(fbPath(a.Tenant, fa), map[string]any{"status": "closed", "updated_at": item.UpdatedAt}).want(200, "").json(&item)
	b.put(fbPath(a.Tenant, fa), map[string]any{"status": "read", "updated_at": item.UpdatedAt}).want(200, "").json(&item)
	b.post(fbReplyPath(a.Tenant, fa), map[string]any{"text": "one more", "updated_at": item.UpdatedAt}).want(200, "")

	for _, a := range []string{"feedback.status", "feedback.reply"} {
		if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = $1`, a); n == 0 {
			t.Errorf("no audit row %q", a)
		}
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action LIKE 'feedback.%' AND (params::text LIKE '%thanks%' OR params::text LIKE '%example.com%')`); n != 0 {
		t.Fatalf("an audit row holds feedback text")
	}
}

// TestFeedbackEveryKindIsReadAndEveryStateTakesAReply is 8.2 (T-351) for what the main flow leaves out: all four kinds read through the inbox, its
// kind filter and the item (false_negative and feature included), and a reply from `new`, from `replied` and from `closed` ("allowed in every
// state"), each one writing its notice to the tenant of the item and to no other.
func TestFeedbackEveryKindIsReadAndEveryStateTakesAReply(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.clearNoticeSeed(t)
	a, c := r.newOTUser(t, b), r.newOTUser(t, b)
	kinds := []string{"false_positive", "false_negative", "feature", "contact"}
	ids := map[string]uuid.UUID{}
	for _, k := range kinds {
		ids[k] = r.newFeedback(t, a.Tenant, k, "message of kind "+k)
	}
	other := r.newFeedback(t, c.Tenant, "false_negative", "from C")

	// The kind filter returns the items of that kind of every tenant and nothing of another kind.
	for _, k := range kinds {
		var inbox struct {
			Items []struct {
				ID   uuid.UUID `json:"id"`
				Kind string    `json:"kind"`
			} `json:"items"`
		}
		b.get("/feedback?kind="+k).want(200, "").json(&inbox)
		want := 1
		if k == "false_negative" {
			want = 2 // tenant C's item is in the inbox too: the inbox is every tenant's, the filter is by kind
		}
		if len(inbox.Items) != want {
			t.Fatalf("kind %s: %d items, want %d", k, len(inbox.Items), want)
		}
		found := false
		for _, it := range inbox.Items {
			if it.Kind != k {
				t.Fatalf("kind filter %s returned an item of kind %s", k, it.Kind)
			}
			found = found || it.ID == ids[k]
		}
		if !found {
			t.Fatalf("kind filter %s does not hold item %s", k, ids[k])
		}
		var item fbOut
		b.get(fbPath(a.Tenant, ids[k])).want(200, "").json(&item)
		if item.Kind != k || item.Status != "new" || item.Context == nil || item.Context.ReportedDomain != "example.com" {
			t.Fatalf("the item of kind %s reads as %+v", k, item)
		}
	}
	replied := func(who uuid.UUID) int {
		return r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'feedback_replied' AND link = '/support'`, who)
	}
	read := func(id uuid.UUID) fbOut {
		var item fbOut
		b.get(fbPath(a.Tenant, id)).want(200, "").json(&item)
		return item
	}

	// A reply to a new item (the false negative): it becomes replied and the tenant is told once.
	fn := read(ids["false_negative"])
	var out fbOut
	b.post(fbReplyPath(a.Tenant, fn.ID), map[string]any{"text": "first answer", "updated_at": fn.UpdatedAt}).want(200, "").json(&out)
	if out.Status != "replied" || out.AdminReply == nil || *out.AdminReply != "first answer" {
		t.Fatalf("a reply to a new item: %+v", out)
	}
	if replied(a.Tenant) != 1 {
		t.Fatalf("%d reply notices after the first reply, want 1", replied(a.Tenant))
	}
	// A reply to a replied item: another answer replaces the text, the state stays replied, and the tenant is told again.
	b.post(fbReplyPath(a.Tenant, fn.ID), map[string]any{"text": "second answer", "updated_at": out.UpdatedAt}).want(200, "").json(&out)
	if out.Status != "replied" || out.AdminReply == nil || *out.AdminReply != "second answer" {
		t.Fatalf("a reply to a replied item: %+v", out)
	}
	if replied(a.Tenant) != 2 {
		t.Fatalf("%d reply notices after the second reply, want 2", replied(a.Tenant))
	}
	// A reply to a closed item (the feature request): closed moves to replied, and only a reply makes replied.
	ft := read(ids["feature"])
	b.put(fbPath(a.Tenant, ft.ID), map[string]any{"status": "closed", "updated_at": ft.UpdatedAt}).want(200, "").json(&ft)
	if ft.Status != "closed" {
		t.Fatalf("the feature request did not close: %+v", ft)
	}
	b.post(fbReplyPath(a.Tenant, ft.ID), map[string]any{"text": "we will look", "updated_at": ft.UpdatedAt}).want(200, "").json(&out)
	if out.Status != "replied" || out.AdminReply == nil || *out.AdminReply != "we will look" {
		t.Fatalf("a reply to a closed item: %+v", out)
	}
	if replied(a.Tenant) != 3 {
		t.Fatalf("%d reply notices after the third reply, want 3", replied(a.Tenant))
	}
	// Tenant C was told nothing and its item is as it was; the items of A that got no reply are still new.
	if replied(c.Tenant) != 0 {
		t.Fatalf("tenant C has %d reply notices", replied(c.Tenant))
	}
	var st string
	r.env.Scan(t, `SELECT status FROM ctrlz.feedback_items WHERE id = $1`, []any{other}, &st)
	if st != "new" {
		t.Fatalf("tenant C's item is %s after replies to tenant A", st)
	}
	for _, k := range []string{"false_positive", "contact"} {
		if got := read(ids[k]); got.Status != "new" || got.AdminReply != nil {
			t.Fatalf("the item of kind %s moved without a reply: %+v", k, got)
		}
	}
}

func annPath(id uuid.UUID) string       { return "/announcements/" + id.String() }
func annCancelPath(id uuid.UUID) string { return "/announcements/" + id.String() + ":cancel" }
func fbReplyPath(tenant, id uuid.UUID) string {
	return fbPath(tenant, id) + ":reply"
}
