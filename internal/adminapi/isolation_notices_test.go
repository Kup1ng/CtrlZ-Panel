package adminapi

import (
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
)

// noticeFixtures are the cases of package B5 for the admin isolation harness (T-386): the announcement and maintenance routes write global
// rows that no tenant owns, and the feedback routes act on one tenant's row, so the status move and the reply must change B's digest and A's
// not. They are kept apart from fixtures() so a lane that adds its own cases does not share a hunk with these.
func (e *admIso) noticeFixtures() map[string]isolation.Fixture {
	r := e.r
	t := r.t
	login := func() { e.login() }
	audited := func(action string) string {
		return `SELECT count(*) FROM ctrlz.audit_log WHERE action = '` + action + `'`
	}
	// announcement logs in and makes one that has not started, the state an update and a cancel act on.
	announcement := func() {
		e.login()
		r.env.Exec(t, `DELETE FROM ctrlz.announcements WHERE title = 'iso'`)
		var made struct {
			ID string `json:"id"`
		}
		e.b.post("/announcements", annBody("all", map[string]any{"title": "iso", "starts_at": ts(time.Hour)})).want(201, "").json(&made)
		e.id = made.ID
	}
	// feedback gives both tenants a message; B's id and its updated_at, as the page would send it, are kept for the call.
	feedback := func(w isolation.Who) {
		id := r.env.A
		if w == isolation.B {
			id = r.env.B
		}
		var item uuid.UUID
		var stamp string
		r.env.Scan(t, `INSERT INTO ctrlz.feedback_items (tenant_id, kind, body) VALUES ($1, 'contact', $2) RETURNING id, to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`,
			[]any{id.Tenant, "iso feedback of " + w.String()}, &item, &stamp)
		if w == isolation.B {
			e.id = item.String()
			e.body = map[string]any{"updated_at": stamp}
			e.login()
		}
	}
	tenantB := func() string { return r.env.B.Tenant.String() }
	itemPath := func() string { return "/tenants/" + tenantB() + "/feedback/" + e.id }

	return map[string]isolation.Fixture{
		"listAdminAnnouncements": e.reads(login, "/announcements", nil),
		"announcementReach":      e.reads(login, "/announcements/reach?audience=all", nil),
		"createAnnouncement": e.elsewhere(201, "makes an announcement, a row of a global table", audited("announcement.create"), login,
			func() *aresp { return e.b.post("/announcements", annBody("all", map[string]any{"title": "iso"})) }),
		"updateAnnouncement": e.elsewhere(200, "changes an announcement, a row of a global table", audited("announcement.update"), announcement,
			func() *aresp {
				return e.b.put("/announcements/"+e.id, annBody("all", map[string]any{"title": "iso", "body": "changed", "starts_at": ts(2 * time.Hour)}))
			}),
		"cancelAnnouncement": e.elsewhere(200, "cancels an announcement, a row of a global table", audited("announcement.cancel"), announcement,
			func() *aresp { return e.b.post("/announcements/"+e.id+":cancel", map[string]any{}) }),
		"getMaintenance": e.reads(login, "/settings/maintenance", nil),
		"putMaintenance": e.elsewhere(200, "writes the one row of the maintenance banner, which no tenant owns", audited("settings.maintenance"), login,
			func() *aresp {
				return e.b.put("/settings/maintenance", map[string]any{"analytics": true, "text_fa": "iso", "text_en": "iso"})
			}),

		"listAdminFeedback": {Effect: isolation.Shows, Status: 200, Arrange: feedback,
			Sees: func() []string { return []string{"iso feedback of B"} },
			Call: func() isolation.Result { return aresult(e.b.get("/feedback")) }},
		"getAdminFeedback": {Effect: isolation.Shows, Status: 200, Arrange: feedback,
			Sees: func() []string { return []string{"iso feedback of B"} },
			Call: func() isolation.Result { return aresult(e.b.get(itemPath())) }},
		"setFeedbackStatus": {Effect: isolation.Changes, Status: 200, Arrange: feedback,
			Call: func() isolation.Result {
				return aresult(e.b.put(itemPath(), map[string]any{"status": "read", "updated_at": e.body["updated_at"]}))
			}},
		"replyFeedback": {Effect: isolation.Changes, Status: 200, Arrange: feedback,
			Call: func() isolation.Result {
				return aresult(e.b.post(itemPath()+":reply", map[string]any{"text": fmt.Sprintf("reply to %s", e.id), "updated_at": e.body["updated_at"]}))
			}},
	}
}
