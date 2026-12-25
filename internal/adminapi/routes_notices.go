package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Package B5 of p7-admin-ops: announcements (8.1), the analytics maintenance banner (8.3) and the feedback inbox (8.2). Every mutation is
// admin-fresh and writes its one audit row in the transaction that changes the row, so a change cannot commit without it (13.1, X1).

// ---------------------------------------------------------------------------
// Announcements

func announcementOut(a store.AdminAnnouncement) gen.AdminAnnouncement {
	out := gen.AdminAnnouncement{
		Id: a.ID, Audience: gen.AdminAnnouncementAudience(a.Audience), Severity: gen.AdminAnnouncementSeverity(a.Severity), Banner: a.Banner,
		Title: a.Title, TitleEn: a.TitleEN, Body: a.Body, BodyEn: a.BodyEN, StartsAt: a.StartsAt.UTC(), EndsAt: timePtr(a.EndsAt),
		CancelledAt: timePtr(a.CancelledAt), State: gen.AdminAnnouncementState(a.State), CreatedAt: a.CreatedAt.UTC(), UpdatedAt: a.UpdatedAt.UTC(),
	}
	if a.PlanID != nil {
		id := openapi_types.UUID(*a.PlanID)
		out.PlanId = &id
	}
	if a.TenantID != nil {
		id := openapi_types.UUID(*a.TenantID)
		out.TenantId = &id
	}
	return out
}

func uuidPtr(p *openapi_types.UUID) *uuid.UUID {
	if p == nil {
		return nil
	}
	id := uuid.UUID(*p)
	return &id
}

// announcementWriteOf is the request as the store takes it. Times are cut to the microsecond the column keeps, so what a page reads back is what
// it sent.
func announcementWriteOf(b gen.AnnouncementWrite) store.AnnouncementWrite {
	w := store.AnnouncementWrite{
		Audience: string(b.Audience), PlanID: uuidPtr(b.PlanId), TenantID: uuidPtr(b.TenantId), Severity: string(b.Severity), Banner: b.Banner,
		Title: b.Title, TitleEN: b.TitleEn, Body: b.Body, BodyEN: b.BodyEn, StartsAt: b.StartsAt.UTC().Truncate(time.Microsecond),
	}
	if b.EndsAt != nil {
		e := b.EndsAt.UTC().Truncate(time.Microsecond)
		w.EndsAt = &e
	}
	return w
}

// auditAudience and auditSeverity turn a row's words into the closed types of an audit event. A value off the list is a defect of this code or of
// the table's CHECK, so it fails the request instead of writing a row the closed-value rule would refuse.
func auditAudience(s string) (audit.AnnouncementAudience, error) {
	a, ok := audit.ParseAnnouncementAudience(s)
	if !ok {
		return "", httpx.BadRequest()
	}
	return a, nil
}

func auditSeverity(s string) (audit.AnnouncementSeverity, error) {
	v, ok := audit.ParseAnnouncementSeverity(s)
	if !ok {
		return "", httpx.BadRequest()
	}
	return v, nil
}

// ListAdminAnnouncements is GET /announcements (8.1).
func (s *Server) ListAdminAnnouncements(ctx context.Context, req gen.ListAdminAnnouncementsRequestObject) (gen.ListAdminAnnouncementsResponseObject, error) {
	before, err := uuidCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	state := ""
	if req.Params.State != nil {
		state = string(*req.Params.State)
		switch state {
		case "scheduled", "live", "ended":
		default:
			return nil, errValidation("state", "invalid")
		}
	}
	limit := pageLimit(req.Params.Limit)
	out := gen.AdminAnnouncementPage{Items: []gen.AdminAnnouncement{}}
	err = s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.AnnouncementsPage(state, before, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			out.NextCursor = ptr(encodeKey(rows[len(rows)-1].ID.String()))
		}
		for _, a := range rows {
			out.Items = append(out.Items, announcementOut(a))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListAdminAnnouncements200JSONResponse(out), nil
}

// CreateAnnouncement is POST /announcements (8.1). A plan or a tenant that is none is 404, and the twenty-first announcement that is live or
// scheduled is 409 announcement_limit.
func (s *Server) CreateAnnouncement(ctx context.Context, req gen.CreateAnnouncementRequestObject) (gen.CreateAnnouncementResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	w := announcementWriteOf(*req.Body)
	if bad := announcementShape(w.Audience, w.PlanID, w.TenantID, w.StartsAt, w.EndsAt, s.now()); len(bad) > 0 {
		return nil, errFields(bad...)
	}
	aud, err := auditAudience(w.Audience)
	if err != nil {
		return nil, err
	}
	sev, err := auditSeverity(w.Severity)
	if err != nil {
		return nil, err
	}
	var out store.AdminAnnouncement
	err = s.global(ctx, func(g store.GlobalTx) error {
		if w.Audience != "all" {
			if _, found, err := g.AnnouncementReach(w.Audience, deref(w.PlanID), deref(w.TenantID)); err != nil {
				return err
			} else if !found {
				return httpx.NotFound()
			}
		}
		a, ok, err := g.AnnouncementCreate(w, maxLiveAnnouncements)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.New(http.StatusConflict, httpx.CodeAnnouncementLimit)
		}
		out = a
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()),
			audit.AnnouncementCreate{Announcement: a.ID, Audience: aud, Severity: sev, Banner: a.Banner})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.CreateAnnouncement201JSONResponse(announcementOut(out)), nil
}

// AnnouncementReach is GET /announcements/reach (8.1): a count and nothing else, so the form can say "this reaches 12 accounts" before it sends.
func (s *Server) AnnouncementReach(ctx context.Context, req gen.AnnouncementReachRequestObject) (gen.AnnouncementReachResponseObject, error) {
	audience := string(req.Params.Audience)
	plan, tenant := uuidPtr(req.Params.PlanId), uuidPtr(req.Params.TenantId)
	var bad []httpx.FieldError
	switch audience {
	case "all":
		if plan != nil {
			bad = append(bad, httpx.FieldError{Name: "plan_id", Code: "not_applicable"})
		}
		if tenant != nil {
			bad = append(bad, httpx.FieldError{Name: "tenant_id", Code: "not_applicable"})
		}
	case "plan":
		if plan == nil {
			bad = append(bad, httpx.FieldError{Name: "plan_id", Code: "required"})
		}
		if tenant != nil {
			bad = append(bad, httpx.FieldError{Name: "tenant_id", Code: "not_applicable"})
		}
	case "tenant":
		if tenant == nil {
			bad = append(bad, httpx.FieldError{Name: "tenant_id", Code: "required"})
		}
		if plan != nil {
			bad = append(bad, httpx.FieldError{Name: "plan_id", Code: "not_applicable"})
		}
	default:
		bad = append(bad, httpx.FieldError{Name: "audience", Code: "invalid"})
	}
	if len(bad) > 0 {
		return nil, errFields(bad...)
	}
	var n int
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		c, found, err := g.AnnouncementReach(audience, deref(plan), deref(tenant))
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		n = c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.AnnouncementReach200JSONResponse(gen.AnnouncementReach{Tenants: n}), nil
}

// UpdateAnnouncement is PUT /announcements/{id} (8.1). Before the start every field changes. While it is live only the texts and the end change;
// any other difference, and every change to one that has ended or been cancelled, is 409 announcement_started.
func (s *Server) UpdateAnnouncement(ctx context.Context, req gen.UpdateAnnouncementRequestObject) (gen.UpdateAnnouncementResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	id := uuid.UUID(req.Id)
	w := announcementWriteOf(*req.Body)
	now := s.now()
	var out store.AdminAnnouncement
	err = s.global(ctx, func(g store.GlobalTx) error {
		cur, found, err := g.AnnouncementLock(id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		started := false
		switch cur.State {
		case "scheduled":
			if bad := announcementShape(w.Audience, w.PlanID, w.TenantID, w.StartsAt, w.EndsAt, now); len(bad) > 0 {
				return errFields(bad...)
			}
			if w.Audience != "all" {
				if _, ok, err := g.AnnouncementReach(w.Audience, deref(w.PlanID), deref(w.TenantID)); err != nil {
					return err
				} else if !ok {
					return httpx.NotFound()
				}
			}
		case "live":
			started = true
			allowed, bad := announcementChange(cur, w, now)
			if !allowed {
				return httpx.New(http.StatusConflict, httpx.CodeAnnouncementStarted)
			}
			if len(bad) > 0 {
				return errFields(bad...)
			}
		default: // ended or cancelled: nothing about it can change
			return httpx.New(http.StatusConflict, httpx.CodeAnnouncementStarted)
		}
		a, err := g.AnnouncementUpdate(id, w)
		if err != nil {
			return err
		}
		out = a
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.AnnouncementUpdate{Announcement: id, Started: started})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.UpdateAnnouncement200JSONResponse(announcementOut(out)), nil
}

// CancelAnnouncement is POST /announcements/{id}:cancel (8.1). It ends one that is scheduled or live at once; one that has ended or is cancelled
// already is 409 conflict.
func (s *Server) CancelAnnouncement(ctx context.Context, req gen.CancelAnnouncementRequestObject) (gen.CancelAnnouncementResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	id := uuid.UUID(req.Id)
	var out store.AdminAnnouncement
	err = s.global(ctx, func(g store.GlobalTx) error {
		cur, found, err := g.AnnouncementLock(id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if cur.State != "scheduled" && cur.State != "live" {
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		}
		a, ok, err := g.AnnouncementCancel(id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		}
		out = a
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.AnnouncementCancel{Announcement: id})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.CancelAnnouncement200JSONResponse(announcementOut(out)), nil
}

// ---------------------------------------------------------------------------
// Maintenance banner

func maintenanceOut(m store.Maintenance, now time.Time) gen.MaintenanceSettings {
	out := gen.MaintenanceSettings{Analytics: m.Analytics, Active: maintenanceActive(m, now), Until: timePtr(m.Until)}
	if m.TextFA != "" {
		out.TextFa = ptr(m.TextFA)
	}
	if m.TextEN != "" {
		out.TextEn = ptr(m.TextEN)
	}
	if !m.UpdatedAt.IsZero() {
		out.UpdatedAt = timePtr(&m.UpdatedAt)
	}
	return out
}

// GetMaintenance is GET /settings/maintenance (8.3). A banner whose end has passed reads as inactive and keeps its texts.
func (s *Server) GetMaintenance(ctx context.Context, _ gen.GetMaintenanceRequestObject) (gen.GetMaintenanceResponseObject, error) {
	var m store.Maintenance
	if err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		var err error
		m, err = g.MaintenanceGet()
		return err
	}); err != nil {
		return nil, err
	}
	return gen.GetMaintenance200JSONResponse(maintenanceOut(m, s.now())), nil
}

// PutMaintenance is PUT /settings/maintenance (8.3). It announces and stops nothing: P5's own maintenance state is not read or written here.
// A save that turns the banner off and sends no text and no end only flips the switch, so the texts stay to be used again.
func (s *Server) PutMaintenance(ctx context.Context, req gen.PutMaintenanceRequestObject) (gen.PutMaintenanceResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := *req.Body
	now := s.now()
	fa, en := deref(b.TextFa), deref(b.TextEn)
	var until *time.Time
	if b.Until != nil {
		u := b.Until.UTC().Truncate(time.Microsecond)
		until = &u
	}
	var out store.Maintenance
	err = s.global(ctx, func(g store.GlobalTx) error {
		cur, err := g.MaintenanceLock()
		if err != nil {
			return err
		}
		if !b.Analytics && fa == "" && en == "" && until == nil {
			fa, en, until = cur.TextFA, cur.TextEN, cur.Until
		} else {
			end, bad := maintenanceShape(b.Analytics, fa, en, until, now)
			if len(bad) > 0 {
				return errFields(bad...)
			}
			until = end
		}
		m, err := g.MaintenanceSet(b.Analytics, fa, en, until)
		if err != nil {
			return err
		}
		out = m
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()),
			audit.MaintenanceChange{FromAnalytics: cur.Analytics, ToAnalytics: b.Analytics})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.PutMaintenance200JSONResponse(maintenanceOut(out, now)), nil
}

// ---------------------------------------------------------------------------
// Feedback

// storedFeedbackContext is the context as POST /feedback keeps it. The tenant's key `domain` is renamed here: no admin response carries a field
// of that name (D19), so the admin reads `reported_domain`.
type storedFeedbackContext struct {
	Domain     *string    `json:"domain"`
	EndpointID *uuid.UUID `json:"endpoint_id"`
	ProfileID  *uuid.UUID `json:"profile_id"`
	Action     *string    `json:"action"`
	Stage      *int       `json:"stage"`
	Ref        *string    `json:"ref"`
}

// feedbackContextOut reads the stored object into the admin's shape. An empty object and a text that is no object give no context, which is how
// a message with none reads.
func feedbackContextOut(raw []byte) *gen.AdminFeedbackContext {
	if len(raw) == 0 {
		return nil
	}
	var c storedFeedbackContext
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil
	}
	if c.Domain == nil && c.EndpointID == nil && c.ProfileID == nil && c.Action == nil && c.Stage == nil && c.Ref == nil {
		return nil
	}
	out := gen.AdminFeedbackContext{ReportedDomain: c.Domain, Stage: c.Stage, Ref: c.Ref}
	if c.EndpointID != nil {
		id := openapi_types.UUID(*c.EndpointID)
		out.EndpointId = &id
	}
	if c.ProfileID != nil {
		id := openapi_types.UUID(*c.ProfileID)
		out.ProfileId = &id
	}
	if c.Action != nil {
		a := gen.AdminFeedbackContextAction(*c.Action)
		out.Action = &a
	}
	return &out
}

func feedbackItemOut(f store.FeedbackItem) gen.AdminFeedbackItem {
	return gen.AdminFeedbackItem{
		TenantId: f.TenantID, Id: f.ID, Kind: gen.AdminFeedbackItemKind(f.Kind), Status: gen.AdminFeedbackItemStatus(f.Status), Body: f.Body,
		Context: feedbackContextOut(f.Context), AdminReply: f.AdminReply, RepliedAt: timePtr(f.RepliedAt), CreatedAt: f.CreatedAt.UTC(), UpdatedAt: f.UpdatedAt.UTC(),
	}
}

// A cursor time outside this range cannot have come from feedbackCursor: every sort key is a creation time of this service. Postgres
// refuses a timestamptz far outside its own range (22008) with an error that would answer 500 instead of 400, so the decoder refuses
// it first, as internal/api does for the tenant cursors (tenant-r1-5, P7B5-r3-1). 946684800000000 is 2000-01-01T00:00:00Z and
// 7258118400000000 is 2200-01-01T00:00:00Z.
const (
	cursorMinMicro int64 = 946684800000000
	cursorMaxMicro int64 = 7258118400000000
)

// feedbackCursor is the sort key of the inbox as a cursor: the creation time, the tenant and the id. The time is the Unix
// microsecond count (what the column holds, so nothing is lost), not RFC 3339 text: that text with two UUIDs encodes to 135 to
// 139 characters, over the 128 the Cursor parameter allows, so the validator answered bad_request to the cursor the route had
// handed out itself. With the count it is 120.
func feedbackCursor(c *string) (*store.FeedbackInboxKey, error) {
	p, err := decodeKey(c, 3)
	if err != nil || p == nil {
		return nil, err
	}
	micros, err := strconv.ParseInt(p[0], 10, 64)
	if err != nil || micros < cursorMinMicro || micros > cursorMaxMicro {
		return nil, httpx.BadRequest()
	}
	at := time.UnixMicro(micros).UTC()
	tenant, err := uuid.Parse(p[1])
	if err != nil {
		return nil, httpx.BadRequest()
	}
	id, err := uuid.Parse(p[2])
	if err != nil {
		return nil, httpx.BadRequest()
	}
	return &store.FeedbackInboxKey{At: at, Tenant: tenant, ID: id}, nil
}

// ListAdminFeedback is GET /feedback (8.2): the inbox of every tenant, newest first, an excerpt of each message and no context.
func (s *Server) ListAdminFeedback(ctx context.Context, req gen.ListAdminFeedbackRequestObject) (gen.ListAdminFeedbackResponseObject, error) {
	after, err := feedbackCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var kind, status string
	if req.Params.Kind != nil {
		switch kind = string(*req.Params.Kind); kind {
		case "false_positive", "false_negative", "feature", "contact":
		default:
			return nil, errValidation("kind", "invalid")
		}
	}
	if req.Params.Status != nil {
		switch status = string(*req.Params.Status); status {
		case fbNew, fbRead, fbReplied, fbClosed:
		default:
			return nil, errValidation("status", "invalid")
		}
	}
	limit := pageLimit(req.Params.Limit)
	out := gen.AdminFeedbackPage{Items: []gen.AdminFeedbackRow{}}
	err = s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.FeedbackInbox(kind, status, deref(uuidPtr(req.Params.TenantId)), after, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			last := rows[len(rows)-1]
			out.NextCursor = ptr(encodeKey(strconv.FormatInt(last.CreatedAt.UnixMicro(), 10), last.TenantID.String(), last.ID.String()))
		}
		for _, r := range rows {
			out.Items = append(out.Items, gen.AdminFeedbackRow{
				TenantId: r.TenantID, Id: r.ID, Kind: gen.AdminFeedbackRowKind(r.Kind), Status: gen.AdminFeedbackRowStatus(r.Status),
				Excerpt: r.Excerpt, CreatedAt: r.CreatedAt.UTC(), UpdatedAt: r.UpdatedAt.UTC(),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListAdminFeedback200JSONResponse(out), nil
}

// GetAdminFeedback is GET /tenants/{tenant_id}/feedback/{feedback_id} (8.2). It reads in one WithTenant transaction on the tenant of the path, so an
// item of another tenant finds no row and is 404.
func (s *Server) GetAdminFeedback(ctx context.Context, req gen.GetAdminFeedbackRequestObject) (gen.GetAdminFeedbackResponseObject, error) {
	var item store.FeedbackItem
	err := adminError(s.d.Store.WithTenant(ctx, uuid.UUID(req.TenantId), store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		f, found, err := tx.FeedbackGet(uuid.UUID(req.FeedbackId))
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		item = f
		return nil
	}))
	if err != nil {
		return nil, err
	}
	return gen.GetAdminFeedback200JSONResponse(feedbackItemOut(item)), nil
}

// readStamp is the time a page read, cut to the microsecond the column keeps. The comparison in the UPDATE is on the column, so a stamp that
// carries more digits than it stores would never match.
func readStamp(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// SetFeedbackStatus is PUT /tenants/{tenant_id}/feedback/{feedback_id} (8.2). The page names the updated_at it read: another value, a state the
// move does not start from, and a move that lost a race to another admin are all 409 conflict, and change nothing.
func (s *Server) SetFeedbackStatus(ctx context.Context, req gen.SetFeedbackStatusRequestObject) (gen.SetFeedbackStatusResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	tenant, id := uuid.UUID(req.TenantId), uuid.UUID(req.FeedbackId)
	to, readAt := string(req.Body.Status), readStamp(req.Body.UpdatedAt)
	var item store.FeedbackItem
	err = adminError(s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		cur, found, err := tx.FeedbackGet(id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if !cur.UpdatedAt.Truncate(time.Microsecond).Equal(readAt) || !feedbackMoveAllowed(cur.Status, to) {
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		}
		// The update names the state and the time it read, so a move that lost a race to another admin since the read above matches no row.
		f, ok, err := tx.FeedbackSetStatus(id, cur.Status, to, readAt)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		}
		item = f
		_, err = audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()), audit.FeedbackStatus{Feedback: id, Tenant: tenant})
		return err
	}))
	if err != nil {
		return nil, err
	}
	return gen.SetFeedbackStatus200JSONResponse(feedbackItemOut(item)), nil
}

// feedbackRepliedKind and feedbackRepliedLink are the notice a reply sends (8.2): the bell opens the tenant's support page.
const (
	feedbackRepliedKind = "feedback_replied"
	feedbackRepliedLink = "/support"
)

// ReplyFeedback is POST /tenants/{tenant_id}/feedback/{feedback_id}:reply (8.2). A reply is allowed in every state and makes the item replied; the
// tenant gets the notice feedback_replied in the same transaction. The notice is written first and the item second, which is the order of
// internal/lockrank (notifications rank below the config band the feedback table is in); a reply that then finds the item changed under it
// returns 409 and the transaction takes the notice back with it.
func (s *Server) ReplyFeedback(ctx context.Context, req gen.ReplyFeedbackRequestObject) (gen.ReplyFeedbackResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	tenant, id := uuid.UUID(req.TenantId), uuid.UUID(req.FeedbackId)
	// A textarea sends CR LF from some browsers (the same normal form as POST /feedback).
	text := normalizeNewlines(req.Body.Text)
	if text == "" {
		return nil, errValidation("text", "required")
	}
	readAt := readStamp(req.Body.UpdatedAt)
	var item store.FeedbackItem
	err = adminError(s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		cur, found, err := tx.FeedbackGet(id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if !cur.UpdatedAt.Truncate(time.Microsecond).Equal(readAt) {
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		}
		if err := tx.NotificationAddLinked(feedbackRepliedKind, "info", feedbackRepliedLink); err != nil {
			return err
		}
		f, ok, err := tx.FeedbackReply(id, text, readAt)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		}
		item = f
		_, err = audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()), audit.FeedbackReply{Feedback: id, Tenant: tenant})
		return err
	}))
	if err != nil {
		return nil, err
	}
	return gen.ReplyFeedback200JSONResponse(feedbackItemOut(item)), nil
}
