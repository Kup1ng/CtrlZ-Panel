package store

import (
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The store half of package B5 of p7-admin-ops: announcements (8.1), the analytics maintenance banner (8.3) and the feedback inbox (8.2).
// The announcement and maintenance methods run in WithGlobal as ctrlz_admin (both tables are global); the feedback methods run in WithTenant,
// because feedback_items is a tenant table, so a child id of another tenant finds no row under tenant_isolation (13.1). The one exception is the
// inbox list, which reads every tenant's rows under the admin_read policy and so is a GlobalTx method.

// ---------------------------------------------------------------------------
// Announcements

// AdminAnnouncement is a row of announcements as the admin reads it. State is decided in SQL on the database clock, the clock
// announcements_for_tenant() decides delivery on, so the page and the tenants never disagree about whether a notice is live.
type AdminAnnouncement struct {
	ID          uuid.UUID
	Audience    string
	PlanID      *uuid.UUID
	TenantID    *uuid.UUID
	Severity    string
	Banner      bool
	Title       *string
	TitleEN     *string
	Body        string
	BodyEN      *string
	StartsAt    time.Time
	EndsAt      *time.Time
	CancelledAt *time.Time
	State       string // scheduled, live, ended or cancelled
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// AnnouncementWrite is what a create or a change sets.
type AnnouncementWrite struct {
	Audience string
	PlanID   *uuid.UUID
	TenantID *uuid.UUID
	Severity string
	Banner   bool
	Title    string
	TitleEN  *string
	Body     string
	BodyEN   *string
	StartsAt time.Time
	EndsAt   *time.Time
}

const annStateSQL = `CASE WHEN a.cancelled_at IS NOT NULL THEN 'cancelled' WHEN a.starts_at > now() THEN 'scheduled'
  WHEN a.ends_at IS NOT NULL AND a.ends_at <= now() THEN 'ended' ELSE 'live' END`

const annCols = `a.id, a.audience, a.plan_id, a.tenant_id, a.severity, a.banner, a.title, a.title_en, a.body, a.body_en, a.starts_at, a.ends_at,
  a.cancelled_at, ` + annStateSQL + `, a.created_at, a.updated_at`

// The same two texts without the alias, for the INSERT and the UPDATEs: a write names its row by the bare id, which is the shape the row-order lint reads.
const annStatePlain = `CASE WHEN cancelled_at IS NOT NULL THEN 'cancelled' WHEN starts_at > now() THEN 'scheduled'
  WHEN ends_at IS NOT NULL AND ends_at <= now() THEN 'ended' ELSE 'live' END`

const annColsPlain = `id, audience, plan_id, tenant_id, severity, banner, title, title_en, body, body_en, starts_at, ends_at, cancelled_at, ` + annStatePlain + `, created_at, updated_at`

func scanAnnouncement(row pgx.Row) (AdminAnnouncement, error) {
	var a AdminAnnouncement
	err := row.Scan(&a.ID, &a.Audience, &a.PlanID, &a.TenantID, &a.Severity, &a.Banner, &a.Title, &a.TitleEN, &a.Body, &a.BodyEN,
		&a.StartsAt, &a.EndsAt, &a.CancelledAt, &a.State, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

// $1 the id the page ended at (NULL for the first page), $2 the state or the empty text for every state, $3 the page size. Newest first: an id is a
// version 7 uuid, so the order of ids is the order of creation, and the cursor is the last id.
const qAnnouncementsPage = `SELECT ` + annCols + ` FROM ctrlz.announcements a
WHERE ($1::uuid IS NULL OR a.id < $1) AND ($2::text = '' OR (` + annStateSQL + `) = $2)
ORDER BY a.id DESC LIMIT $3`

// AnnouncementsPage lists announcements by state, newest first. A cancelled announcement has a state of its own, which no filter names, so it
// is in no tab of the page and only in the unfiltered list (8.1 as built).
func (g GlobalTx) AnnouncementsPage(state string, before uuid.UUID, limit int) ([]AdminAnnouncement, error) {
	rows, err := g.tx.Query(g.ctx, qAnnouncementsPage, nilUUID(before), state, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AdminAnnouncement
	for rows.Next() {
		a, err := scanAnnouncement(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, a)
	}
	return out, sanitize(rows.Err())
}

const qAnnouncementLock = `SELECT ` + annCols + ` FROM ctrlz.announcements a WHERE a.id = $1` + lockNoKeyUpdate

// AnnouncementLock reads one announcement and holds its row, so a change and a cancel of the same one are ordered and the change judges the
// state it will write over. found is false for an id that is none.
func (g GlobalTx) AnnouncementLock(id uuid.UUID) (AdminAnnouncement, bool, error) {
	a, err := scanAnnouncement(g.tx.QueryRow(g.ctx, qAnnouncementLock, id))
	ok, err := notFound(err)
	return a, ok, err
}

// $12 is the most announcements that may be live or scheduled at once (D31). The count and the insert are one statement, and AnnouncementCreate
// runs it only while it holds the row of maintenance_settings, so two creates are ordered: the second waits for the first's commit and its
// count (a new statement under Read Committed) sees the row the first wrote. Only a create can raise the count (a change cannot move an ended
// announcement back, and a cancel only lowers it), so ordering the creates is enough.
const qAnnouncementCreate = `INSERT INTO ctrlz.announcements (audience, plan_id, tenant_id, severity, banner, title, title_en, body, body_en, starts_at, ends_at)
SELECT $1::text, $2::uuid, $3::uuid, $4::text, $5::boolean, $6::text, $7::text, $8::text, $9::text, $10::timestamptz, $11::timestamptz
WHERE (SELECT count(*) FROM ctrlz.announcements x WHERE x.cancelled_at IS NULL AND (x.ends_at IS NULL OR x.ends_at > now())) < $12::integer
RETURNING ` + annColsPlain

// AnnouncementCreate adds one announcement. ok is false when the cap of live and scheduled ones is reached, and nothing is written.
// The one row of maintenance_settings is the gate of the cap: announcements has no parent row to lock, the row is the console's own settings
// row that a save of the banner already takes first, and a create is rare, so waiting for a banner save costs nothing that matters.
func (g GlobalTx) AnnouncementCreate(w AnnouncementWrite, cap int) (AdminAnnouncement, bool, error) {
	if _, err := g.MaintenanceLock(); err != nil {
		return AdminAnnouncement{}, false, err
	}
	a, err := scanAnnouncement(g.tx.QueryRow(g.ctx, qAnnouncementCreate, w.Audience, w.PlanID, w.TenantID, w.Severity, w.Banner, w.Title, w.TitleEN,
		w.Body, w.BodyEN, w.StartsAt, w.EndsAt, int32(cap)))
	ok, err := notFound(err)
	return a, ok, err
}

const qAnnouncementUpdate = `UPDATE ctrlz.announcements SET audience = $2, plan_id = $3, tenant_id = $4, severity = $5, banner = $6, title = $7, title_en = $8,
  body = $9, body_en = $10, starts_at = $11, ends_at = $12
WHERE id = $1 RETURNING ` + annColsPlain

// AnnouncementUpdate writes every field of a change. The caller has judged, under AnnouncementLock, which of them may differ from the row.
func (g GlobalTx) AnnouncementUpdate(id uuid.UUID, w AnnouncementWrite) (AdminAnnouncement, error) {
	a, err := scanAnnouncement(g.tx.QueryRow(g.ctx, qAnnouncementUpdate, id, w.Audience, w.PlanID, w.TenantID, w.Severity, w.Banner, w.Title, w.TitleEN,
		w.Body, w.BodyEN, w.StartsAt, w.EndsAt))
	return a, sanitize(err)
}

const qAnnouncementCancel = `UPDATE ctrlz.announcements SET cancelled_at = now() WHERE id = $1 AND cancelled_at IS NULL RETURNING ` + annColsPlain

// AnnouncementCancel ends an announcement at once. ok is false when it was already cancelled.
func (g GlobalTx) AnnouncementCancel(id uuid.UUID) (AdminAnnouncement, bool, error) {
	a, err := scanAnnouncement(g.tx.QueryRow(g.ctx, qAnnouncementCancel, id))
	ok, err := notFound(err)
	return a, ok, err
}

// The reach is a count of the accounts that can sign in now (status active): a suspended or deleting account reads nothing. found is false for a
// plan or an account that does not exist (or is being deleted), which the routes answer as 404 and never as a reach of 0, so a typo is not a quiet
// announcement to nobody.
const (
	qReachAll    = `SELECT count(*) FROM ctrlz.tenants WHERE status = 'active'`
	qReachPlan   = `SELECT EXISTS (SELECT 1 FROM ctrlz.plans WHERE id = $1), (SELECT count(*) FROM ctrlz.tenants WHERE plan_id = $1 AND status = 'active')`
	qReachTenant = `SELECT status FROM ctrlz.tenants WHERE id = $1`
)

// AnnouncementReach counts the tenants an audience reaches.
func (g GlobalTx) AnnouncementReach(audience string, plan, tenant uuid.UUID) (n int, found bool, err error) {
	switch audience {
	case "all":
		var c int64
		if err := g.tx.QueryRow(g.ctx, qReachAll).Scan(&c); err != nil {
			return 0, false, sanitize(err)
		}
		return int(c), true, nil
	case "plan":
		var exists bool
		var c int64
		if err := g.tx.QueryRow(g.ctx, qReachPlan, plan).Scan(&exists, &c); err != nil {
			return 0, false, sanitize(err)
		}
		return int(c), exists, nil
	case "tenant":
		var status string
		ok, err := notFound(g.tx.QueryRow(g.ctx, qReachTenant, tenant).Scan(&status))
		if err != nil || !ok || status == "deleting" {
			return 0, false, err
		}
		if status == "active" {
			return 1, true, nil
		}
		return 0, true, nil
	}
	return 0, false, ErrConstraint
}

// ---------------------------------------------------------------------------
// Maintenance banner

// Maintenance is the one row of maintenance_settings. A NULL text is the empty string, a NULL time is nil.
type Maintenance struct {
	Analytics bool
	TextFA    string
	TextEN    string
	Until     *time.Time
	UpdatedAt time.Time
}

const qMaintenanceGet = `SELECT analytics, COALESCE(text_fa, ''), COALESCE(text_en, ''), until_at, updated_at FROM ctrlz.maintenance_settings`
const qMaintenanceLock = qMaintenanceGet + lockNoKeyUpdate

func scanMaintenance(row pgx.Row) (Maintenance, error) {
	var m Maintenance
	err := row.Scan(&m.Analytics, &m.TextFA, &m.TextEN, &m.Until, &m.UpdatedAt)
	return m, sanitize(err)
}

// MaintenanceGet reads the banner setting.
func (g GlobalTx) MaintenanceGet() (Maintenance, error) {
	return scanMaintenance(g.tx.QueryRow(g.ctx, qMaintenanceGet))
}

// MaintenanceLock reads the row and holds it, so two saves are ordered and the audit row says what the second one replaced.
func (g GlobalTx) MaintenanceLock() (Maintenance, error) {
	return scanMaintenance(g.tx.QueryRow(g.ctx, qMaintenanceLock))
}

const qMaintenanceSet = `UPDATE ctrlz.maintenance_settings SET analytics = $1, text_fa = $2, text_en = $3, until_at = $4, updated_at = now() WHERE singleton RETURNING analytics,
  COALESCE(text_fa, ''), COALESCE(text_en, ''), until_at, updated_at`

// MaintenanceSet writes the whole row: the switch, both texts and the end.
func (g GlobalTx) MaintenanceSet(analytics bool, textFA, textEN string, until *time.Time) (Maintenance, error) {
	return scanMaintenance(g.tx.QueryRow(g.ctx, qMaintenanceSet, analytics, emptyNull(textFA), emptyNull(textEN), until))
}

// $1 the user, $2 the application's time. The user's own language decides which text shows (the other is the fallback), so the tenant's
// status route does not need a language parameter. The row is read under the tenant's own role: maintenance_settings has no tenant column.
const qMaintenanceNotice = `SELECT m.text_fa, m.text_en, m.until_at, COALESCE((SELECT u.locale FROM ctrlz.users u WHERE u.tenant_id = $3 AND u.id = $1), 'fa')
FROM ctrlz.maintenance_settings m
WHERE m.analytics AND (m.until_at IS NULL OR m.until_at > $2) AND (m.text_fa IS NOT NULL OR m.text_en IS NOT NULL)`

// MaintenanceNotice is the banner a tenant sees now: the text in the user's language (the other when that one is empty) and its end. found is
// false when the banner is off, has ended, or has no text, so a row that says "on" with its time passed shows nothing (8.3).
func (t Tx) MaintenanceNotice(user uuid.UUID, now time.Time) (text string, until *time.Time, found bool, err error) {
	var fa, en *string
	var locale string
	ok, err := notFound(t.tx.QueryRow(t.ctx, qMaintenanceNotice, user, now, t.tenant).Scan(&fa, &en, &until, &locale))
	if err != nil || !ok {
		return "", nil, false, err
	}
	first, second := fa, en
	if locale == "en" {
		first, second = en, fa
	}
	switch {
	case first != nil && *first != "":
		text = *first
	case second != nil && *second != "":
		text = *second
	default:
		return "", nil, false, nil
	}
	return text, until, true, nil
}

// ---------------------------------------------------------------------------
// Feedback

// FeedbackItem is a row of feedback_items. Context is the stored JSON object as text, empty for none.
type FeedbackItem struct {
	TenantID   uuid.UUID
	ID         uuid.UUID
	Kind       string
	Status     string
	Body       string
	Context    []byte
	AdminReply *string
	RepliedAt  *time.Time
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

const feedbackCols = `tenant_id, id, kind, status, body, context, admin_reply, replied_at, created_at, updated_at`

func scanFeedback(row pgx.Row) (FeedbackItem, error) {
	var f FeedbackItem
	err := row.Scan(&f.TenantID, &f.ID, &f.Kind, &f.Status, &f.Body, &f.Context, &f.AdminReply, &f.RepliedAt, &f.CreatedAt, &f.UpdatedAt)
	return f, err
}

const qFeedbackGet = `SELECT ` + feedbackCols + ` FROM ctrlz.feedback_items WHERE tenant_id = $1 AND id = $2`

// FeedbackGet reads one item of the transaction's tenant. found is false for an id that is none of this tenant's, which is how an item of
// another tenant reads from here (tenant_isolation and the predicate agree).
func (t Tx) FeedbackGet(id uuid.UUID) (FeedbackItem, bool, error) {
	f, err := scanFeedback(t.tx.QueryRow(t.ctx, qFeedbackGet, t.tenant, id))
	ok, err := notFound(err)
	return f, ok, err
}

// $1 the tenant, $2 the creation time and $3 the id the page ended at (NULL, NULL for the first page), $4 the page size.
const qFeedbackOwnPage = `SELECT ` + feedbackCols + ` FROM ctrlz.feedback_items
WHERE tenant_id = $1 AND ($2::timestamptz IS NULL OR (created_at, id) < ($2::timestamptz, $3::uuid))
ORDER BY created_at DESC, id DESC LIMIT $4`

// FeedbackOwnPage lists the tenant's own items, newest first, after a cursor.
func (t Tx) FeedbackOwnPage(after Cursor, limit int) ([]FeedbackItem, error) {
	at, id := after.args()
	rows, err := t.tx.Query(t.ctx, qFeedbackOwnPage, t.tenant, at, id, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []FeedbackItem
	for rows.Next() {
		f, err := scanFeedback(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, f)
	}
	return out, sanitize(rows.Err())
}

// $2 the new state, $3 the id, $4 the state it must be in, $5 the updated_at the page read. A move that lost a race matches no row.
const qFeedbackSetStatus = `UPDATE ctrlz.feedback_items SET status = $3 WHERE tenant_id = $1 AND id = $2 AND status = $4 AND updated_at = $5 RETURNING ` + feedbackCols

// FeedbackSetStatus moves an item from one state to another, and only when it is still in the state and at the time the caller read. ok is
// false when it is not, which the route answers as 409 conflict.
func (t Tx) FeedbackSetStatus(id uuid.UUID, from, to string, readAt time.Time) (FeedbackItem, bool, error) {
	f, err := scanFeedback(t.tx.QueryRow(t.ctx, qFeedbackSetStatus, t.tenant, id, to, from, readAt))
	ok, err := notFound(err)
	return f, ok, err
}

const qFeedbackReply = `UPDATE ctrlz.feedback_items SET status = 'replied', admin_reply = $3, replied_at = now() WHERE tenant_id = $1 AND id = $2 AND updated_at = $4
RETURNING ` + feedbackCols

// FeedbackReply writes the answer, whatever state the item is in, when it is still at the time the caller read. ok is false otherwise.
func (t Tx) FeedbackReply(id uuid.UUID, text string, readAt time.Time) (FeedbackItem, bool, error) {
	f, err := scanFeedback(t.tx.QueryRow(t.ctx, qFeedbackReply, t.tenant, id, text, readAt))
	ok, err := notFound(err)
	return f, ok, err
}

const qNotificationAddLinked = `INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params, link) VALUES ($1, $2, $3, '{}', $4)`

// NotificationAddLinked writes a notice that opens a page of the panel (`feedback_replied` opens /support). The link is a path of our own, set by
// the caller from a constant and never from a request.
func (t Tx) NotificationAddLinked(kind, severity, link string) error {
	_, err := t.tx.Exec(t.ctx, qNotificationAddLinked, t.tenant, kind, severity, link)
	return sanitize(err)
}

// FeedbackRow is a line of the admin inbox: no body, only its first 200 characters.
type FeedbackRow struct {
	TenantID  uuid.UUID
	ID        uuid.UUID
	Kind      string
	Status    string
	Excerpt   string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// $1 the filters (NULL for none): kind, status, tenant. $4 the creation time, tenant and id the page ended at, $7 the page size. Every tenant's rows
// are read under the admin_read policy; the list holds an excerpt and never the context.
const qFeedbackInbox = `SELECT tenant_id, id, kind, status, left(body, 200), created_at, updated_at FROM ctrlz.feedback_items
WHERE ($1::text IS NULL OR kind = $1) AND ($2::text IS NULL OR status = $2) AND ($3::uuid IS NULL OR tenant_id = $3)
  AND ($4::timestamptz IS NULL OR (created_at, tenant_id, id) < ($4::timestamptz, $5::uuid, $6::uuid))
ORDER BY created_at DESC, tenant_id DESC, id DESC LIMIT $7`

// FeedbackInboxKey is the sort key of the last row of an inbox page.
type FeedbackInboxKey struct {
	At     time.Time
	Tenant uuid.UUID
	ID     uuid.UUID
}

// FeedbackInbox lists items of every tenant, newest first. A filter of "" (or the nil uuid) is no filter. after is nil for the first page.
func (g GlobalTx) FeedbackInbox(kind, status string, tenant uuid.UUID, after *FeedbackInboxKey, limit int) ([]FeedbackRow, error) {
	var at, tn, id any
	if after != nil {
		at, tn, id = after.At, after.Tenant, after.ID
	}
	rows, err := g.tx.Query(g.ctx, qFeedbackInbox, emptyNull(kind), emptyNull(status), nilUUID(tenant), at, tn, id, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []FeedbackRow
	for rows.Next() {
		var r FeedbackRow
		if err := rows.Scan(&r.TenantID, &r.ID, &r.Kind, &r.Status, &r.Excerpt, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

// ---------------------------------------------------------------------------
// The sweep of answered feedback (8.2, D31)

// The worker reads tenant_id, id, status and updated_at of feedback_items and deletes (migration 0139). The statement names its tenant ($3)
// in the DELETE and in the subselect that sets the batch bound, and does not lean on tenant_isolation: the worker's policies on this table
// (worker_feedback_read USING (true), worker_feedback_sweep) are permissive and Postgres ORs them with tenant_isolation, so without the
// predicate one tenant's transaction would delete, and scan, every tenant's answered rows. It deletes only rows that were answered or closed,
// and a row that is neither is not the worker's: the policy worker_feedback_sweep says so as well. Like the unblock sweep it bounds the batch by the age of the limit-th oldest row and not by
// a locking subselect, because the worker has no UPDATE on the table and so cannot lock a row first; nobody else deletes a feedback item, and a
// row that old is not written (a reply or a move makes updated_at current).
const qFeedbackSweep = `DELETE FROM ctrlz.feedback_items WHERE tenant_id = $3::uuid AND status IN ('replied', 'closed') AND updated_at < $1::timestamptz AND updated_at <= COALESCE((SELECT f.updated_at FROM ctrlz.feedback_items f WHERE f.tenant_id = $3::uuid AND f.status IN ('replied', 'closed') AND f.updated_at < $1::timestamptz ORDER BY f.updated_at OFFSET $2::int - 1 LIMIT 1), $1::timestamptz)`

// FeedbackSweep deletes the limit oldest answered or closed items of the tenant whose last change is before cutoff, and says how many. Rows that
// share the time of the limit-th go with it, so a batch can pass limit by that many.
func (t Tx) FeedbackSweep(cutoff time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, nil
	}
	tag, err := t.tx.Exec(t.ctx, qFeedbackSweep, cutoff, int32(limit), t.tenant)
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}
