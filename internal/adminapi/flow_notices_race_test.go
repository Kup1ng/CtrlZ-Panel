package adminapi

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The guards that decide a lost race in package B5 (p7-admin-ops 8.1, 8.2). A route reads before it writes, so a test that sends a stale
// stamp over HTTP only reaches the read-side check. These tests go to the statements: the write itself must refuse a row that changed after
// the read, which no request can arrange but two admins at the same time can.

// clearNoticeSeed removes the announcements and feedback items that the shared fixture plants (a global "hello", one notice for each seeded
// tenant, one message each), so a test that counts or lists them starts from nothing. Every test has a database of its own.
func (r *rig) clearNoticeSeed(t *testing.T) {
	t.Helper()
	r.env.Exec(t, `DELETE FROM ctrlz.announcements`)
	r.env.Exec(t, `DELETE FROM ctrlz.feedback_items`)
}

// TestFeedbackWritesRefuseARowThatChangedAfterTheRead drives FeedbackSetStatus and FeedbackReply with a stamp that is one microsecond off, the
// state of an item that another admin touched between this admin's read and write. The predicate in the UPDATE is what refuses it: take
// `AND updated_at = ...` out of qFeedbackSetStatus or qFeedbackReply and this fails.
func TestFeedbackWritesRefuseARowThatChangedAfterTheRead(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a := r.newOTUser(t, b)
	other := r.newOTUser(t, b)
	id := r.newFeedback(t, a.Tenant, "contact", "first")
	otherID := r.newFeedback(t, other.Tenant, "contact", "second")

	var stamp time.Time
	r.env.Scan(t, `SELECT updated_at FROM ctrlz.feedback_items WHERE id = $1`, []any{id}, &stamp)
	stale := stamp.Add(-time.Microsecond)

	state := func(item uuid.UUID) (status string, replies int) {
		r.env.Scan(t, `SELECT status, (SELECT count(*) FROM ctrlz.feedback_items WHERE admin_reply IS NOT NULL) FROM ctrlz.feedback_items WHERE id = $1`, []any{item}, &status, &replies)
		return
	}
	on := func(tenant uuid.UUID, fn func(tx store.Tx) error) error {
		return r.adm.WithTenant(r.env.Ctx, tenant, store.TxOpts{}, fn)
	}

	// A move that read an older time matches no row, and the item is as it was.
	if err := on(a.Tenant, func(tx store.Tx) error {
		_, ok, err := tx.FeedbackSetStatus(id, "new", "read", stale)
		if err != nil || ok {
			return fmt.Errorf("a move at a stale stamp: ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if s, _ := state(id); s != "new" {
		t.Fatalf("a refused move left the status %q", s)
	}
	// The state it must start from is part of the same predicate.
	if err := on(a.Tenant, func(tx store.Tx) error {
		_, ok, err := tx.FeedbackSetStatus(id, "read", "closed", stamp)
		if err != nil || ok {
			return fmt.Errorf("a move from the wrong state: ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A reply at a stale stamp writes nothing, and the notice the route writes before it goes with the transaction: the route returns the
	// conflict, which is the error here.
	errLost := fmt.Errorf("the reply lost the race")
	err := on(a.Tenant, func(tx store.Tx) error {
		if err := tx.NotificationAddLinked(feedbackRepliedKind, "info", feedbackRepliedLink); err != nil {
			return err
		}
		_, ok, err := tx.FeedbackReply(id, "late answer", stale)
		if err != nil {
			return err
		}
		if ok {
			t.Error("a reply at a stale stamp wrote")
			return nil
		}
		return errLost
	})
	if err == nil || err.Error() != errLost.Error() {
		t.Fatalf("reply transaction = %v", err)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE kind = 'feedback_replied'`); n != 0 {
		t.Fatalf("a reply that lost the race left %d notices", n)
	}
	if s, replies := state(id); s != "new" || replies != 0 {
		t.Fatalf("a refused reply left status %q and %d answers", s, replies)
	}

	// The same calls at the stamp that was read win, and only for the tenant that names the item: the other tenant's transaction finds no row
	// under this id (two-tenant, 13.1).
	if err := on(other.Tenant, func(tx store.Tx) error {
		if _, ok, err := tx.FeedbackSetStatus(id, "new", "read", stamp); err != nil || ok {
			return fmt.Errorf("another tenant moved the item: ok=%v err=%v", ok, err)
		}
		if _, ok, err := tx.FeedbackReply(id, "not yours", stamp); err != nil || ok {
			return fmt.Errorf("another tenant answered the item: ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := on(a.Tenant, func(tx store.Tx) error {
		if _, ok, err := tx.FeedbackSetStatus(id, "new", "read", stamp); err != nil || !ok {
			return fmt.Errorf("the move at the stamp that was read: ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if s, _ := state(otherID); s != "new" {
		t.Fatalf("the other tenant's item is %q", s)
	}
}

// TestAnnouncementCreatesAreOrdered holds the one row that gates the cap of 20 and starts two creates with nineteen announcements in place. A
// create that does not take the row would answer at once, and both would pass the count; with the row taken first both wait, the first to
// get it writes the twentieth, and the second counts it and is refused.
func TestAnnouncementCreatesAreOrdered(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.clearNoticeSeed(t)
	for i := 0; i < 19; i++ {
		r.env.Exec(t, `INSERT INTO ctrlz.announcements (audience, body, title, severity, banner) VALUES ('all', $1, 't', 'info', true)`, fmt.Sprintf("seed %d", i))
	}

	holder, err := r.env.DB.Super(r.env.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(r.env.Ctx)
	tx, err := holder.Begin(r.env.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			tx.Rollback(r.env.Ctx)
		}
	}()
	if _, err := tx.Exec(r.env.Ctx, `SELECT 1 FROM ctrlz.maintenance_settings FOR NO KEY UPDATE`); err != nil {
		t.Fatal(err)
	}

	codes := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func() { codes <- b.post("/announcements", annBody("all", nil)).Code }()
	}
	// Both creates are queued on the held row: the condition the test needs, read from the server and not guessed from a pause.
	testwait.UntilEvery(t, 30*time.Second, 25*time.Millisecond, "both creates to wait for the gate row", func() bool {
		return r.count(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) >= 2
	})
	select {
	case c := <-codes:
		t.Fatalf("a create answered %d while the gate row was held", c)
	default:
	}
	if err := tx.Commit(r.env.Ctx); err != nil {
		t.Fatal(err)
	}
	released = true

	got := map[int]int{}
	for i := 0; i < 2; i++ {
		got[testwait.Receive(t, codes, 30*time.Second, "a create to answer after the gate row was released")]++
	}
	if got[201] != 1 || got[409] != 1 {
		t.Fatalf("answers = %v, want one 201 and one 409", got)
	}
	if n := r.annCount(t); n != 20 {
		t.Fatalf("%d announcements, want 20", n)
	}
}
