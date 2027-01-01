package store_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The statements internal/updates added to the worker (updates_worker.go), as the worker role, against the migrated schema. These tables
// have no tenant, so the boundary under test is the role: what the worker's grants and the RESTRICTIVE policies of 0117 let it do.

func openAlerts(t *testing.T, ctx context.Context, db *testpg.DB, kind string) int {
	t.Helper()
	var n int
	if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND resolved_at IS NULL`, []any{kind}, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestP6WorkerAlertCloseEndsOnlyItsOwnKindAndKey(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	params, err := closed.NewParams(struct {
		Class updates.Class `json:"class"`
	}{updates.ClassFilters})
	if err != nil {
		t.Fatal(err)
	}
	key := closed.NewKey(updates.ClassFilters)
	other := closed.NewKey(updates.ClassGeoIP)
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if ok, err := g.AlertOnce("warning", "update_failed", key, params); err != nil || !ok {
			return fmt.Errorf("raise: %v %v", ok, err)
		}
		if ok, err := g.AlertOnce("warning", "update_failed", other, params); err != nil || !ok {
			return fmt.Errorf("raise other: %v %v", ok, err)
		}
		// A kind that is the hub's and only an admin's ack may end.
		_, err := g.AlertOnce("critical", "cert_row_refused", key, params)
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if n, err := g.WorkerAlertClose("update_failed", key); err != nil || n != 1 {
			return fmt.Errorf("close: %d %v, want 1", n, err)
		}
		if n, err := g.WorkerAlertClose("update_failed", key); err != nil || n != 0 {
			return fmt.Errorf("close again: %d %v, want 0", n, err)
		}
		if n, err := g.WorkerAlertClose("cert_row_refused", key); err != nil || n != 0 {
			return fmt.Errorf("the worker closed a kind that is not its own: %d %v", n, err)
		}
		return nil
	})
	if n := openAlerts(t, ctx, db, "update_failed"); n != 1 {
		t.Fatalf("%d update_failed alerts open, want the other class's one", n)
	}
	if n := openAlerts(t, ctx, db, "cert_row_refused"); n != 1 {
		t.Fatalf("%d cert_row_refused alerts open, want it untouched", n)
	}
	// A key that is off the closed list is refused before it reaches the database.
	if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.WorkerAlertClose("update_failed", closed.NewKey(updates.Class("not-a-class")))
		return err
	}); err == nil {
		t.Fatal("an empty key closed something")
	}
}

func TestP6UploadHandoverFindsReceivedUploadsByHash(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	op, op2 := uuid.MustParse(p6Operator), uuid.MustParse(p6Operator2)
	sha, otherSHA := make([]byte, 32), make([]byte, 32)
	sha[0], otherSHA[0] = 1, 2
	var first, second uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		if first, err = g.BundleUploadStart(op, 100, sha); err != nil {
			return err
		}
		if _, err = g.BundleUploadChunk(op, first, 0); err != nil {
			return err
		}
		if _, err = g.BundleUploadReceived(op, first); err != nil {
			return err
		}
		// The second admin's upload has the same hash and is still open: it names no file yet.
		second, err = g.BundleUploadStart(op2, 100, sha)
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		got, err := g.BundleUploadsReceivedBySHA256(sha)
		if err != nil || len(got) != 1 || got[0].ID != first {
			return fmt.Errorf("by hash: %+v %v, want only the received upload", got, err)
		}
		if got, err := g.BundleUploadsReceivedBySHA256(otherSHA); err != nil || len(got) != 0 {
			return fmt.Errorf("another hash: %+v %v", got, err)
		}
		live, err := g.BundleUploadsLive(10)
		if err != nil || len(live) != 2 {
			return fmt.Errorf("live uploads %v %v, want the open and the received one", live, err)
		}
		if ok, err := g.BundleUploadSetState(first, "taken", ""); err != nil || !ok {
			return fmt.Errorf("taking: %v %v", ok, err)
		}
		live, err = g.BundleUploadsLive(10)
		if err != nil || len(live) != 1 || live[0] != second {
			return fmt.Errorf("live after taking %v %v", live, err)
		}
		if got, err := g.BundleUploadsReceivedBySHA256(sha); err != nil || len(got) != 0 {
			return fmt.Errorf("a taken upload is still handed over: %+v %v", got, err)
		}
		return nil
	})
}

func TestP6SweepsDeleteOnlyWhatThePolicyAllowsAndInBatches(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	op := uuid.MustParse(p6Operator)
	var oldReqs [3]uuid.UUID
	var freshReq uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		for i := range oldReqs {
			id, err := g.BundleRequestCreate(store.BundleRequest{Action: "fetch", Class: "filters", CreatedBy: op})
			if err != nil {
				return err
			}
			oldReqs[i] = id
		}
		var err error
		freshReq, err = g.BundleRequestCreate(store.BundleRequest{Action: "fetch", Class: "geoip", CreatedBy: op})
		return err
	})
	for _, id := range oldReqs {
		if err := db.Exec(ctx, `UPDATE ctrlz.bundle_requests SET created_at = now() - interval '31 days' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	// A worker whose clock runs a year ahead asks for a cutoff in the future: the policy, not the cutoff, keeps the fresh request.
	farAhead := time.Now().AddDate(1, 0, 0)
	var total int
	for {
		var n int
		global(t, ctx, worker, func(g store.GlobalTx) error {
			var err error
			n, err = g.BundleRequestsDeleteOldBatch(farAhead, 2)
			return err
		})
		total += n
		if n < 2 {
			break
		}
	}
	if total != 3 {
		t.Fatalf("%d requests deleted, want the 3 old ones", total)
	}
	var left int
	if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.bundle_requests WHERE id = $1`, []any{freshReq}, &left); err != nil || left != 1 {
		t.Fatalf("the fresh request: %d rows, %v", left, err)
	}

	// Uploads: a day.
	var oldUp, freshUp uuid.UUID
	op2 := uuid.MustParse(p6Operator2)
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		if oldUp, err = g.BundleUploadStart(op, 10, nil); err != nil {
			return err
		}
		freshUp, err = g.BundleUploadStart(op2, 10, nil)
		return err
	})
	if err := db.Exec(ctx, `UPDATE ctrlz.bundle_uploads SET created_at = now() - interval '2 days' WHERE id = $1`, oldUp); err != nil {
		t.Fatal(err)
	}
	var n int
	global(t, ctx, worker, func(g store.GlobalTx) error {
		var err error
		n, err = g.BundleUploadsDeleteOldBatch(farAhead, 10)
		return err
	})
	if n != 1 {
		t.Fatalf("%d uploads deleted, want the one that is a day old", n)
	}
	if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.bundle_uploads WHERE id = $1`, []any{freshUp}, &left); err != nil || left != 1 {
		t.Fatalf("the fresh upload: %d rows, %v", left, err)
	}
	if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.BundleUploadsDeleteOldBatch(time.Now(), 0)
		return err
	}); err == nil {
		t.Fatal("a batch of no rows was accepted")
	}
}

// BundleRequestSettle (O3b-r1-4): the rollback of a request is answered when the worker takes it, and the importer's result replaces that
// answer. Only an answered request that still says what the worker wrote is settled, and only once.
func TestP6RequestSettleReplacesOnlyTheClaimedAnswer(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	op := uuid.MustParse(p6Operator)
	var id, open uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		if id, err = g.BundleRequestCreate(store.BundleRequest{Action: "rollback", Kind: "filters", Version: 3, CreatedBy: op}); err != nil {
			return err
		}
		open, err = g.BundleRequestCreate(store.BundleRequest{Action: "rollback", Kind: "geoip", Version: 3, CreatedBy: op})
		return err
	})
	at := time.Now().UTC()
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if ok, err := g.BundleRequestSettle(id, "import_failed", "ok"); err != nil || ok {
			return fmt.Errorf("an open request was settled: %v %v", ok, err)
		}
		r, found, err := g.BundleRequestNext()
		if err != nil || !found || r.ID != id {
			return fmt.Errorf("next %+v %v %v", r, found, err)
		}
		if ok, err := g.BundleRequestDone(id, at, store.RollbackRunning); err != nil || !ok {
			return fmt.Errorf("claim: %v %v", ok, err)
		}
		// Only the claimed rollback is one that runs: not the open one beside it.
		if ids, err := g.BundleRollbacksRunning(8); err != nil || !slices.Equal(ids, []uuid.UUID{id}) {
			return fmt.Errorf("running rollbacks %v (%v), want the claimed one", ids, err)
		}
		if ok, err := g.BundleRequestSettle(id, "held", "ok"); err != nil || ok {
			return fmt.Errorf("settled from another result: %v %v", ok, err)
		}
		if ok, err := g.BundleRequestSettle(id, store.RollbackRunning, "ok"); err != nil || !ok {
			return fmt.Errorf("settle: %v %v", ok, err)
		}
		if ok, err := g.BundleRequestSettle(id, store.RollbackRunning, "bundle_state"); err != nil || ok {
			return fmt.Errorf("a settled request was settled again: %v %v", ok, err)
		}
		if ids, err := g.BundleRollbacksRunning(8); err != nil || len(ids) != 0 {
			return fmt.Errorf("running rollbacks %v (%v) after the answer, want none", ids, err)
		}
		// The other request is still the next one, answered or not by anybody else.
		if r, found, err := g.BundleRequestNext(); err != nil || !found || r.ID != open {
			return fmt.Errorf("next after the settle %+v %v %v", r, found, err)
		}
		return nil
	})
	var got string
	if err := db.Scan(ctx, `SELECT result_code FROM ctrlz.bundle_requests WHERE id = $1`, []any{id}, &got); err != nil || got != "ok" {
		t.Fatalf("stored result %q (%v), want ok", got, err)
	}
}

// BundleRollbacksNewest is what GET /updates reads to say that a rollback did not go back (6.2 item 5), so it runs as the admin role: one row
// a kind, the newest, open ones included, and no request of another action. It fails when an older answer of a kind hides the newest one, when
// an activation or a fetch is read as a rollback, or when the admin role may not read the columns.
func TestP6RollbacksNewestIsOneRowAKind(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	op := uuid.MustParse(p6Operator)
	ask := func(r store.BundleRequest) (id uuid.UUID) {
		t.Helper()
		global(t, ctx, admin, func(g store.GlobalTx) (err error) {
			r.CreatedBy = op
			id, err = g.BundleRequestCreate(r)
			return err
		})
		return id
	}
	old := ask(store.BundleRequest{Action: "rollback", Kind: "geoip", Version: 3})
	newest := ask(store.BundleRequest{Action: "rollback", Kind: "geoip", Version: 4})
	filters := ask(store.BundleRequest{Action: "rollback", Kind: "filters", Version: 5})
	ask(store.BundleRequest{Action: "activate", Kind: "node", Version: 6})
	ask(store.BundleRequest{Action: "fetch", Class: "geoip"})
	at := time.Now().UTC().Truncate(time.Microsecond)
	global(t, ctx, worker, func(g store.GlobalTx) error {
		for id, code := range map[uuid.UUID]string{old: "files_missing", newest: "root_expired"} {
			if ok, err := g.BundleRequestDone(id, at, code); err != nil || !ok {
				return fmt.Errorf("answer: %v %v", ok, err)
			}
		}
		return nil
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		got, err := g.BundleRollbacksNewest()
		if err != nil || len(got) != 2 {
			return fmt.Errorf("rows %+v: %v", got, err)
		}
		byKind := map[string]store.BundleRequest{got[0].Kind: got[0], got[1].Kind: got[1]}
		if r := byKind["geoip"]; r.ID != newest || r.ResultCode != "root_expired" || r.DoneAt == nil || !r.DoneAt.Equal(at) {
			return fmt.Errorf("geoip %+v, want the newest and its answer", r)
		}
		if r := byKind["filters"]; r.ID != filters || r.DoneAt != nil {
			return fmt.Errorf("filters %+v, want the open request", r)
		}
		return nil
	})
}
