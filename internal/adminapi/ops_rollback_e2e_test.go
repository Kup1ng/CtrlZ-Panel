package adminapi

import (
	"context"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// slowRollback is a filters importer whose rollback lets the test look at the panel while it runs.
type slowRollback struct {
	during func()
	calls  int
}

func (i *slowRollback) Kind() updates.Kind { return signv1.Kind_KIND_FILTERS }
func (i *slowRollback) Import(context.Context, fs.FS, *updates.Manifest, updates.Origin) (updates.Result, error) {
	return updates.Unchanged(), nil
}
func (i *slowRollback) Rollback(context.Context) (updates.Result, error) {
	i.calls++
	i.during()
	return updates.Activated(91), nil
}

// p6-ops 6.2 item 5 and 10.1 over the real SQL and the real roles, route to worker to route: what GET /updates says of a rollback from the
// moment it is asked until it is answered, that a second one of the kind is refused all that time, what a claim left by a stopped worker
// becomes, and that two requests made at the same moment queue one rollback and not two.
//
// Mutations that fail it: a claim that writes a failure code (the page says failed while the importer runs); a view that does not tell a
// waiting or running request (no rollback_running); a count that leaves out the running one (the second request is taken during the run) or
// counts answered ones (the next rollback is refused for good); a worker that does not close a claim nobody runs; a route that does not ask
// again after its audit row (the request made at the same moment is taken).
func TestARollbackIsShownAsRunningUntilItIsAnsweredAndIsAskedOnce(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	w := newOpsWorld(t, t.TempDir())
	isoBundle(t, r, "filters", 90, "previous")
	active := isoBundle(t, r, "filters", 91, "active")
	// The files of both rows, or the worker's start would fail them as files_missing.
	for _, v := range []string{"90", "91"} {
		if err := os.MkdirAll(filepath.Join(w.bundles, "filters", v), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	rollbackPath := "/bundles/" + active + ":rollback"
	filters := func() gen.UpdateRow {
		t.Helper()
		var v gen.UpdatesView
		b.get("/updates").want(200, "").json(&v)
		for _, it := range v.Items {
			if it.Class == "filters" {
				return it
			}
		}
		t.Fatalf("GET /updates has no filters row: %+v", v.Items)
		return gen.UpdateRow{}
	}
	// running is what the panel says while a rollback waits or runs: running, no failure, and no second one.
	running := func(when string) {
		t.Helper()
		if row := filters(); row.RollbackRunning == nil || !*row.RollbackRunning || row.RollbackError != nil {
			t.Fatalf("%s: rollback_running %v, rollback_error %v, want running and no error", when, row.RollbackRunning, row.RollbackError)
		}
		b.post(rollbackPath, nil).want(409, "rollback_open")
	}
	result := func(id any) (code string) {
		t.Helper()
		r.env.Scan(t, `SELECT coalesce(result_code, '') FROM ctrlz.bundle_requests WHERE id = $1`, []any{id}, &code)
		return code
	}

	var acc gen.BundleRequestAccepted
	imp := &slowRollback{}
	imp.during = func() {
		if got := result(acc.Id); got != store.RollbackRunning {
			t.Fatalf("the claimed request says %q while the importer runs, want %q", got, store.RollbackRunning)
		}
		running("while the importer runs")
	}
	e, err := updates.New(updates.Config{
		DB: updates.PG{S: r.env.Worker(t)}, Log: slog.New(slog.DiscardHandler), Holder: "w1",
		BundlesDir: w.bundles, InboxDir: w.inbox, TrustDir: w.trust, CatalogKeyFile: w.key, Importers: []updates.Importer{imp},
	})
	if err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		if err := e.Tick(r.env.Ctx); err != nil {
			t.Fatalf("tick: %v", err)
		}
	}

	b.post(rollbackPath, nil).want(202, "").json(&acc)
	running("before the worker took it")
	tick()
	if got := result(acc.Id); got != "ok" || imp.calls != 1 {
		t.Fatalf("result %q after %d rollbacks, want ok after 1", got, imp.calls)
	}
	if row := filters(); row.RollbackRunning != nil || row.RollbackError != nil {
		t.Fatalf("after it went back: %+v", row)
	}

	// An answered one does not stand in the way of the next. That one is left as a worker killed inside the importer leaves it.
	var left gen.BundleRequestAccepted
	b.post(rollbackPath, nil).want(202, "").json(&left)
	r.env.Exec(t, `UPDATE ctrlz.bundle_requests SET done_at = now(), result_code = $2 WHERE id = $1`, left.Id, store.RollbackRunning)
	tick()
	if got := result(left.Id); got != "import_failed" || imp.calls != 1 {
		t.Fatalf("a claim nobody runs: result %q after %d rollbacks, want import_failed and no second run", got, imp.calls)
	}
	if row := filters(); row.RollbackRunning != nil || row.RollbackError == nil || *row.RollbackError != "import_failed" {
		t.Fatalf("after the claim was closed: %+v", row)
	}

	// Two requests at the same moment. The first is held between its audit row and its commit, so the second passes its first look, which
	// cannot see an uncommitted row, and then waits for the audit chain's lock.
	answer := make(chan *aresp, 1)
	held := r.env.Admin(t).WithGlobal(r.env.Ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		row, err := g.BundleGet("filters", 91)
		if err != nil {
			return err
		}
		if _, err := g.BundleRequestCreate(store.BundleRequest{Action: "rollback", Kind: "filters", Version: 90, CreatedBy: seedAdmin}); err != nil {
			return err
		}
		kind, _ := audit.ParseBundleKind("filters")
		if _, err := audit.Admin(g, time.Now(), seedAdmin, netip.Addr{}, audit.BundleRollback{Bundle: row.ID, Kind: kind, Version: 90}); err != nil {
			return err
		}
		go func() { answer <- b.post(rollbackPath, nil) }()
		if !testwait.Holds(5*time.Second, 10*time.Millisecond, func() bool {
			var waiting int
			r.env.Scan(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND wait_event = 'advisory'`, nil, &waiting)
			return waiting > 0
		}) {
			t.Error("the second request never waited for the audit lock")
		}
		return nil
	})
	if held != nil {
		t.Fatal(held)
	}
	(<-answer).want(409, "rollback_open")
	var open int
	r.env.Scan(t, `SELECT count(*) FROM ctrlz.bundle_requests WHERE action = 'rollback' AND done_at IS NULL`, nil, &open)
	if open != 1 {
		t.Fatalf("%d rollbacks wait, want the one that was first", open)
	}
}
