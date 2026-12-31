package adminapi

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// unreachableGetter is the fetch client of a worker whose source cannot be reached. The fetch function below fails before it is asked, so it is a
// stand-in for a client that must exist, not a part of what the test examines.
type unreachableGetter struct{}

func (unreachableGetter) Get(context.Context, fetch.Request, io.Writer) (fetch.Response, error) {
	return fetch.Response{}, &fetch.Error{Code: fetch.CodeUnreachable}
}

// T-361 (D4), p6-ops 6.2 item 5, 6.6 and 10.1: the manual way over the real SQL, route to worker to route. An admin POSTs /updates/filters:fetch (the route
// writes a bundle_requests row and an audit row), the worker's engine, on the same database and with a fetch function that fails as unreachable, takes a
// beat and answers the request, and GET /updates (the admin's own read through its role and mapping) then says the class is failing with the code and one
// failure. The class is due when the request is posted, so the class pass of the same beat would fetch again if the request did not move the clock as a
// scheduled try does (6.2 item 5): the fetch function is counted, and the try is a single one with the 15-minute backoff of a first failure.
//
// Mutations that fail it: a route that writes no request row, or one the worker does not read (the request stays open); a worker that answers a failed
// fetch as done with no code, or does not record the try against the class (state, failures or last_error of GET /updates differ); a view that maps
// the class row's columns wrongly; a request counted twice (two calls of the fetch function and failures 2, once by the request and once by the class pass of the same beat); a request that
// does not move next_try_at (the class stays due and the pass fetches again); a request that moves it without the backoff of a failed try.
func TestAnAdminFetchRequestReachesTheWorkerAndTheAdminReadsItsFailure(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	w := newOpsWorld(t, t.TempDir())
	// The route queues a fetch for an online class only, and the class row says so before any worker has started (the worker's own first beat
	// writes the same fact from its wiring).
	r.env.Exec(t, `UPDATE ctrlz.update_status SET online = true, enabled = true, next_try_at = now() - interval '1 hour' WHERE class = 'filters'`)
	// The class has a version in use before the request (T-361 d): an active bundles row with its directory (or the worker's start would fail the row
	// as files_missing) and the class row naming it. A failed fetch must leave both alone, and an active_version that the beat cleared or a row it
	// deactivated is then visible, which a class that never had one cannot show.
	const inUse = 4242
	isoBundle(t, r, "filters", inUse, "active")
	if err := os.MkdirAll(filepath.Join(w.bundles, "filters", strconv.Itoa(inUse)), 0o755); err != nil {
		t.Fatal(err)
	}
	r.env.Exec(t, `UPDATE ctrlz.update_status SET active_version = $1 WHERE class = 'filters'`, int64(inUse))
	var calls atomic.Int32
	e, err := updates.New(updates.Config{
		DB: updates.PG{S: r.env.Worker(t)}, Log: slog.New(slog.DiscardHandler), Holder: "w1",
		BundlesDir: w.bundles, InboxDir: w.inbox, TrustDir: w.trust, CatalogKeyFile: w.key,
		Catalog: unreachableGetter{},
		Fetchers: map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(context.Context, fetch.Getter, string) error {
			calls.Add(1)
			return &fetch.Error{Code: fetch.CodeUnreachable}
		}},
		Importers: []updates.Importer{&routeImporter{}},
	})
	if err != nil {
		t.Fatal(err)
	}

	var acc gen.BundleRequestAccepted
	b.post("/updates/filters:fetch", nil).want(202, "").json(&acc)
	var done bool
	var code string
	r.env.Scan(t, `SELECT done_at IS NOT NULL, coalesce(result_code, '') FROM ctrlz.bundle_requests WHERE id = $1`, []any{acc.Id}, &done, &code)
	if done {
		t.Fatalf("the request is done before the worker took a beat (result %q)", code)
	}
	if err := e.Tick(r.env.Ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	r.env.Scan(t, `SELECT done_at IS NOT NULL, coalesce(result_code, '') FROM ctrlz.bundle_requests WHERE id = $1`, []any{acc.Id}, &done, &code)
	if !done || code != "unreachable" {
		t.Fatalf("the request after the beat: done %v with result %q, want done with unreachable", done, code)
	}

	var v gen.UpdatesView
	b.get("/updates").want(200, "").json(&v)
	var row *gen.UpdateRow
	for i := range v.Items {
		if v.Items[i].Class == "filters" {
			row = &v.Items[i]
		}
	}
	if row == nil {
		t.Fatalf("GET /updates has no filters row: %+v", v.Items)
	}
	if row.State != "failing" || row.Failures != 1 || row.LastError == nil || *row.LastError != "unreachable" {
		t.Fatalf("GET /updates after the failed fetch: %+v, want failing with one failure and unreachable", *row)
	}
	// The version in use is still the one in use, in the admin's view, in the class row and in the bundles row. Mutations: a failed request path that clears
	// active_version (the view says none), or deactivates the row (its state is not active).
	if row.ActiveVersion == nil || *row.ActiveVersion != inUse {
		t.Fatalf("GET /updates after the failed fetch: active_version %v, want %d kept", row.ActiveVersion, inUse)
	}
	var state string
	r.env.Scan(t, `SELECT state FROM ctrlz.bundles WHERE kind = 'filters' AND version = $1`, []any{int64(inUse)}, &state)
	if state != "active" {
		t.Fatalf("the bundles row of the version in use is %q after the failed fetch, want active", state)
	}
	// One try only: the request ran it and moved the clock, so the class pass of the same beat found the class not due.
	if n := calls.Load(); n != 1 {
		t.Fatalf("the fetch function was called %d times in one beat, want exactly 1", n)
	}
	// The clock moved as a failed scheduled try moves it: the first failure waits 15 minutes (p6-ops 6.2), counted from the try.
	var wait float64
	var ahead bool
	r.env.Scan(t, `SELECT extract(epoch FROM next_try_at - last_try_at)::float8, next_try_at > now() FROM ctrlz.update_status WHERE class = 'filters'`, nil, &wait, &ahead)
	if !ahead || wait < 14*60 || wait > 16*60 {
		t.Fatalf("next_try_at is %.0f s after the try (in the future: %v), want about 15 minutes", wait, ahead)
	}
}
