package adminapi

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// An add to the never-proxied list asks for a build on the real schema and with the admin role's grants: the route reads the open request, the
// unique index of open requests decides what folds, and the worker takes the row. The route tests of catalog_client_test.go run on a fake.
//
// Mutations it catches: no ask after an add; a request the worker cannot take; the request behind a running build queued under the running
// one's digest, which the index folds into it so that nothing waits; more than one request waiting behind a running build; no ask after the
// delete of a removal.
func TestANeverProxiedAddQueuesABuildInTheDatabase(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	add := func(pattern string) {
		t.Helper()
		b.post("/catalog/lists/no-redirect", map[string]any{"add": []map[string]any{{"pattern": pattern, "note": "x"}}}).want(200, "")
	}
	requests := func(state string) int {
		t.Helper()
		return r.count(t, `SELECT count(*) FROM ctrlz.catalog_requests WHERE kind = 'rebuild' AND params = '{}'::jsonb AND state = $1`, state)
	}

	add("first.example.com")
	add("second.example.com")
	if q, all := requests("queued"), r.count(t, `SELECT count(*) FROM ctrlz.catalog_requests`); q != 1 || all != 1 {
		t.Fatalf("after two adds: %d queued rebuilds of %d requests, want 1 of 1", q, all)
	}

	worker := r.env.Worker(t)
	take := func() {
		t.Helper()
		if err := worker.WithGlobal(context.Background(), store.TxOpts{}, func(g store.GlobalTx) error {
			_, found, err := g.CatalogRequestTake()
			if err == nil && !found {
				t.Error("the worker found no request to take")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	take()
	add("third.example.com")
	add("fourth.example.com")
	if q, run := requests("queued"), requests("running"); q != 1 || run != 1 {
		t.Fatalf("two adds during a build: %d queued and %d running rebuilds, want 1 and 1", q, run)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'catalog.request'`); n != 2 {
		t.Errorf("%d audit rows of the requests, want 2", n)
	}

	// The delete of a removal asks too. Both builds are done first, so that the request it queues is its own.
	take()
	r.env.Exec(t, `UPDATE ctrlz.catalog_requests SET state = 'done', finished_at = now()`)
	var removal uuid.UUID
	if err := r.adm.WithGlobal(context.Background(), store.TxOpts{}, func(g store.GlobalTx) (e error) {
		removal, _, e = g.CatalogOverrideAdd("no_redirect", "back.example.com", "remove", nil, nil, uuid.Nil)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	b.call("DELETE", "/catalog/overrides/"+removal.String(), nil).want(204, "")
	if q := requests("queued"); q != 1 {
		t.Errorf("%d queued rebuilds after the delete of a removal, want 1", q)
	}
}
