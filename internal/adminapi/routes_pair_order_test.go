package adminapi

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// All routes that change a pair or a paired node's address queue locations_changed before they take node_pairs_lock (finding
// GATEP4BP-C1-1 and S1-1). The unique index of active jobs makes that insert a lock, so a route with the other order deadlocks with
// one of them and PostgreSQL ends one of the two with 40P01, which the admin sees as a 503.
//
// The interleaving is forced and not left to chance: the test holds node_pairs_lock, lets the first request queue on it, then the
// second, and lets go. The job table is empty at the start, so that the supersede of neither locks a row and only the two locks of the
// finding are in play. Mutation caught: DeletePair or PutNodeAddresses queuing locations_changed after the pair lock.
func TestPairRoutesDoNotDeadlock(t *testing.T) {
	for _, first := range []string{"delete of a pair", "addresses of a paired node"} {
		t.Run(first, func(t *testing.T) {
			r := newRig(t)
			b, _ := r.admin(t)
			r.seedRealNodes(t)
			n3 := r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "order-3")
			n4 := r.addNode(t, 4, "active", "93.184.230.4", "93.184.230.104", "order-4")
			var spare pairOut
			b.post("/pairs", map[string]any{"primary_node_id": n3, "fallback_node_id": n4, "make_global": false}).want(201, "").json(&spare)
			r.env.Exec(t, `DELETE FROM ctrlz.admin_jobs`)

			// A browser of its own for the second request: the two run at once and a jar is not safe for that.
			c := r.browser()
			c.ip = b.ip
			maps.Copy(c.jar, b.jar)

			holder, err := r.env.DB.Super(r.env.Ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Close(context.Background())
			tx, err := holder.Begin(r.env.Ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(r.env.Ctx, `SELECT ctrlz_fn.node_pairs_lock()`); err != nil {
				t.Fatal(err)
			}
			waiting := func(n int) {
				t.Helper()
				testwait.UntilEvery(t, 20*time.Second, 25*time.Millisecond, "the requests to wait for a lock", func() bool {
					return r.count(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) >= n
				})
			}

			one, two := make(chan int, 1), make(chan int, 1)
			go func() {
				if first == "delete of a pair" {
					one <- b.call("DELETE", "/pairs/"+spare.ID, nil).Code
					return
				}
				one <- b.put("/nodes/"+seedNode1+"/addresses", map[string]any{"dns_advertised_ip": "93.184.232.1", "proxy_advertised_ip": "93.184.232.101"}).Code
			}()
			waiting(1)
			go func() {
				two <- c.put("/pairs/"+seedPair, map[string]any{"primary_node_id": seedNode2, "fallback_node_id": seedNode1}).Code
			}()
			waiting(2)
			if err := tx.Commit(r.env.Ctx); err != nil {
				t.Fatal(err)
			}

			for what, ch := range map[string]chan int{first: one, "update of the global pair": two} {
				code := testwait.Receive(t, ch, 30*time.Second, "the answer of the "+what)
				if code/100 != 2 && code != 409 {
					t.Errorf("the %s answered %d, want 2xx or 409", what, code)
				}
			}
		})
	}
}
