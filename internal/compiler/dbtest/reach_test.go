package dbtest

import (
	"bytes"
	"testing"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The membership half of p4-nodes 11.2 N9 and the database cases of shared-contract 8a.11 L5, over the real tables and as the
// role the compiler logs in as. What the fake of internal/compiler cannot decide is here: that no trigger or constraint of the
// schema writes an outbox row for a node change, and that the query of the membership reads a row with no report as one.

const seededPair = "00000000-0000-7000-8000-0000000000d1"

func (w *world) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := w.db.Exec(w.ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// admit gives a node row what an admitted node has: a public address for each role and a key. The seeded nodes hold
// documentation addresses and no key, and a table of them is refused whole, so no membership would reach the log at all.
func (w *world) admit(t *testing.T, id, dns, proxy string, key byte) {
	t.Helper()
	w.exec(t, `UPDATE ctrlz.nodes SET dns_advertised_ip = $2::inet, proxy_advertised_ip = $3::inet, spki_sha256 = $4 WHERE id = $1::uuid`,
		id, dns, proxy, bytes.Repeat([]byte{key}, 32))
}

// entries decodes the log after a seq.
func (w *world) entries(t *testing.T, after uint64) []*policyv1.ConfigEntry {
	t.Helper()
	var out []*policyv1.ConfigEntry
	for {
		var rows []store.LogRow
		if err := w.st.WithGlobal(w.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
			rows, err = g.CompilerLogAfter(after, 100)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			e, err := wire.DecodeEntry(r.Payload)
			if err != nil {
				t.Fatalf("entry %d: %v", r.Seq, err)
			}
			out, after = append(out, e), r.Seq
		}
		if len(rows) < 100 {
			return out
		}
	}
}

func (w *world) head(t *testing.T) uint64 {
	t.Helper()
	return uint64(w.count(t, `SELECT coalesce(max(seq), 0) FROM ctrlz.config_log`))
}

// reach is called right after a change is committed. It ticks until an entry after `from` satisfies want, for at most the cap
// of 10 s and one pass of 500 ms on the compiler's clock.
func (w *world) reach(t *testing.T, c *compiler.Compiler, from uint64, what string, want func(*policyv1.ConfigEntry) bool) *policyv1.ConfigEntry {
	t.Helper()
	const step, bound = 500 * time.Millisecond, 10500 * time.Millisecond
	for waited := step; waited <= bound; waited += step {
		w.clk.t = w.clk.t.Add(step)
		if err := c.Tick(w.ctx); err != nil {
			t.Fatalf("tick: %v", err)
		}
		for _, e := range w.entries(t, from) {
			if want(e) {
				return e
			}
		}
	}
	t.Fatalf("%s is not in the log %s after it was committed", what, bound)
	return nil
}

func nodeIn(e *policyv1.ConfigEntry, id string) *policyv1.NodeEntry {
	want := uuid.MustParse(id)
	for _, n := range e.GetPairTable().GetNodes() {
		if bytes.Equal(n.NodeId, want[:]) {
			return n
		}
	}
	return nil
}

func emptied(id string) func(*policyv1.ConfigEntry) bool {
	return func(e *policyv1.ConfigEntry) bool {
		n := nodeIn(e, id)
		return n != nil && len(n.SpkiSha256) == 0
	}
}

// fleet is the two seeded nodes and a third, all admitted, so the table of them is one the compiler writes.
func (w *world) fleet(t *testing.T) (one, two, three string) {
	t.Helper()
	one, two = seededNodes[0], seededNodes[1]
	w.admit(t, one, "1.1.1.1", "1.1.1.2", 1)
	w.admit(t, two, "8.8.4.4", "8.8.4.5", 2)
	three = addNode(t, w, 3)
	w.admit(t, three, "9.9.9.9", "9.9.9.10", 3)
	return one, two, three
}

// pendingNode is a node that has enrolled and is not approved: it has a key and addresses, and version_info is its default.
func (w *world) pendingNode(t *testing.T, slot int, dns, proxy string, key byte) string {
	t.Helper()
	var id string
	if err := w.db.Scan(w.ctx, `INSERT INTO ctrlz.nodes (slot, name, status, dns_advertised_ip, dns_bind_ip, proxy_advertised_ip, spki_sha256)
		VALUES ($1::smallint, $2, 'pending', $3::inet, $3::inet, $4::inet, $5) RETURNING id::text`,
		[]any{slot, "r" + dns, dns, proxy, bytes.Repeat([]byte{key}, 32)}, &id); err != nil {
		t.Fatal(err)
	}
	return id
}

// Mutants: a trigger that marks the outbox for a node write (the count right after the change); the membership compared only
// when a mark is waiting; a column of the node or pair rows left out of the query the compare reads.
func TestAMembershipChangeWithNoOutboxRowReachesTheRealLog(t *testing.T) {
	w := newWorld(t)
	one, two, three := w.fleet(t)
	c := w.compiler(t, "w1")
	w.run(t, c)
	if es := w.entries(t, 0); len(es) == 0 || c.View().Pair == nil || len(c.View().Pair.Nodes) != 3 {
		t.Fatalf("the three nodes are not in the log to begin with: %d entries", len(es))
	}

	var four, second string
	changes := []struct {
		name string
		// prepare is a change of its own that has to be in the log before the one under test; nil is none.
		prepare func()
		commit  func()
		want    func(*policyv1.ConfigEntry) bool
	}{
		{"an address edit", nil, func() {
			w.exec(t, `UPDATE ctrlz.nodes SET dns_advertised_ip = '1.0.0.1' WHERE id = $1::uuid`, one)
		}, func(e *policyv1.ConfigEntry) bool {
			n := nodeIn(e, one)
			return n != nil && bytes.Equal(n.DnsIp, []byte{1, 0, 0, 1})
		}},
		{"a pair change", nil, func() {
			w.exec(t, `UPDATE ctrlz.node_pairs SET primary_node_id = $2::uuid, fallback_node_id = $3::uuid WHERE id = $1::uuid`, seededPair, two, one)
		}, func(e *policyv1.ConfigEntry) bool {
			id := uuid.MustParse(two)
			p := e.GetPairTable().GetPairs()
			return len(p) == 1 && bytes.Equal(p[0].Primary, id[:])
		}},
		{"a new active node", nil, func() {
			four = w.pendingNode(t, 4, "8.8.8.8", "8.8.8.9", 4)
			w.exec(t, `UPDATE ctrlz.nodes SET status = 'active' WHERE id = $1::uuid`, four)
		}, func(e *policyv1.ConfigEntry) bool { return len(nodeIn(e, four).GetSpkiSha256()) == 32 }},
		{"a revocation", nil, func() {
			w.exec(t, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1::uuid`, three)
		}, func(e *policyv1.ConfigEntry) bool { return emptied(three)(e) }},
		{"a removal of a node in no pair", nil, func() {
			w.exec(t, `DELETE FROM ctrlz.nodes WHERE id = $1::uuid`, three)
		}, func(e *policyv1.ConfigEntry) bool {
			// An entry without a table has no node either, so the three that stay are asked for as well.
			return len(e.GetPairTable().GetNodes()) == 3 && nodeIn(e, three) == nil
		}},
		{"a switch of the global pair", func() {
			// The removal freed slot 3. A node is in pairs with one other node only, so the second pair takes the two nodes
			// the seeded pair does not hold.
			five := addNode(t, w, 3)
			w.admit(t, five, "9.9.9.11", "9.9.9.12", 5)
			if err := w.db.Scan(w.ctx, `INSERT INTO ctrlz.node_pairs (primary_node_id, fallback_node_id) VALUES ($1::uuid, $2::uuid) RETURNING id::text`,
				[]any{four, five}, &second); err != nil {
				t.Fatal(err)
			}
		}, func() {
			w.exec(t, `UPDATE ctrlz.public_settings SET global_pair_id = $1::uuid`, second)
		}, func(e *policyv1.ConfigEntry) bool {
			id := uuid.MustParse(second)
			return bytes.Equal(e.GetPairTable().GetGlobalPairId(), id[:])
		}},
	}
	for _, ch := range changes {
		if ch.prepare != nil {
			ch.prepare()
			w.run(t, c)
		}
		from := w.head(t)
		ch.commit()
		if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != 0 {
			t.Fatalf("%s wrote %d outbox rows: the case proves nothing about a change that marks no one", ch.name, n)
		}
		w.reach(t, c, from, ch.name, ch.want)
		if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != 0 {
			t.Fatalf("%d outbox rows after %s", n, ch.name)
		}
		// The window of this change is closed before the next one, so each is timed on its own.
		w.run(t, c)
	}
}

// The cases of 8a.11 L5 with a bump due, on the database: the latest entry is at major 2, this build has 3, every node with a
// report has 3, and one row has none. version_info is NOT NULL with a default of '{}', so the "NULL version_info" of the
// contract is a row whose blob_major_max is SQL NULL.
//
// Mutants: the COALESCE of the membership query giving a missing report a number that the gate takes for a report; the minimum
// taken in SQL over version_info, which skips the NULL (the bump goes out early).
func TestARevocationGoesOutWhileARowWithNoReportHoldsTheBump(t *testing.T) {
	for _, status := range []string{"pending", "active"} {
		name := "a pending row"
		if status == "active" {
			name = "an active row with no Heartbeat"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			_, _, three := w.fleet(t)
			build := func(major uint32) *compiler.Compiler {
				t.Helper()
				c, err := compiler.New(compiler.Config{Backend: compiler.NewDB(w.st), Artifacts: w.arts, Clock: w.clk.now, Holder: "w1", BlobMajor: major})
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			report := func(major int, where string, args ...any) {
				t.Helper()
				w.exec(t, `UPDATE ctrlz.nodes SET version_info = jsonb_build_object('blob_major_max', $1::int) WHERE `+where, append([]any{major}, args...)...)
			}
			// The log gets to major 2 the way a fleet does: a build of major 2 and every node reporting it.
			report(2, `status = 'active'`)
			old := build(2)
			w.run(t, old)
			if old.View().Major != 2 {
				t.Fatalf("the latest entry is at major %d, want 2", old.View().Major)
			}
			c := build(3)
			w.run(t, c)

			from := w.head(t)
			row := w.pendingNode(t, 4, "8.8.8.8", "8.8.8.9", 4)
			if status == "active" {
				w.exec(t, `UPDATE ctrlz.nodes SET status = 'active' WHERE id = $1::uuid`, row)
			}
			report(3, `id <> $2::uuid`, row)
			if status == "active" {
				// Approved just before: the approval's own window is still open when the revocation commits.
				w.clk.t = w.clk.t.Add(500 * time.Millisecond)
				if err := c.Tick(w.ctx); err != nil {
					t.Fatalf("tick: %v", err)
				}
			}
			w.exec(t, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1::uuid`, three)
			ent := w.reach(t, c, from, "the revocation", emptied(three))
			if ent.MinBlobMajor != 2 {
				t.Fatalf("the revocation entry is at major %d, want the latest, 2", ent.MinBlobMajor)
			}
			w.run(t, c)
			w.run(t, c)
			for _, e := range w.entries(t, from) {
				if e.MinBlobMajor > 2 {
					t.Fatalf("entry %d is at major %d before every node reported it", e.Seq, e.MinBlobMajor)
				}
			}

			// The hold was the row's doing: once it reports, the bump goes out.
			if status == "pending" {
				w.exec(t, `UPDATE ctrlz.nodes SET status = 'active' WHERE id = $1::uuid`, row)
			}
			report(3, `id = $2::uuid`, row)
			w.run(t, c)
			if c.View().Major != 3 {
				t.Fatalf("every node reports 3 and the latest entry is at major %d", c.View().Major)
			}
		})
	}
}
