package dbtest

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/quarantine"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// restore does to the database what a restore does in 9.8, as the superuser: the log, the snapshots and the quarantine are emptied, the head floor is written
// and the flag is set. The artifact rows and the outbox stay as the restored database had them.
func (w *world) restore(t *testing.T, floor uint64) {
	t.Helper()
	for _, sql := range []string{`DELETE FROM ctrlz.config_snapshot`, `DELETE FROM ctrlz.config_log`, `DELETE FROM ctrlz.node_quarantine`} {
		if err := w.db.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.restore_state SET log_restart_wanted = true, head_floor = $1::bigint`, int64(floor)); err != nil {
		t.Fatal(err)
	}
	if err := w.db.Exec(w.ctx, `DELETE FROM ctrlz.leases WHERE name = 'compiler'`); err != nil {
		t.Fatal(err)
	}
}

// TestTheLogRestartOnTheRealTables: after a restore (9.8) a fresh compiler, as ctrlz_compiler with the grants of migration 0139 and no other, writes the new
// log on the real tables: the first entry above the floor with a previous hash of zeros, a snapshot, the flag clear, and a node that holds the snapshot applies
// it; the old blobs the new log does not bind are marked, and an ordinary entry follows. A grant that was missing (the flag cannot be cleared, the artifact
// rows cannot be marked) fails here and not on the first restore.
func TestTheLogRestartOnTheRealTables(t *testing.T) {
	w := newWorld(t)
	w.run(t, w.compiler(t, "w1"))
	var oldHead int64
	if err := w.db.Scan(w.ctx, `SELECT max(seq) FROM ctrlz.config_log`, nil, &oldHead); err != nil || oldHead == 0 {
		t.Fatalf("no log to restore from: %v %d", err, oldHead)
	}
	floor := uint64(oldHead) + 1000
	w.restore(t, floor)
	// A row the new log will not bind: the old log named it, and its tenant is gone from the restored tables.
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.policy_artifacts (hash, kind, size, store_ref, first_seq) VALUES (decode(repeat('ee', 32), 'hex'), 'profile', 5, repeat('ee', 32), 1)`); err != nil {
		t.Fatal(err)
	}

	c := w.compiler(t, "w2")
	w.clk.t = w.clk.t.Add(time.Second)
	if err := c.Tick(w.ctx); err != nil {
		t.Fatalf("the restart: %v", err)
	}
	if w.count(t, `SELECT count(*) FROM ctrlz.restore_state WHERE log_restart_wanted`) != 0 {
		t.Fatal("the flag is still set")
	}
	first := uint64(w.clk.t.UnixMilli())
	if first <= floor {
		t.Fatalf("the test clock %d is not above the floor %d", first, floor)
	}
	var seq int64
	var prev []byte
	if err := w.db.Scan(w.ctx, `SELECT seq, prev_hash FROM ctrlz.config_log ORDER BY seq LIMIT 1`, nil, &seq, &prev); err != nil {
		t.Fatal(err)
	}
	if uint64(seq) != first || !bytes.Equal(prev, make([]byte, 32)) {
		t.Fatalf("first entry %d with previous hash %x, want %d and 32 zero bytes", seq, prev, first)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_snapshot WHERE seq = (SELECT max(seq) FROM ctrlz.config_log)`); n != 1 {
		t.Fatalf("%d snapshots at the head, want 1", n)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != 0 {
		t.Fatalf("%d outbox rows are left", n)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_artifacts WHERE hash = decode(repeat('ee', 32), 'hex') AND gc_after_seq = $1::bigint`, seq); n != 1 {
		t.Fatal("the blob the new log does not bind was not marked at the first sequence")
	}

	st := quarantine.NewState()
	st.AppliedSeq = uint64(seq) - 1
	var rows []store.LogRow
	if err := w.st.WithGlobal(w.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		rows, err = g.CompilerLogAfter(0, 100)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		rep := quarantine.Apply(st, r.Payload, fetcher{w.arts})
		if rep.Entry != nil || !rep.Advanced || len(rep.Failed) != 0 || len(rep.Missing) != 0 {
			t.Fatalf("the node refused entry %d: %+v", r.Seq, rep)
		}
	}
	if len(st.Endpoints) != 2 {
		t.Fatalf("the node holds %d endpoints, want the 2 seeded", len(st.Endpoints))
	}

	// An ordinary entry follows: the next change of tenant A is written at the next sequence on the new chain.
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action) VALUES ($1, $2, 'after.example.test', 'domain', 'block')`, w.A.Tenant, w.A.Profile); err != nil {
		t.Fatal(err)
	}
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, 'profile', $2, gen_random_uuid())`, w.A.Tenant, w.A.Profile); err != nil {
		t.Fatal(err)
	}
	w.run(t, c)
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log WHERE seq > $1::bigint`, seq); n == 0 {
		t.Fatal("no entry followed the restart")
	}
}

// TestARestartThatFailsMidwayLeavesNothing: the restart is one transaction. Two entries whose second names a blob file that is gone fail at the second; the first,
// the snapshot and the artifact rows are not there afterwards, and the flag is still set, so the next pass starts again. A write of the first entry that
// stayed would put a log beside a flag that says there is none.
func TestARestartThatFailsMidwayLeavesNothing(t *testing.T) {
	w := newWorld(t)
	w.restore(t, 10)
	db := compiler.NewDB(w.st)
	ok, err := db.Lease(w.ctx, "w1", 30)
	if err != nil || !ok {
		t.Fatalf("lease: %v %v", ok, err)
	}
	zero := make([]byte, 32)
	h1, h2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	gone := errors.New("blob gone")
	r := &compiler.Restart{Holder: "w1", First: 100, Snapshot: &store.SnapshotRow{Seq: 101, EntryHash: h2, StoreRef: "x"}, Commits: []*compiler.Commit{
		{Seq: 100, Class: "policy", PrevHash: zero, EntryHash: h1, Payload: []byte{1}, Put: []store.ArtifactRow{{Hash: h1, Kind: "profile", Size: 1, StoreRef: "a", FirstSeq: 100}}},
		{Seq: 101, Class: "policy", PrevHash: h1, EntryHash: h2, Payload: []byte{2}, Files: func() error { return gone }},
	}}
	if err := db.RestartLog(w.ctx, r); !errors.Is(err, gone) {
		t.Fatalf("RestartLog: %v, want the refusal of the second entry", err)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log`); n != 0 {
		t.Fatalf("%d entries stayed", n)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_snapshot`); n != 0 {
		t.Fatalf("%d snapshots stayed", n)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_artifacts WHERE hash = $1`, h1); n != 0 {
		t.Fatal("an artifact row of the first entry stayed")
	}
	if w.count(t, `SELECT count(*) FROM ctrlz.restore_state WHERE log_restart_wanted`) != 1 {
		t.Fatal("the flag was cleared by a restart that failed")
	}

	// A first sequence at or below the floor is refused, whole.
	r.Commits[1].Files = nil
	r.First, r.Commits[0].Seq, r.Commits[1].Seq, r.Snapshot.Seq = 10, 10, 11, 11
	if err := db.RestartLog(w.ctx, r); err == nil {
		t.Fatal("a first entry at the head floor was accepted")
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log`); n != 0 {
		t.Fatalf("%d entries stayed after a refused floor", n)
	}

	// A log that is not empty, or a flag that is clear, refuses the restart too.
	r.First, r.Commits[0].Seq, r.Commits[1].Seq, r.Snapshot.Seq = 100, 100, 101, 101
	if err := db.RestartLog(w.ctx, r); err != nil {
		t.Fatalf("the restart: %v", err)
	}
	if err := db.RestartLog(w.ctx, r); !errors.Is(err, compiler.ErrRestartDone) {
		t.Fatalf("a second restart: %v, want ErrRestartDone", err)
	}
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.restore_state SET log_restart_wanted = true`); err != nil {
		t.Fatal(err)
	}
	if err := db.RestartLog(w.ctx, r); !errors.Is(err, compiler.ErrLogNotEmpty) {
		t.Fatalf("a restart over a log: %v, want ErrLogNotEmpty", err)
	}
}

// TestOnlyTheCompilerLeaseHolderRestarts: a compiler that is not the lease holder cannot write the restart, whatever the flag says.
func TestOnlyTheCompilerLeaseHolderRestarts(t *testing.T) {
	w := newWorld(t)
	w.restore(t, 10)
	db := compiler.NewDB(w.st)
	if ok, err := db.Lease(w.ctx, "w1", 30); err != nil || !ok {
		t.Fatalf("lease: %v %v", ok, err)
	}
	r := &compiler.Restart{Holder: "w2", First: 100}
	if err := db.RestartLog(w.ctx, r); !errors.Is(err, compiler.ErrLeaseLost) {
		t.Fatalf("RestartLog by another holder: %v, want ErrLeaseLost", err)
	}
	if w.count(t, `SELECT count(*) FROM ctrlz.restore_state WHERE log_restart_wanted`) != 1 {
		t.Fatal("the flag was cleared without the lease")
	}
}
