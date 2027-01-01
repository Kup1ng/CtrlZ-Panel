package compiler

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/quarantine"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// restartEnv is a compiler over two tenants and an outbox row each, after a restore: the log is empty and the flag of 9.8 is set.
func restartEnv(t *testing.T, floor *uint64, mutate func(*Config)) (*env, [2]uuid.UUID) {
	t.Helper()
	e := newEnv(t, mutate)
	var ids [2]uuid.UUID
	for i := range ids {
		ids[i] = uid(1, byte(i+1))
		in := newTenantInput()
		in.profile(uid(2, byte(i+1)), "a.example", "b.example")
		in.endpoint(uid(3, byte(i+1)), uid(2, byte(i+1)))
		e.m.tenants[ids[i]] = in
		e.m.mark(ids[i], uuid.New())
	}
	e.m.restore = store.RestoreState{LogRestartWanted: true, HeadFloor: floor}
	return e, ids
}

// nodeAt is a node that took the snapshot of seq at-1 and applies the entries of the log from at on: what the node does after it saw a signed head above its own.
func nodeAt(t *testing.T, e *env, at uint64) *quarantine.State {
	t.Helper()
	st := quarantine.NewState()
	st.AppliedSeq = at - 1
	for _, r := range e.m.log {
		rep := quarantine.Apply(st, r.Payload, storeFetcher{e.a})
		if rep.Entry != nil || !rep.Advanced || len(rep.Quarantined) != 0 || len(rep.Failed) != 0 || len(rep.Missing) != 0 {
			t.Fatalf("the node refused entry %d: %+v", r.Seq, rep)
		}
	}
	return st
}

// TestTheLogRestartWritesTheNewLogAboveTheFloorInOneTransaction (9.8): with the flag set the compiler builds every tenant as for an empty log and writes one
// entry at the clock in Unix milliseconds (above a smaller floor), whose previous hash is 32 zero bytes, one snapshot at the same sequence, deletes the outbox
// rows and clears the flag; a node that holds the snapshot below it applies the entry; and the compiler goes on with ordinary entries after it.
func TestTheLogRestartWritesTheNewLogAboveTheFloorInOneTransaction(t *testing.T) {
	floor := uint64(1234)
	e, _ := restartEnv(t, &floor, nil)
	e.tick(0)
	want := uint64(e.clk.Now().UnixMilli())
	if e.m.restore.LogRestartWanted || e.m.restarts != 1 {
		t.Fatalf("the flag is %v after %d restarts", e.m.restore.LogRestartWanted, e.m.restarts)
	}
	if e.m.seqs() != 1 || e.m.log[0].Seq != want {
		t.Fatalf("the log holds %d entries, the first at %d, want one at %d (the clock in milliseconds)", e.m.seqs(), e.m.log[0].Seq, want)
	}
	if !bytes.Equal(e.m.log[0].PrevHash, make([]byte, 32)) {
		t.Fatalf("the first entry's previous hash is %x, want 32 zero bytes", e.m.log[0].PrevHash)
	}
	if len(e.m.snaps) != 1 || e.m.snaps[0].Seq != want || !bytes.Equal(e.m.snaps[0].EntryHash, e.m.log[0].EntryHash) {
		t.Fatalf("snapshots %+v, want one at %d naming the entry", e.m.snaps, want)
	}
	if _, err := e.a.Get(mustHex(e.m.snaps[0].StoreRef)); err != nil {
		t.Fatalf("the snapshot has no file: %v", err)
	}
	if len(e.m.marks) != 0 {
		t.Fatalf("%d outbox rows are left: the entry stands for them", len(e.m.marks))
	}
	if st := nodeAt(t, e, want); len(st.Endpoints) != 2 {
		t.Fatalf("the node holds %d endpoints, want both tenants'", len(st.Endpoints))
	}
	if e.m.hasAlert(ReasonLogRestartClock) {
		t.Fatal("a clock above the floor raised log_restart_clock")
	}

	// An ordinary entry follows at the next sequence: the view and the fence agree with the database after the restart.
	in := e.m.tenants[uid(1, 1)]
	in.endpoint(uid(3, 9), uid(2, 1))
	e.m.mark(uid(1, 1), uuid.New())
	e.settle()
	if e.m.seqs() != 2 || e.m.log[1].Seq != want+1 {
		t.Fatalf("after the restart the log is %d entries, the second at %d, want %d", e.m.seqs(), e.m.log[1].Seq, want+1)
	}
	if e.m.restarts != 1 {
		t.Fatal("a second restart ran with the flag clear")
	}
}

// TestTheLogRestartGoesAboveAFloorThatTheClockHasNotReached (9.8): a floor at or above the clock puts the first sequence at the floor plus 1, and
// log_restart_clock is raised.
func TestTheLogRestartGoesAboveAFloorThatTheClockHasNotReached(t *testing.T) {
	floor := uint64(time.Unix(1_800_000_000, 0).UnixMilli()) + 5_000_000
	e, _ := restartEnv(t, &floor, nil)
	e.tick(0)
	if e.m.seqs() != 1 || e.m.log[0].Seq != floor+1 {
		t.Fatalf("first entry at %v, want %d", e.m.log, floor+1)
	}
	if !e.m.hasAlert(ReasonLogRestartClock) {
		t.Fatal("log_restart_clock was not raised")
	}
	// A floor of exactly the clock is not above it either.
	floor2 := uint64(time.Unix(1_800_000_000, 0).UnixMilli())
	e2, _ := restartEnv(t, &floor2, nil)
	e2.tick(0)
	if e2.m.log[0].Seq != floor2+1 || !e2.m.hasAlert(ReasonLogRestartClock) {
		t.Fatalf("a floor equal to the clock: first entry at %d, alert %v", e2.m.log[0].Seq, e2.m.hasAlert(ReasonLogRestartClock))
	}
}

// TestAFailedRestartWritesNothingAndIsTriedAgain: a restart whose write fails leaves the log empty, the flag set and the outbox rows in place (the transaction
// is all or none), raises log_restart_failed, and the next pass writes the log. No ordinary entry is written meanwhile.
func TestAFailedRestartWritesNothingAndIsTriedAgain(t *testing.T) {
	e, _ := restartEnv(t, nil, nil)
	e.m.restartErr = errors.New("boom")
	e.clk.add(0)
	if err := e.c.Tick(e.ctx); err == nil {
		t.Fatal("a failed restart reported no error")
	}
	if e.m.seqs() != 0 || len(e.m.snaps) != 0 || !e.m.restore.LogRestartWanted || len(e.m.marks) != 2 {
		t.Fatalf("a failed restart left %d entries, %d snapshots, flag %v, %d marks", e.m.seqs(), len(e.m.snaps), e.m.restore.LogRestartWanted, len(e.m.marks))
	}
	if !e.m.hasAlert(ReasonLogRestart) {
		t.Fatal("log_restart_failed was not raised")
	}
	e.settle()
	if e.m.restore.LogRestartWanted || e.m.seqs() != 1 {
		t.Fatalf("the next pass did not write the log: flag %v, %d entries", e.m.restore.LogRestartWanted, e.m.seqs())
	}
}

// TestTheRestartRefusesALogThatIsNotEmpty: a flag over a log that has entries is a database someone wrote to by hand; the restart refuses to start a second chain
// beside the first and says so.
func TestTheRestartRefusesALogThatIsNotEmpty(t *testing.T) {
	e, _ := restartEnv(t, nil, nil)
	e.m.log = append(e.m.log, store.LogRow{Seq: 7, Class: "policy", PrevHash: make([]byte, 32), EntryHash: bytes.Repeat([]byte{1}, 32), Payload: []byte{1}})
	if err := e.c.Tick(e.ctx); !errors.Is(err, ErrLogNotEmpty) {
		t.Fatalf("tick: %v, want ErrLogNotEmpty", err)
	}
	if e.m.seqs() != 1 || !e.m.restore.LogRestartWanted || !e.m.hasAlert(ReasonLogRestart) {
		t.Fatalf("the log has %d entries, flag %v, alert %v", e.m.seqs(), e.m.restore.LogRestartWanted, e.m.hasAlert(ReasonLogRestart))
	}
}

// TestAnotherCompilersRestartIsLoadedNotRepeated: a restart that finds the flag already clear (another compiler wrote the log while this one built its own)
// writes nothing, and the next pass loads the log that is there.
func TestAnotherCompilersRestartIsLoadedNotRepeated(t *testing.T) {
	e, _ := restartEnv(t, nil, nil)
	e.m.restartErr = ErrRestartDone
	if err := e.c.Tick(e.ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	if e.c.loaded || e.m.seqs() != 0 {
		t.Fatalf("loaded %v, %d entries: the view of an unwritten restart was kept", e.c.loaded, e.m.seqs())
	}
	e.m.restore.LogRestartWanted = false
	e.settle()
	if e.m.restarts != 0 {
		t.Fatal("this compiler wrote a restart it was told was done")
	}
}

// TestTheRestartUnbindsWhatTheNewLogDoesNotBind: a blob row the old log bound and the new log does not is marked for collection at the first sequence, and the
// rows the new log binds are bound.
func TestTheRestartUnbindsWhatTheNewLogDoesNotBind(t *testing.T) {
	e, _ := restartEnv(t, nil, nil)
	old := bytes.Repeat([]byte{0xEE}, 32)
	e.m.arts[string(old)] = artifactRow{Hash: old, Kind: kindProfile, Size: 10, StoreRef: hexOf(old), FirstSeq: 3}
	e.tick(0)
	first := e.m.log[0].Seq
	if got := e.m.arts[string(old)].GCAfter; got != first {
		t.Fatalf("the old blob is marked at %d, want the first sequence %d", got, first)
	}
	bound := 0
	for h, a := range e.m.arts {
		if h != string(old) && a.GCAfter == 0 {
			bound++
		}
	}
	if bound == 0 {
		t.Fatal("the new log binds no blob")
	}
}

// TestALargeSystemRestartsInConsecutiveEntries: tenants that do not fit one entry write consecutive entries from the first sequence, chained to each other, all in
// the one transaction, and the snapshot is at the last of them.
func TestALargeSystemRestartsInConsecutiveEntries(t *testing.T) {
	e, _ := restartEnv(t, nil, func(c *Config) { c.MaxPerEntry = 1 })
	e.tick(0)
	if e.m.seqs() < 2 {
		t.Skipf("the cut did not split the log (%d entries)", e.m.seqs())
	}
	for i, r := range e.m.log {
		if r.Seq != e.m.log[0].Seq+uint64(i) {
			t.Fatalf("entry %d is at %d, not consecutive", i, r.Seq)
		}
		if i > 0 && !bytes.Equal(r.PrevHash, e.m.log[i-1].EntryHash) {
			t.Fatalf("entry %d does not chain to the one before", i)
		}
	}
	last := e.m.log[len(e.m.log)-1]
	if len(e.m.snaps) != 1 || e.m.snaps[0].Seq != last.Seq || !bytes.Equal(e.m.snaps[0].EntryHash, last.EntryHash) {
		t.Fatalf("snapshots %+v, want one at the last entry %d", e.m.snaps, last.Seq)
	}
	if st := nodeAt(t, e, e.m.log[0].Seq); len(st.Endpoints) != 2 {
		t.Fatalf("the node holds %d endpoints", len(st.Endpoints))
	}
}

// C1-r1-6: a head floor near the end of a bigint is no head anyone holds (a node's own report is not trusted): the restart writes no log at a negative
// sequence, raises log_restart_failed and keeps the flag.
func TestTheRestartRefusesAFloorThatNoLogCanStartAbove(t *testing.T) {
	floor := uint64(1<<63 - 1)
	e, _ := restartEnv(t, &floor, nil)
	e.clk.add(0)
	if err := e.c.Tick(e.ctx); !errors.Is(err, ErrFloorTooHigh) {
		t.Fatalf("tick: %v", err)
	}
	if e.m.seqs() != 0 || !e.m.restore.LogRestartWanted || !e.m.hasAlert(ReasonLogRestart) {
		t.Fatalf("a refused restart left %d entries, flag %v, alert %v", e.m.seqs(), e.m.restore.LogRestartWanted, e.m.hasAlert(ReasonLogRestart))
	}
}

// TestRestartOnceEndsOnlyWhenTheFlagIsClear (9.13 item 17, check 9 of the rehearsal): one-off passes until restore_state is clear, nil only then; a flag
// that is not set is refused, since an exit 0 there says nothing about the restart; a restart that keeps failing ends in the timeout. Mutation: returning nil at the
// first pass fails the failing case; dropping the first check fails the refusal.
func TestRestartOnceEndsOnlyWhenTheFlagIsClear(t *testing.T) {
	quick := func(c *Config) { c.Interval = 2 * time.Millisecond }
	e, _ := restartEnv(t, nil, quick)
	if err := e.c.RestartOnce(e.ctx, time.Second); err != nil {
		t.Fatalf("restart once: %v", err)
	}
	if e.m.restore.LogRestartWanted || e.m.seqs() != 1 {
		t.Fatalf("flag %v, %d entries", e.m.restore.LogRestartWanted, e.m.seqs())
	}
	if err := e.c.RestartOnce(e.ctx, time.Second); !errors.Is(err, ErrNoRestartWanted) {
		t.Fatalf("a clear flag: %v", err)
	}
	f, _ := restartEnv(t, nil, quick)
	f.m.restartErr = errors.New("boom")
	if err := f.c.RestartOnce(f.ctx, 60*time.Millisecond); !errors.Is(err, ErrRestartTimeout) || !f.m.restore.LogRestartWanted {
		t.Fatalf("a failing restart: %v flag %v", err, f.m.restore.LogRestartWanted)
	}
}
