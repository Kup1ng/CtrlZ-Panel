package hubview_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// chained is a row with the hashes of a chain: its own, and the one of the entry it continues (0 starts a log).
func chained(t *testing.T, seq uint64, own, prev byte, ids ...byte) store.LogRow {
	t.Helper()
	r := row(t, withEndpoints(seq, ids...), prev == 0)
	if prev != 0 {
		r.PrevHash = hash(prev, 32)
	}
	r.EntryHash = hash(own, 32)
	return r
}

// A log that was rolled back and written on again reaches the same sequences with other entries. The view tells by the hashes:
// it takes neither the next entry of that log nor a load of it, and it takes its own log again when that comes back.
func TestAViewRefusesALogThatForkedFromTheEntryItHolds(t *testing.T) {
	ctx := context.Background()
	mine := []store.LogRow{chained(t, 1, 1, 0, 0xa), chained(t, 2, 2, 1, 0xb)}
	v := hubview.New()
	if err := v.Load(ctx, &fakeStore{rows: mine}, fakeFiles{}); err != nil {
		t.Fatal(err)
	}

	other := []store.LogRow{mine[0], chained(t, 2, 9, 1, 0xc), chained(t, 3, 10, 9, 0xd)}
	if _, err := v.Catch(ctx, &fakeStore{rows: other}, 3); !errors.Is(err, hubview.ErrForked) {
		t.Fatalf("the next entry of another chain: %v", err) // Mutation: only the sequence is checked.
	}
	if err := v.Load(ctx, &fakeStore{rows: other}, fakeFiles{}); !errors.Is(err, hubview.ErrForked) {
		t.Fatalf("a load of another chain that grew past: %v", err) // Mutation: Load checks only that the head is not lower.
	}
	if v.Seq() != 2 || !knows(v, 0xb) || knows(v, 0xc) || knows(v, 0xd) {
		t.Fatalf("the view changed: seq %d", v.Seq())
	}

	back := append(mine[:2:2], chained(t, 3, 3, 2, 0xe))
	if _, err := v.Catch(ctx, &fakeStore{rows: back}, 3); err != nil || v.Seq() != 3 || !knows(v, 0xe) {
		t.Fatalf("its own log again: seq %d, %v", v.Seq(), err) // Mutation: the hash is not moved with the seq.
	}
	// A restore writes its log far above: there is no entry at the view's seq to compare with, and the load goes on.
	if err := v.Load(ctx, &fakeStore{rows: []store.LogRow{chained(t, restarted, 20, 0, 0xf)}}, fakeFiles{}); err != nil || !knows(v, 0xf) {
		t.Fatalf("the log of a restore: %v", err) // Mutation: a missing entry at the view's seq counts as a fork.
	}
}

// Only a view that holds an entry can tell a forked log. A restarted hub holds none and loads it, though the nodes still hold the
// entries that were lost: this is why a log rolled back by hand is cured by a restore that writes it anew and not by a restart of the
// hub (p4-nodes 5.5 item 8, the words of log_view_stuck). A change that makes the hub remember its head must change those words.
func TestAStartedAgainViewTakesAForkedLog(t *testing.T) {
	forked := []store.LogRow{chained(t, 1, 1, 0, 0xa), chained(t, 2, 9, 1, 0xc), chained(t, 3, 10, 9, 0xd)}
	v := hubview.New()
	if err := v.Load(context.Background(), &fakeStore{rows: forked}, fakeFiles{}); err != nil || v.Seq() != 3 || !knows(v, 0xc) {
		t.Fatalf("a fresh view of a forked log: seq %d, %v", v.Seq(), err)
	}
}
