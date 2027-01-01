package importer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Tests of the third review round of S2 (S2-r3-*), on the in-memory database of fakedb_test.go.

// failedBadRig leaves what the compiler's failure does to the pair (C1): the version built from revision b is failed and the one built from a is current.
func failedBadRig(t *testing.T) (r *rig, a, b *fakeRev, badV, goodV int64) {
	r, a, b = twoRevisionRig(t)
	for v, row := range r.db.versions {
		switch row.State {
		case stateCurrent:
			badV = v
		case statePrevious:
			goodV = v
		}
	}
	r.db.versions[badV].State = stateFailed
	r.db.versions[goodV].State = stateCurrent
	return r, a, b, badV, goodV
}

// An owed restore that is refused keeps the rows it put back, which are the current version's: the hourly build must find nothing to do, not build the
// failed version's content again (S2-r3-1, S2-r3-3).
func TestRefusedOwedRestoreDoesNotLetTheHourlyBuildReleaseTheBadInputs(t *testing.T) {
	r, a, b, _, goodV := failedBadRig(t)
	r.cat.cfg.Lab = false // the floors of S11 refuse the restore build
	ctx := context.Background()
	released, _, err := r.cat.runOwedRestore(ctx, false)
	if err != nil || released {
		t.Fatalf("owed restore: released %v, err %v (the build was meant to be refused)", released, err)
	}
	if a.State != revAccepted || b.State != revPrevious {
		t.Fatalf("the owed restore changed the rows of the current version: good %s, failed %s", a.State, b.State)
	}
	n := len(r.db.versions)
	res, _, err := r.cat.maybeBuild(ctx, buildPlan{trigger: TriggerSchedule})
	if err != nil || res != builtNothing || len(r.db.versions) != n || currentOf(r.db) != goodV {
		t.Fatalf("the hourly build after a refused owed restore: %v %v, versions %d -> %d, current %d", res, err, n, len(r.db.versions), currentOf(r.db))
	}
}

// stageRestoreByHand does what maybeBuild does up to the build and then stops, as a worker killed there leaves it: the rows put back and a staged version
// of trigger restore with the inputs they give.
func stageRestoreByHand(t *testing.T, r *rig, revs []restoreRev) int64 {
	t.Helper()
	return stageRestore(t, r, revs, false)
}

// stageRestore is stageRestoreByHand with the swap written on the version only for a restore by request, as maybeBuild does (an owed one keeps its rows).
func stageRestore(t *testing.T, r *rig, revs []restoreRev, owed bool) int64 {
	t.Helper()
	ctx := context.Background()
	if err := r.cat.do(ctx, func(tx Tx) error { return putBackRows(tx, revs, uuid.New()) }); err != nil {
		t.Fatal(err)
	}
	s, err := r.cat.snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var v int64
	if err := r.cat.do(ctx, func(tx Tx) (err error) {
		doc := r.cat.inputs(s, nil)
		if !owed {
			doc.Swap = swapRecs(revs)
		}
		v, err = tx.CatalogVersionStage(make([]byte, 16), nil, TriggerRestore, doc.json())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return v
}

// A restore by request whose worker died changes no row: the crash is found at start and the rows go back to the sources of the current version, so a
// refused or absent retry does not leave a half-applied restore (S2-r3-4).
func TestCrashedRequestRestoreLeavesTheCurrentVersionsRevisions(t *testing.T) {
	r, a, b := twoRevisionRig(t)
	var cur, prev store.CatalogVersion
	for _, v := range r.db.versions {
		switch v.State {
		case stateCurrent:
			cur = *v
		case statePrevious:
			prev = *v
		}
	}
	revs, err := r.cat.restorable(context.Background(), prev, cur)
	if err != nil || len(revs) == 0 {
		t.Fatalf("restorable: %v %v", revs, err)
	}
	staged := stageRestoreByHand(t, r, revs)
	if a.State != revAccepted || b.State != revPrevious {
		t.Fatalf("setup: the restore did not flip the rows: %s %s", a.State, b.State)
	}
	before := currentOf(r.db)
	r.db.now = t0.Add(3 * time.Hour)
	r.step()
	if v := r.db.versions[staged]; v.State != stateFailed || !strings.Contains(string(v.Report), `"crashed":true`) {
		t.Fatalf("the staged version: %s %s", v.State, v.Report)
	}
	if a.State != revPrevious || b.State != revAccepted {
		t.Fatalf("a crashed restore left its rows flipped: good %s, replaced %s", a.State, b.State)
	}
	if currentOf(r.db) != before {
		t.Fatalf("the current version changed: %d -> %d", before, currentOf(r.db))
	}
	// The person may ask again.
	res, _, err := r.cat.restore(context.Background(), restoreParams{}, uuid.New())
	if err != nil || res != builtReleased || a.State != revAccepted {
		t.Fatalf("a second restore: %v %v, good %s", res, err, a.State)
	}
}

// The retry of a crashed owed restore releases it and lets the revision it replaced go, so a later restore of the source cannot put it back (S2-r3-2).
func TestCrashedOwedRestoreRetryRejectsTheReplacedRevision(t *testing.T) {
	r, a, b, badV, _ := failedBadRig(t)
	revs, swapped, err := r.cat.owed(context.Background())
	if err != nil || !swapped || len(revs) == 0 {
		t.Fatalf("owed: %v %v %v", revs, swapped, err)
	}
	staged := stageRestore(t, r, revs, true)
	r.db.now = t0.Add(3 * time.Hour)
	r.step()
	if v := r.db.versions[staged]; v.State != stateFailed || !strings.Contains(string(v.Report), `"crashed":true`) {
		t.Fatalf("the staged version: %s %s", v.State, v.Report)
	}
	cur := currentOf(r.db)
	if cur == 0 || cur == badV || r.db.versions[cur].Trigger != TriggerRestore {
		t.Fatalf("the retry: current %d, trigger %q", cur, r.db.versions[cur].Trigger)
	}
	if a.State != revAccepted || b.State != revRejected {
		t.Fatalf("after the retry: good %s, replaced %s", a.State, b.State)
	}
}

// A request that finds an ask already queued does not say a run began: that ask may be one nobody waits for, and the loop may not get the lease (S2-r3-5).
func TestCheckDomainsRequestWithAQueuedAskIsNotDone(t *testing.T) {
	r := newRig(t, baseMap())
	r.cat.cfg.Resolver = &scriptedResolver{}
	r.cat.nudge <- make(chan bool, 1)
	if r.cat.askChecks(context.Background()) {
		t.Fatalf("a request was answered done with no run under way")
	}
}

// An owed restore that is stopped cleanly keeps its rows (they are the current version's), and the run that pays it after the restart still lets the
// replaced revision go, though the rows are already put back (S2-r3-2).
func TestStoppedOwedRestoreIsPaidAfterTheRestart(t *testing.T) {
	r, a, b, _, _ := failedBadRig(t)
	revs, _, err := r.cat.owed(context.Background())
	if err != nil || len(revs) == 0 {
		t.Fatalf("owed: %v %v", revs, err)
	}
	// The stop came after the transaction that put the rows back and staged the version, and the clean stop dropped the staged row.
	staged := stageRestoreByHand(t, r, revs)
	if err := r.cat.do(context.Background(), func(tx Tx) error { return tx.CatalogStagedDrop(staged) }); err != nil {
		t.Fatal(err)
	}
	if a.State != revAccepted || b.State != revPrevious {
		t.Fatalf("setup: good %s, failed %s", a.State, b.State)
	}
	released, _, err := r.cat.runOwedRestore(context.Background(), false)
	if err != nil || !released {
		t.Fatalf("the owed restore after the restart: released %v, err %v", released, err)
	}
	if a.State != revAccepted || b.State != revRejected {
		t.Fatalf("after the restart: good %s, replaced %s", a.State, b.State)
	}
}
