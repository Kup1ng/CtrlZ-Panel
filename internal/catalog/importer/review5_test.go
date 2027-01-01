package importer

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Tests of the first review round of S2C (S2C-r1-*), on the in-memory database of fakedb_test.go.

// newestRestoreVersion is the newest version of trigger restore, the one a restore just built.
func newestRestoreVersion(t *testing.T, r *rig) store.CatalogVersion {
	t.Helper()
	var best int64
	for n, v := range r.db.versions {
		if v.Trigger == TriggerRestore && n > best {
			best = n
		}
	}
	if best == 0 {
		t.Fatalf("no version of trigger restore")
	}
	return *r.db.versions[best]
}

// The other tests stage a restore by hand, so they would still pass if maybeBuild stopped writing the swap, or wrote it for an owed restore. These two
// run the real restore and read what maybeBuild staged (S2C-r1-1). The staged inputs are not rewritten when the version is released, so the released
// version still carries them.
func TestMaybeBuildWritesTheSwapOfARequestRestoreOnly(t *testing.T) {
	t.Run("a restore by request keeps the swap it made", func(t *testing.T) {
		r, a, b := twoRevisionRig(t)
		res, _, err := r.cat.restore(context.Background(), restoreParams{}, uuid.New())
		if err != nil || res != builtReleased {
			t.Fatalf("restore: %v %v", res, err)
		}
		swap := docOf(newestRestoreVersion(t, r)).Swap
		if len(swap) != 1 || swap[0].Good != a.ID.String() || swap[0].Bad != b.ID.String() {
			t.Fatalf("the staged swap of a restore by request: %+v (good %s, replaced %s)", swap, a.ID, b.ID)
		}
	})
	t.Run("an owed restore keeps its rows and writes no swap", func(t *testing.T) {
		r, _, _, _, _ := failedBadRig(t)
		released, _, err := r.cat.runOwedRestore(context.Background(), false)
		if err != nil || !released {
			t.Fatalf("owed restore: released %v, err %v", released, err)
		}
		if swap := docOf(newestRestoreVersion(t, r)).Swap; len(swap) != 0 {
			t.Fatalf("an owed restore staged a swap: %+v", swap)
		}
	})
}

// A swap is undone only for rows still as the restore left them (S2-r4-2): a person who changed the returning revision or the replaced one after the
// restore was staged decides what those rows are, and recovery does not move them (S2C-r1-2).
func TestRecoveryLeavesRowsChangedAfterTheRestoreWasStaged(t *testing.T) {
	stage := func(t *testing.T) (*rig, *fakeRev, *fakeRev, int64) {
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
		if err != nil || len(revs) != 1 {
			t.Fatalf("restorable: %v %v", revs, err)
		}
		staged := stageRestoreByHand(t, r, revs)
		if a.State != revAccepted || b.State != revPrevious {
			t.Fatalf("setup: a %s, b %s", a.State, b.State)
		}
		return r, a, b, staged
	}
	recoverNow := func(t *testing.T, r *rig, staged int64) {
		t.Helper()
		r.db.now = t0.Add(3 * time.Hour)
		if err := r.cat.recoverStaged(context.Background()); err != nil {
			t.Fatal(err)
		}
		if v := r.db.versions[staged]; v.State != stateFailed {
			t.Fatalf("the staged version is %s", v.State)
		}
	}
	t.Run("the returning revision is no longer accepted", func(t *testing.T) {
		r, a, b, staged := stage(t)
		a.State = revPrevious // a person moved the source off it after the restore
		recoverNow(t, r, staged)
		if a.State != revPrevious || b.State != revPrevious {
			t.Fatalf("recovery moved rows it no longer owned: a %s, b %s", a.State, b.State)
		}
	})
	t.Run("the replaced revision is no longer previous", func(t *testing.T) {
		r, a, b, staged := stage(t)
		b.State = revRejected
		recoverNow(t, r, staged)
		if a.State != revAccepted || b.State != revRejected {
			t.Fatalf("recovery moved rows it no longer owned: a %s, b %s", a.State, b.State)
		}
	})
}
