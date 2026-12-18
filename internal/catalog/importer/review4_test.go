package importer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Tests of the fourth review round of S2 (S2-r4-*), on the in-memory database of fakedb_test.go.

// A crashed owed restore keeps every row, also those of a source it left alone: the staged inputs name the failed version's revision for it, and
// flipping it back to the current version's would put a revision with no files (or a base a person accepted) in force with nobody deciding (S2-r4-1,
// S2-r4-2).
func TestCrashedOwedRestoreLeavesTheSourcesItSkipped(t *testing.T) {
	r, a, b, badV, _ := failedBadRig(t)
	// The owed restore found nothing it could put back for this source, so the rows are the failed version's: b accepted, a previous.
	staged := stageRestore(t, r, nil, true)
	if r.db.versions[staged].State != stateStaged {
		t.Fatalf("setup: version %d is %s", staged, r.db.versions[staged].State)
	}
	r.db.now = t0.Add(3 * time.Hour)
	if err := r.cat.recoverStaged(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v := r.db.versions[staged]; v.State != stateFailed || !strings.Contains(string(v.Report), `"crashed":true`) {
		t.Fatalf("the staged version: %s %s", v.State, v.Report)
	}
	if a.State != revPrevious || b.State != revAccepted {
		t.Fatalf("recovery flipped rows the restore did not change: a %s, b %s", a.State, b.State)
	}
	if r.db.versions[badV].State != stateFailed {
		t.Fatalf("the failed version changed to %s", r.db.versions[badV].State)
	}
}

// Recovery undoes only the swap kept on the staged version: a revision accepted after the current version and left out of the restore stays accepted.
func TestCrashedRequestRestoreUndoesOnlyItsOwnSwap(t *testing.T) {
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
	// Another source's revision the restore did not touch: it is accepted but not in the swap.
	other := &fakeRev{CatalogRevision: store.CatalogRevision{ID: uuid.New(), SourceID: "nocoin2", SHA256: []byte{9}, State: revAccepted}}
	r.db.revs = append(r.db.revs, other)
	doc := docOf(*r.db.versions[staged])
	doc.Sources["nocoin2"] = "09"
	r.db.versions[staged].Inputs = doc.json()
	if err := r.cat.recoverStaged(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.State != revPrevious || b.State != revAccepted {
		t.Fatalf("the swap was not undone: a %s, b %s", a.State, b.State)
	}
	if other.State != revAccepted {
		t.Fatalf("a revision outside the swap was changed to %s", other.State)
	}
}

// The swap is found with no look at the version that is current, so a long run of failed builds above it does not hide it (S2-r4-3).
func TestCrashedRestoreIsUndoneBeyondTheVersionWindow(t *testing.T) {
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
	for i := 0; i < 210; i++ {
		if err := r.cat.do(context.Background(), func(tx Tx) error {
			v, err := tx.CatalogVersionStage(make([]byte, 16), nil, TriggerSchedule, []byte(`{"sources":{},"overrides":"`+strings.Repeat("x", i%7)+uuid.NewString()+`"}`))
			if err != nil {
				return err
			}
			_, err = tx.CatalogVersionMove(v, stateStaged, stateFailed)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	stageRestoreByHand(t, r, revs)
	if err := r.cat.recoverStaged(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.State != revPrevious || b.State != revAccepted {
		t.Fatalf("the swap was not undone with 210 newer versions: a %s, b %s", a.State, b.State)
	}
}
