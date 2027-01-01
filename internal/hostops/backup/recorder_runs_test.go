package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

func upgradeRun(state opsrec.State) opsrec.Record {
	r := &opsrec.Run{ID: uuid.NewString(), Kind: opsrec.KindUpgrade, State: state, StartedAt: "2026-12-01T10:00:00Z"}
	if state != opsrec.StateRunning {
		r.FinishedAt = "2026-12-01T10:00:05Z"
	}
	return opsrec.Record{V: 1, Run: r}
}

// C3-SEC-W22R3-1: the panel upgrade, the os upgrade and the restore switch share the kind "upgrade". The end row of one of them that only
// the pending directory holds must survive a row of another run of that kind that gets through, and reach the admin with the next send.
// Mutation: naming the file by kind alone (the old rule) makes the first send delete the os end row unsent and the count below is one short.
func TestAnEndRowThatOnlyThePendingDirectoryHoldsSurvivesAnotherRunOfTheKind(t *testing.T) {
	sr := &sendRunner{fail: true}
	pending := filepath.Join(t.TempDir(), "pending")
	a := AdminRecorder{Run: sr, Script: "/s/host-compose.sh", Pending: pending}
	ctx := testCtx()
	osEnd := upgradeRun(opsrec.StateOK) // the os run ended while the admin container was restarting
	if a.Record(ctx, osEnd) == nil {
		t.Fatal("a failed send is a success")
	}
	panelStart := upgradeRun(opsrec.StateRunning)
	if a.Record(ctx, panelStart) == nil {
		t.Fatal("a failed send is a success")
	}
	if ents, _ := os.ReadDir(pending); len(ents) != 2 {
		t.Fatalf("pending holds %d files, want one for each run", len(ents))
	}
	// The admin is back: the next row of the kind (a third run) goes through, and both waiting rows follow it.
	sr.fail, sr.sent = false, nil
	if err := a.Record(ctx, upgradeRun(opsrec.StateRunning)); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(pending); len(ents) != 0 {
		t.Fatalf("pending still holds %d", len(ents))
	}
	all := strings.Join(sr.sent, "\n")
	for _, id := range []string{osEnd.Run.ID, panelStart.Run.ID} {
		if !strings.Contains(all, id) {
			t.Errorf("the row of run %s never reached the admin: %d sends", id, len(sr.sent))
		}
	}
	// A newer row of the same run replaces its older one, and the end of a run that got through leaves nothing of it.
	sr.fail = true
	run := upgradeRun(opsrec.StateRunning)
	_ = a.Record(ctx, run)
	run.Run.State, run.Run.FinishedAt = opsrec.StateOK, "2026-12-01T10:00:05Z"
	_ = a.Record(ctx, run)
	if ents, _ := os.ReadDir(pending); len(ents) != 1 {
		t.Fatalf("one run left %d files", len(ents))
	}
}

// The files of one kind are bounded: past maxPendingRuns the oldest waiting run goes.
func TestPendingRunFilesAreBounded(t *testing.T) {
	sr := &sendRunner{fail: true}
	pending := filepath.Join(t.TempDir(), "pending")
	a := AdminRecorder{Run: sr, Pending: pending}
	for i := 0; i < maxPendingRuns+5; i++ {
		_ = a.Record(testCtx(), upgradeRun(opsrec.StateRunning))
	}
	if ents, _ := os.ReadDir(pending); len(ents) != maxPendingRuns {
		t.Fatalf("pending holds %d files, want %d", len(ents), maxPendingRuns)
	}
}
