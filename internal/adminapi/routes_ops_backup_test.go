package adminapi

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// These tests run under -short: GET /ops/backup over a fake store (see opsRig). The page is read only, so each one also asserts that no audit
// row was written.

func backupStatus(now time.Time) opsrec.Status {
	ts := func(d time.Duration) string { return now.Add(-d).UTC().Format(opsrec.TimeLayout) }
	return opsrec.Status{
		At: ts(0), Initialised: true, RecipientHash: "abcdef0123456789abcdef", Recipients: []string{"abcdef0123456789"}, ArmedAt: ts(30 * 24 * time.Hour),
		WindowFrom: ts(24 * time.Hour), WindowTo: ts(time.Minute), FreeBytes: 900, TotalBytes: 1000,
		Newest:  map[string]opsrec.Newest{"wal": {At: ts(time.Minute), Size: 10}, "base": {At: ts(2 * time.Hour), Size: 5000}, "secrets": {At: ts(24 * time.Hour), Size: 3}},
		AckedAt: ts(time.Hour), CompleteSetAt: ts(2 * time.Hour), AckedLine: 9,
	}
}

func (r *opsRig) setBackup(st opsrec.Status, at time.Time) {
	b, _ := json.Marshal(st)
	r.f.opsStatus, r.f.opsStatusAt, r.f.opsNow = b, at, r.now
	for _, k := range []string{"base", "clickhouse", "rehearsal"} {
		r.f.opsGood = append(r.f.opsGood, store.OpsGood{Kind: k, FinishedAt: r.now.Add(-time.Hour)})
	}
}

func TestOpsBackupBeforeTheHostEverWrote(t *testing.T) {
	r := newOpsRig(t)
	r.f.opsNow = r.now
	var v gen.BackupView
	r.get("/ops/backup").want(200, "").into(&v)
	if v.State != gen.BackupViewStateNeverRun || len(v.Problems) != 0 || v.Objects == nil || v.Recipients == nil || v.Commands == nil {
		t.Fatalf("%+v", v)
	}
	if len(r.f.audits) != 0 {
		t.Fatal("a read wrote an audit row")
	}
}

func TestOpsBackupHealthyHostShowsTheRowsAndNoRecipientKey(t *testing.T) {
	r := newOpsRig(t)
	r.setBackup(backupStatus(r.now), r.now)
	var v gen.BackupView
	r.get("/ops/backup").want(200, "").into(&v)
	// The one problem is the off-site ack of an acknowledged host that has none complete: not in this row, so none.
	if v.State != gen.BackupViewStateOk || len(v.Problems) != 0 {
		t.Fatalf("state %q problems %v", v.State, v.Problems)
	}
	if len(v.Objects) != 3 || v.Objects[0].Kind != gen.BackupObjectKindBase || v.Objects[0].SizeBytes != 5000 || v.Objects[1].Kind != gen.BackupObjectKindWal {
		t.Fatalf("objects %+v", v.Objects)
	}
	if v.WindowFrom == nil || v.WindowTo == nil || v.FreeBytes == nil || *v.FreeBytes != 900 || v.TotalBytes == nil || v.AckedAt == nil || v.CompleteSetAt == nil {
		t.Fatalf("%+v", v)
	}
	if len(v.Recipients) != 1 || v.RehearsalAt == nil || v.RehearsalDueAt == nil || v.StatusAt == nil {
		t.Fatalf("%+v", v)
	}
	if !v.RehearsalDueAt.Equal(r.now.Add(-time.Hour).Add(opsrec.RehearsalDue)) {
		t.Fatalf("rehearsal due %v", v.RehearsalDueAt)
	}
	if v.Commands == nil || len(*v.Commands) < 3 {
		t.Fatalf("commands %v", v.Commands)
	}
	if len(r.f.audits) != 0 {
		t.Fatal("a read wrote an audit row")
	}
}

func TestOpsBackupStateIsTheWorstProblemAndTheProblemsAreListed(t *testing.T) {
	r := newOpsRig(t)
	st := backupStatus(r.now)
	st.GapAt = r.now.Add(-time.Hour).UTC().Format(opsrec.TimeLayout)
	st.AckedAt, st.CompleteSetAt = "", ""
	f := false
	st.AuditOK = &f
	r.setBackup(st, r.now)
	var v gen.BackupView
	r.get("/ops/backup").want(200, "").into(&v)
	want := []gen.BackupViewProblems{gen.BackupViewProblemsAuditChainBroken, gen.BackupViewProblemsGap, gen.BackupViewProblemsNoOffSite}
	if len(v.Problems) != len(want) {
		t.Fatalf("problems %v", v.Problems)
	}
	for i := range want {
		if v.Problems[i] != want[i] {
			t.Fatalf("problems %v", v.Problems)
		}
	}
	if v.State != gen.BackupViewStateAuditChainBroken || v.AuditChainOk == nil || *v.AuditChainOk {
		t.Fatalf("%+v", v)
	}
}

func TestOpsBackupADeadTimerIsLateAndASignedHeadRefusedBreaksTheChain(t *testing.T) {
	r := newOpsRig(t)
	r.setBackup(backupStatus(r.now), r.now.Add(-time.Hour))
	var v gen.BackupView
	r.get("/ops/backup").want(200, "").into(&v)
	if v.State != gen.BackupViewStateLate || len(v.Problems) != 1 {
		t.Fatalf("%+v", v)
	}
	st := backupStatus(r.now)
	st.HeadUnsigned = true
	r.setBackup(st, r.now)
	r.get("/ops/backup").want(200, "").into(&v)
	if v.State != gen.BackupViewStateAuditChainBroken || v.AuditChainOk == nil || *v.AuditChainOk {
		t.Fatalf("%+v", v)
	}
}

func TestOpsBackupARowThatDoesNotDecodeIsReadingFailed(t *testing.T) {
	r := newOpsRig(t)
	r.f.opsStatus, r.f.opsStatusAt, r.f.opsNow = []byte(`{"at":`), r.now, r.now
	var v gen.BackupView
	r.get("/ops/backup").want(200, "").into(&v)
	if v.State != gen.BackupViewStateReadingFailed || len(v.Problems) != 1 || v.Problems[0] != gen.BackupViewProblemsReadingFailed {
		t.Fatalf("%+v", v)
	}
}

func TestOpsBackupBeforeInitSaysNoRecipient(t *testing.T) {
	r := newOpsRig(t)
	r.setBackup(opsrec.Status{At: r.now.UTC().Format(opsrec.TimeLayout)}, r.now)
	var v gen.BackupView
	r.get("/ops/backup").want(200, "").into(&v)
	if v.State != gen.BackupViewStateNoRecipient {
		t.Fatalf("%+v", v)
	}
}
