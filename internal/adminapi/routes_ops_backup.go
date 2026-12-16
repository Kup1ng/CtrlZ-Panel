package adminapi

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Package B6: the backup page (p7-admin-ops 9.11). Read only: it reads ops_status and ops_runs, which the host tool fills through
// `ctrlz-admin ops-record`, and judges them with opsrec.Conditions, the same function the worker's watch raises its alerts from, so the page
// and the alerts cannot disagree about one row. It writes nothing and writes no audit row (a read of a status page is not an act, 9.11).

// backupRead is what the page reads, in one transaction so a run that finishes between two reads cannot make the page contradict itself.
type backupRead struct {
	at, now time.Time
	detail  []byte
	found   bool
	good    []store.OpsGood
}

// GetOpsBackup is GET /ops/backup.
func (s *Server) GetOpsBackup(ctx context.Context, _ gen.GetOpsBackupRequestObject) (gen.GetOpsBackupResponseObject, error) {
	var rd backupRead
	err := s.opsRead(ctx, func(tx opsTx) (err error) {
		if rd.at, rd.now, rd.detail, rd.found, err = tx.OpsStatusGet(); err != nil {
			return err
		}
		rd.good, err = tx.OpsLastGood()
		return err
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		// The page has a state of its own for rows that could not be read (9.11), so a failed read is an answer the page can show.
		return gen.GetOpsBackup200JSONResponse(readingFailed()), nil
	}
	return gen.GetOpsBackup200JSONResponse(buildBackupView(rd)), nil
}

func readingFailed() gen.BackupView {
	return gen.BackupView{
		State:      gen.BackupViewStateReadingFailed,
		Problems:   []gen.BackupViewProblems{gen.BackupViewProblemsReadingFailed},
		Objects:    []gen.BackupObject{},
		Recipients: []string{},
	}
}

func tp(s string) *time.Time {
	if t := opsrec.Time(s); !t.IsZero() {
		t = t.UTC()
		return &t
	}
	return nil
}

func bytesOf(n int64) *int {
	if n < 0 {
		return nil
	}
	v := int(n)
	return &v
}

// objectOrder is the order of the four kinds on the page.
type objectSlot struct {
	key  string
	kind gen.BackupObjectKind
}

func objectOrder() []objectSlot {
	return []objectSlot{
		{"base", gen.BackupObjectKindBase}, {"wal", gen.BackupObjectKindWal},
		{"clickhouse", gen.BackupObjectKindClickhouse}, {"secrets", gen.BackupObjectKindSecrets},
	}
}

// buildBackupView folds the rows into the page. It is a function of its input and the clock the database gave, so a test feeds it rows.
func buildBackupView(rd backupRead) gen.BackupView {
	v := gen.BackupView{Objects: []gen.BackupObject{}, Recipients: []string{}, Problems: []gen.BackupViewProblems{}}
	cmds := opsrec.PageCommands()
	v.Commands = &cmds
	facts := opsrec.Facts{Now: rd.now.UTC(), LastGood: map[opsrec.Kind]time.Time{}}
	for _, g := range rd.good {
		if k, ok := opsrec.ParseKind(g.Kind); ok {
			facts.LastGood[k] = g.FinishedAt.UTC()
		}
	}
	if !rd.found {
		v.State = gen.BackupViewStateNeverRun
		return v
	}
	at := rd.at.UTC()
	facts.StatusAt = at
	v.StatusAt = &at
	var st opsrec.Status
	if json.Unmarshal(rd.detail, &st) == nil {
		facts.Status = &st
	}
	problems := opsrec.Problems(opsrec.Conditions(facts))
	if facts.Status == nil {
		// A row nobody can read: the page says so and nothing else. Conditions holds backup_status_stale for such a row, whatever its age
		// (P7B6-r1-18, so the worker raises it), which the page would show as "late": a state that blames a timer for a row that was
		// written on time and is unreadable. The page has its own state for it (9.11), so the alert's folding is replaced, not added to.
		problems = []opsrec.Problem{opsrec.ProblemReadingFailed}
	}
	for _, p := range problems {
		v.Problems = append(v.Problems, gen.BackupViewProblems(p))
	}
	v.State = gen.BackupViewState(opsrec.PageState(problems, true))
	if due := opsrec.RehearsalDueAt(facts); !due.IsZero() {
		d := due.UTC()
		v.RehearsalDueAt = &d
	}
	if t, ok := facts.LastGood[opsrec.KindRehearsal]; ok {
		tt := t.UTC()
		v.RehearsalAt = &tt
	}
	if facts.Status == nil {
		return v
	}
	s := facts.Status
	v.WindowFrom, v.WindowTo = tp(s.WindowFrom), tp(s.WindowTo)
	for _, o := range objectOrder() {
		if n, ok := s.Newest[o.key]; ok {
			if t := tp(n.At); t != nil {
				v.Objects = append(v.Objects, gen.BackupObject{Kind: o.kind, At: *t, SizeBytes: int(max(n.Size, 0))})
			}
		}
	}
	v.FreeBytes, v.TotalBytes = bytesOf(s.FreeBytes), bytesOf(s.TotalBytes)
	v.AckedAt, v.CompleteSetAt = tp(s.AckedAt), tp(s.CompleteSetAt)
	if len(s.Recipients) > 0 {
		v.Recipients = append([]string(nil), s.Recipients...)
	}
	v.RecipientsChangedAt = tp(s.RecipientsChangedAt)
	v.LastVerifyAt, v.LastVerifyOk = tp(s.VerifyAt), s.VerifyOK
	if s.AuditOK != nil || s.HeadUnsigned {
		ok := (s.AuditOK == nil || *s.AuditOK) && !s.HeadUnsigned
		v.AuditChainOk = &ok
	}
	v.OldDataVolumeEndsAt = tp(s.OldVolumeEndsAt)
	restoreOpen := s.RestoreOpen
	v.RestoreOpen = &restoreOpen
	return v
}
