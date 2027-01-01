package backup

import (
	"context"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// RestoreDetail is the closed detail of the ops_runs row of `restore full` (p7-admin-ops 9.13 item 17): numbers, flags and plain words, never a time
// of the owner's choice as text, a path, an error or a name. baseAfter is `ok` or `failed`, the end of the base that step 10 takes (9.2).
func RestoreDetail(st restore.State, baseAfter string) RunDetail {
	d := RunDetail{
		"timeline":        st.NewTimeline,
		"clickhouse":      hasWord(st.Flags, "clickhouse"),
		"secrets":         hasWord(st.Flags, "secrets"),
		"stale_facts":     hasWord(st.Flags, "stale-facts"),
		"closing_only":    hasWord(st.Flags, "closing-only"),
		"undelete":        reasonOf(st.Flags, "undelete"),
		"facts":           "none",
		"rotate_left":     len(st.Rotate),
		"key_lines":       st.KeyLines,
		"skip_clickhouse": hasWord(st.Flags, "skip-clickhouse"),
		// True only when the end test of step 10 failed and the restore closed over it (--skip-end-test); a flag given and then not needed is not a skip.
		"end_test_skipped": hasWord(st.Flags, "skip-end-test") && len(st.EndTestFailed) > 0,
		"base_after":       baseAfter,
	}
	if st.To != "" {
		if t, err := time.Parse(catalog.TimeLayout, st.To); err == nil {
			d["to"] = t.Unix()
		}
	} else {
		d["to"] = 0
	}
	if st.FactsFile != "" {
		d["facts"] = "live"
	}
	return d
}

func hasWord(flags []string, want string) bool {
	for _, f := range flags {
		if name, _, _ := strings.Cut(f, ":"); name == want {
			return true
		}
	}
	return false
}

// reasonOf is the reason a flag carries ("none" when the flag is not given); the reason is one of the closed words of 9.7, checked at the command line.
func reasonOf(flags []string, want string) string {
	for _, f := range flags {
		if name, reason, ok := strings.Cut(f, ":"); ok && name == want {
			return reason
		}
	}
	return "none"
}

// RecordRestore writes the row of a finished restore under the id that Start made, so a repeat upserts the same row. The base that 9.2 asks for after
// a restore is taken first (`BaseRecorded` writes its own `base` row); a failed base does not reopen the restore, backup_base_late covers it. baseOK
// says whether that base was taken, so the caller can tell the operator at once (C1R-8).
func (e *Env) RecordRestore(ctx context.Context, st restore.State, started, finished time.Time) (baseOK bool, err error) {
	base := e.BaseAfterRestore
	if base == nil {
		base = func(ctx context.Context) error { _, err := e.BaseRecorded(ctx); return err }
	}
	baseAfter := "ok"
	if berr := base(ctx); berr != nil {
		baseAfter = "failed"
	}
	return baseAfter == "ok", e.RecordRunID(ctx, st.RunID, opsrec.KindRestore, started, finished, nil, RestoreDetail(st, baseAfter))
}

// RecordRestoreFailure records a restore that ended in an error at a step, under a fresh id (the failed run is not the run a later --resume finishes).
func (e *Env) RecordRestoreFailure(ctx context.Context, step int, started time.Time, runErr error) error {
	return e.RecordRun(ctx, opsrec.KindRestore, started, runErr, RunDetail{"step": step})
}
