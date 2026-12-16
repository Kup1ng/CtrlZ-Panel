package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// SecretsFailureEvery spaces the failed-run records of the minute step: a secrets set that cannot be made would otherwise write a row every
// minute, and the first row already says it (9.1).
const SecretsFailureEvery = 6 * time.Hour

// Tick is what the minute run does after the queue is drained (9.1, 9.2): the secrets set when it changed, the head line when 15 minutes
// have passed, and the status row, always last so it carries what the steps before it found. Each step stands alone: one that fails is
// returned with the others and stops none of them, because the status row that says it failed is the thing that must still be written.
// Nothing here runs without a recipient: before `backup init` the status row says so and no set is written.
func (e *Env) Tick(ctx context.Context, wal *WALReport) error {
	var errs []error
	// Before `backup init`, or with a recipient file that went bad, the steps have nothing to write to: the status row says so (9.5).
	if _, rerr := e.loadRecipients(); rerr == nil && (wal == nil || !wal.NoRecipient) {
		if e.Paths.SecretsDir != "" {
			errs = append(errs, e.secretsStep(ctx))
		}
		errs = append(errs, e.headStep(ctx))
	}
	errs = append(errs, e.WriteStatus(ctx, wal))
	return errors.Join(errs...)
}

func (e *Env) headStep(ctx context.Context) error {
	rep, err := e.HeadRun(ctx)
	if err != nil {
		// A database that is down is not a broken chain: the check of the head runs again in the next minute.
		return err
	}
	if rep.Skipped {
		return nil
	}
	return e.UpdateChecks(ctx, func(c *Checks) { c.HeadUnsigned = rep.Unsigned })
}

// secretsStep writes the set when it changed (or a week passed) and records the run when it wrote one.
func (e *Env) secretsStep(ctx context.Context) error {
	start := e.Now().UTC()
	rep, err := e.SecretsRun(ctx, false)
	if err == nil && rep.Reason == "" {
		return nil
	}
	if err != nil {
		if !e.stampDue("secrets.failed.at", SecretsFailureEvery) {
			return err
		}
		return errors.Join(err, e.RecordRun(ctx, opsrec.KindSecrets, start, err, nil))
	}
	return e.RecordRun(ctx, opsrec.KindSecrets, start, nil, RunDetail{"files": rep.Files, "skipped": rep.Skipped, "reason": rep.Reason})
}

// stampDue reports whether the stamp file is older than every, and renews it when it is.
func (e *Env) stampDue(name string, every time.Duration) bool {
	p := filepath.Join(e.Paths.Ops, name)
	if b, err := readSmall(p, 64); err == nil {
		if t, err := time.Parse(catalog.TimeLayout, strings.TrimSpace(string(b))); err == nil && e.Now().Sub(t) < every {
			return false
		}
	}
	_ = os.MkdirAll(e.Paths.Ops, 0o700)
	_ = writeFileAtomic(p, []byte(e.Now().UTC().Format(catalog.TimeLayout)+"\n"), 0o600)
	return true
}

// BaseRecorded is BaseRun with its ops_runs row. The row is written whether the run ended well or not.
func (e *Env) BaseRecorded(ctx context.Context) (BaseReport, error) {
	start := e.Now().UTC()
	rep, err := e.BaseRun(ctx)
	detail := RunDetail{}
	if err == nil {
		detail["size"], detail["timeline"] = rep.Size, rep.Timeline
	}
	return rep, errors.Join(err, e.RecordRun(ctx, opsrec.KindBase, start, err, detail))
}

// CHRecorded is CHRun with its ops_runs row.
func (e *Env) CHRecorded(ctx context.Context) (CHReport, error) {
	start := e.Now().UTC()
	rep, err := e.CHRun(ctx)
	detail := RunDetail{}
	if err == nil {
		detail["size"] = rep.Size
	}
	return rep, errors.Join(err, e.RecordRun(ctx, opsrec.KindClickHouse, start, err, detail))
}

// NightlyExtras is the run of 03:00 (9.1) without the verify and the retention, which the command runs in their own order: the weekly secrets
// set and what a killed run left behind. The old data volume (9.6) is the restore's, package C1 (it needs the restore's own Host).
func (e *Env) NightlyExtras(ctx context.Context) error {
	var errs []error
	if e.Paths.SecretsDir != "" {
		errs = append(errs, e.secretsStep(ctx))
	}
	errs = append(errs,
		CleanTemp(e.Paths.Repo, e.Now(), TempMinAge, "base", "clickhouse", "secrets", "wal"),
		removeOldCHCopies(e.Paths.CHBackups, ""),
	)
	return errors.Join(errs...)
}
