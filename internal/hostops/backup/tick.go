package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// SecretsFailureEvery spaces the failed-run records of the minute step: a secrets set that cannot be made would otherwise write a row every
// minute, and the first row already says it (9.1).
const SecretsFailureEvery = 6 * time.Hour

// StatusEvery is how often the status row is written (9.1). Building it verifies the whole catalog chain and sends a record through the
// admin container, which the minute run must not do every minute on the host that runs the database.
const StatusEvery = 5 * time.Minute

// statusSlack lets a timer that fires a few seconds early still write the row of its period.
const statusSlack = 30 * time.Second

// Tick is what the minute run does after the queue is drained (9.1, 9.2): the secrets set when it changed, the head line when 15 minutes
// have passed, and the status row, always last so it carries what the steps before it found. Each step stands alone: one that fails is
// returned with the others and stops none of them, because the status row that says it failed is the thing that must still be written.
// Nothing here runs without a recipient: before `backup init` the status row says so and no set is written. While a restore is open
// the run writes segments only (9.1): the database and the secrets directory are half replaced then, so a head line would be signed
// over a state that is not the database's, and a secrets set would be made of half-restored files.
func (e *Env) Tick(ctx context.Context, wal *WALReport) error {
	var errs []error
	// Before `backup init`, or with a recipient file that went bad, the steps have nothing to write to: the status row says so (9.5).
	if _, rerr := e.loadRecipients(); rerr == nil && (wal == nil || !wal.NoRecipient) && !e.restoreOpen() && !e.ReinitOpen() && !e.NeverInitialised() {
		if e.Paths.SecretsDir != "" {
			errs = append(errs, e.secretsStep(ctx))
		}
		errs = append(errs, e.headStep(ctx))
	}
	if e.statusDue(wal) {
		errs = append(errs, e.WriteStatus(ctx, wal))
	}
	return errors.Join(errs...)
}

// restoreOpen is hostlock.RestoreOpen itself, so the minute run and the lock cannot drift: restore.json without a finished_at that is a
// time, and one that does not read or holds a placeholder, keeps the restore open (P7B6-r2-2).
func (e *Env) restoreOpen() bool {
	open, _ := hostlock.RestoreOpen(restore.Path(e.Paths.Ops))
	return open
}

// statusDue paces the status row. A run that found something the watch must hear of at once (a conflict, a window event, a changed
// recipient file) writes it without waiting for the period.
func (e *Env) statusDue(wal *WALReport) bool {
	if wal != nil && (len(wal.Conflicts) > 0 || len(wal.Oversize) > 0 || wal.GapWritten || wal.QueueGuard || wal.RecipientsChanged || wal.NoRecipient || wal.OnCreated) {
		return true
	}
	t, err := time.Parse(catalog.TimeLayout, e.LoadChecks().StatusAt)
	return err != nil || e.Now().Sub(t) >= StatusEvery-statusSlack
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

// SecretsNow is the secrets step of the minute run, for a command that has just replaced a secret and must not leave the newest set
// with the old one until the timer comes. Its error says one thing, that the set was not written: the record of the run that cannot be
// sent waits in pending/ and must not read as a set that still holds the old keys.
func (e *Env) SecretsNow(ctx context.Context) error {
	start := e.Now().UTC()
	rep, err := e.SecretsRun(ctx, false)
	switch {
	case err != nil:
		_ = e.RecordRun(ctx, opsrec.KindSecrets, start, err, nil)
	case rep.Reason != "":
		_ = e.RecordRun(ctx, opsrec.KindSecrets, start, nil, RunDetail{"files": rep.Files, "skipped": rep.Skipped, "reason": rep.Reason})
	}
	return err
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
	// A record that could not be sent waits in pending/ (recorder.go): the run itself did not fail, so its exit code does not say it did.
	rep.RecordErr = e.RecordRun(ctx, opsrec.KindBase, start, err, detail)
	return rep, err
}

// CHRecorded is CHRun with its ops_runs row.
func (e *Env) CHRecorded(ctx context.Context) (CHReport, error) {
	start := e.Now().UTC()
	rep, err := e.CHRun(ctx)
	detail := RunDetail{}
	if err == nil {
		detail["size"] = rep.Size
	}
	rep.RecordErr = e.RecordRun(ctx, opsrec.KindClickHouse, start, err, detail)
	return rep, err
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
