package hostops

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// UpgradeRecorder is what the upgrade, the rollback, the os upgrade and the install need of the admin container: a record of an ops_runs
// row and an audit note (p7-admin-ops 10.9 items 7 and 9). backup.AdminRecorder is the real one; it keeps the newest record of a kind
// while the admin container is down and sends it later. A nil recorder drops everything: only a test leaves it nil.
type UpgradeRecorder interface {
	Record(ctx context.Context, rec opsrec.Record) error
	NoteErr(ctx context.Context, event string, fields map[string]string) error
}

// recordUpgradeRun writes one ops_runs row through rec. It is called at the start of a run (state running), after each step, and at the end;
// the same id is an upsert while the row is running (9.1), so a rerun of a killed run continues its own row.
func recordUpgradeRun(ctx context.Context, rec UpgradeRecorder, id string, kind opsrec.Kind, state opsrec.State, started, finished time.Time, d opsrec.UpgradeDetail) error {
	if rec == nil {
		return nil
	}
	if err := d.Check(); err != nil {
		return err
	}
	// The detail goes through JSON so a number is a json.Number to the validator, as it is on the admin's side.
	b, err := json.Marshal(d.Map())
	if err != nil {
		return err
	}
	var clean map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&clean); err != nil {
		return err
	}
	run := &opsrec.Run{ID: id, Kind: kind, State: state, StartedAt: started.UTC().Format(opsrec.TimeLayout), Version: d.To, Detail: clean}
	if run.Version == "" {
		run.Version = d.From
	}
	if state != opsrec.StateRunning {
		if finished.Before(started) {
			finished = started
		}
		run.FinishedAt = finished.UTC().Format(opsrec.TimeLayout)
	}
	return rec.Record(ctx, opsrec.Record{V: 1, Run: run})
}

// newRunID is the id of an ops_runs row.
func newRunID() string { return uuid.NewString() }
