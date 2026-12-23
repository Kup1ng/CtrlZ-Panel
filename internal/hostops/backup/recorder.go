package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// Recorder hands a record to the panel (`ctrlz-admin ops-record`, 9.1). A nil Recorder in Env drops records: only a test leaves it nil.
type Recorder interface {
	Record(ctx context.Context, rec opsrec.Record) error
}

// AdminRecorder sends a record to the admin container through the host-compose verb, JSON on standard input. While the admin container is
// down the newest record of each kind waits in Pending (9.1), and the next send that gets through flushes them, oldest kind first.
type AdminRecorder struct {
	Run     hostops.Runner
	Script  string // scripts/host-compose.sh of the release; empty is hostexec's default
	Pending string // /var/lib/ctrlz-ops/pending
	// Oneoff sends through `admin-oneoff`, a one-off admin container, for a restore (9.6): no admin container runs between step 2 and step 10.
	Oneoff bool
}

const defaultComposeScript = "/opt/ctrlz/current/scripts/host-compose.sh"

// adminVerb is the verb of host-compose.sh that reaches ctrlz-admin: `admin` execs in the running admin container, `admin-oneoff` runs one
// in a container of its own, which a restore needs because step 2 stopped every service but the database.
func (a AdminRecorder) adminVerb() string {
	if a.Oneoff {
		return "admin-oneoff"
	}
	return "admin"
}

func (a AdminRecorder) script() string {
	if a.Script != "" {
		return a.Script
	}
	return defaultComposeScript
}

// maxPendingRuns is how many upgrade and rollback records may wait at once; the oldest is dropped past it.
const maxPendingRuns = 16

// pendingName is the file a record waits in: one for the status row and one for each kind of run, so the newest of each kind is what
// is left (the older one of its kind says nothing the newer does not). The exception is a run of the upgrade and rollback kinds: the panel
// upgrade, the os upgrade and the restore switch share the kind "upgrade", and the end row of one of them is not what a newer row of the
// other says. Their files are keyed by the run's id, so a later run of the same kind that gets through cannot delete an end row that only
// this directory holds (C3-SEC-W22R3-1).
func pendingName(rec opsrec.Record) string {
	if rec.Status != nil {
		return "status.json"
	}
	if (rec.Run.Kind == opsrec.KindUpgrade || rec.Run.Kind == opsrec.KindRollback) && idRe.MatchString(rec.Run.ID) {
		return "run-" + string(rec.Run.Kind) + "-" + rec.Run.ID + ".json"
	}
	return "run-" + string(rec.Run.Kind) + ".json"
}

// idRe is what a run id looks like in a file name: the uuid the host tool makes, nothing that could reach out of the directory.
var idRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (a AdminRecorder) send(ctx context.Context, b []byte) error {
	if _, err := a.Run.RunStdin(ctx, bytes.NewReader(b), "sh", a.script(), a.adminVerb(), "ops-record"); err != nil {
		return fmt.Errorf("backup: ops-record failed (%d)", hostops.ExitCode(err))
	}
	return nil
}

// Record implements Recorder. A record that the closed shape refuses is an error of the host tool, never sent and never kept.
func (a AdminRecorder) Record(ctx context.Context, rec opsrec.Record) error {
	if err := rec.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	name := pendingName(rec)
	if err := a.send(ctx, b); err != nil {
		if perr := a.keep(name, b); perr != nil {
			return errors.Join(err, perr)
		}
		return err
	}
	_ = os.Remove(filepath.Join(a.Pending, name)) // the newer record of its kind went through: an older one has nothing to add
	a.flush(ctx)
	return nil
}

func (a AdminRecorder) keep(name string, b []byte) error {
	if a.Pending == "" {
		return errors.New("backup: no pending directory is wired")
	}
	if err := os.MkdirAll(a.Pending, 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(a.Pending, name), append(b, '\n'), 0o600); err != nil {
		return err
	}
	a.trimRuns()
	return nil
}

// trimRuns drops the oldest of the per-run files once more than maxPendingRuns wait. A host whose admin container stays down for many runs
// has a record of each; the newest are the ones that say where it stands.
func (a AdminRecorder) trimRuns() {
	ents, err := os.ReadDir(a.Pending)
	if err != nil {
		return
	}
	type waiting struct {
		name string
		mod  time.Time
	}
	var runs []waiting
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(n, ".json") || !(strings.HasPrefix(n, "run-upgrade-") || strings.HasPrefix(n, "run-rollback-")) {
			continue
		}
		if fi, err := e.Info(); err == nil {
			runs = append(runs, waiting{n, fi.ModTime()})
		}
	}
	if len(runs) <= maxPendingRuns {
		return
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].mod.Before(runs[j].mod) })
	for _, r := range runs[:len(runs)-maxPendingRuns] {
		_ = os.Remove(filepath.Join(a.Pending, r.name))
	}
}

// flush sends what waited, in name order, and stops at the first that fails (the admin is down again). A file that does not decode as a
// record is removed: it can never be sent, and it must not stop the rest.
func (a AdminRecorder) flush(ctx context.Context) {
	ents, err := os.ReadDir(a.Pending)
	if err != nil {
		return
	}
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(a.Pending, n)
		b, err := readSmall(p, opsrec.MaxRecord)
		if err != nil {
			continue
		}
		if _, err := opsrec.Decode(bytes.NewReader(b)); err != nil {
			_ = os.Remove(p)
			continue
		}
		if a.send(ctx, b) != nil {
			return
		}
		_ = os.Remove(p)
	}
}

// RunDetail is the closed detail of a run record: numbers, flags and plain words (opsrec.Decode refuses anything else).
type RunDetail map[string]any

// RecordRun writes an ops_runs row for a finished run. A failure carries a `code` word chosen here from the error: the error's own text
// can quote a path or a program's answer, and an alert and a page read this row (9.1).
func (e *Env) RecordRun(ctx context.Context, kind opsrec.Kind, started time.Time, runErr error, detail RunDetail) error {
	return e.RecordRunID(ctx, uuid.NewString(), kind, started, e.Now().UTC(), runErr, detail)
}

// RecordRunID is RecordRun with the id and the end time given by the caller: `restore full` makes its id in step 1 and records after restore.json has
// finished_at, so a repeat of the record upserts the same ops_runs row (ops_runs_upsert changes only a running row) and the end is the restore's own.
func (e *Env) RecordRunID(ctx context.Context, id string, kind opsrec.Kind, started, end time.Time, runErr error, detail RunDetail) error {
	if e.Rec == nil {
		return nil
	}
	state := opsrec.StateOK
	d := map[string]any{}
	for k, v := range detail {
		d[k] = v
	}
	if runErr != nil {
		state = opsrec.StateFailed
		d["code"] = errCode(runErr)
	}
	release := ""
	if e.Release != nil {
		if r := e.Release(); versionRe.MatchString(r) {
			release = r
		}
	}
	end = end.UTC()
	if end.Before(started) {
		end = started
	}
	// The values of detail pass through JSON so a number is a json.Number to the validator the same way it is on the other side.
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	var clean map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&clean); err != nil {
		return err
	}
	return e.Rec.Record(ctx, opsrec.Record{V: 1, Run: &opsrec.Run{
		ID: id, Kind: kind, State: state, StartedAt: started.UTC().Format(opsrec.TimeLayout), FinishedAt: end.Format(opsrec.TimeLayout),
		Version: release, Detail: clean,
	}})
}

// errCode names a failure by a closed word.
func errCode(err error) string {
	switch {
	case errors.Is(err, ErrNoSpace):
		return "no_space"
	case errors.Is(err, ErrNotInitialised):
		return "not_initialised"
	case errors.Is(err, catalog.ErrOtherSys), errors.Is(err, catalog.ErrOtherSystem):
		return "other_system"
	case errors.Is(err, ErrIdentityOnServer):
		return "identity_on_server"
	case errors.Is(err, ErrSecretsTooBig):
		return "too_big"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timeout"
	}
	return "failed"
}

// ScriptPath is the host-compose script the recorder runs, for the commands that call another verb of it.
func (a AdminRecorder) ScriptPath() string { return a.script() }

// NoteErr sends an audit note to the admin container (`ctrlz-admin audit-note EVENT --key value ...`, 9.3). Only the closed events the
// admin command knows are accepted there; the fields are fingerprints and names, never a secret. The caller decides what a failure means:
// a console act that changes state is written to the chain first (rule console-state-change-is-audited), so unlock-user and the key
// rotations stop when this fails; the minute run keeps its change pending and sends the note again.
func (a AdminRecorder) NoteErr(ctx context.Context, event string, fields map[string]string) error {
	args := []string{a.script(), a.adminVerb(), "audit-note", event}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--"+k, fields[k])
	}
	_, err := a.Run.Run(ctx, "sh", args...)
	return err
}
