package hostcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// Tests of the restore command's own parts: the step-1 preflight of the secrets set, the ops_runs row of a finished restore and the Env that writes
// (p7-admin-ops 9.13 items 17 and 18; C1R-3, C1R-7, C1R-8).

type recCapture struct {
	got   []opsrec.Record
	order *[]string
}

func (c *recCapture) Record(_ context.Context, r opsrec.Record) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if c.order != nil {
		*c.order = append(*c.order, "record")
	}
	c.got = append(c.got, r)
	return nil
}

func finishedState(t *testing.T, ops string, runID string) restore.State {
	t.Helper()
	st := restore.State{RunID: runID, StartedAt: "2026-12-01T10:00:00Z", StoppedAt: "2026-12-01T10:01:00Z", FinishedAt: "2026-12-01T11:00:00Z", Step: 10,
		NewTimeline: 3, Flags: []string{"secrets"}, KeyLines: 1}
	if err := restore.Save(restore.Path(ops), st); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestRestoreFullRecordsOneRestoreRun: a finished restore sends one row of kind restore, state ok, under the run id of restore.json, after one base; a second
// finish sends the same id. A restore.json from before the id existed gets one at the finish and keeps it. Mutation: a random id on success fails the id
// check; sending before the base fails the order check.
func TestRestoreFullRecordsOneRestoreRun(t *testing.T) {
	e, ops := restoreEnv(t)
	var order []string
	rec := &recCapture{order: &order}
	be := &backup.Env{Rec: rec, Now: func() time.Time { return time.Date(2026, 12, 1, 11, 0, 5, 0, time.UTC) },
		BaseAfterRestore: func(context.Context) error { order = append(order, "base"); return nil }}
	cfg := restore.Config{Ops: ops}
	const id = "11111111-2222-4333-8444-555555555555"
	finishedState(t, ops, id)
	var errb bytes.Buffer
	e.Stderr = &errb
	recordRestoreDone(context.Background(), e, cfg, be)
	recordRestoreDone(context.Background(), e, cfg, be)
	if len(rec.got) != 2 || rec.got[0].Run.ID != id || rec.got[1].Run.ID != id || rec.got[0].Run.Kind != opsrec.KindRestore || rec.got[0].Run.State != opsrec.StateOK {
		t.Fatalf("records %+v", rec.got)
	}
	if strings.Join(order, ",") != "base,record,base,record" {
		t.Fatalf("order %v", order)
	}
	// the detail holds closed words and numbers only
	raw, _ := json.Marshal(rec.got[0].Run.Detail)
	for _, bad := range []string{"/", "secrets/", "boom"} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("detail %s holds %q", raw, bad)
		}
	}
	if errb.Len() != 0 {
		t.Fatalf("output %q", errb.String())
	}

	// an old restore.json without an id
	st := finishedState(t, ops, "")
	_ = st
	rec.got = nil
	recordRestoreDone(context.Background(), e, cfg, be)
	saved, err := restore.Load(restore.Path(ops))
	if err != nil || saved.RunID == "" || len(rec.got) != 1 || rec.got[0].Run.ID != saved.RunID {
		t.Fatalf("the id was not made and kept: %+v %v", saved, err)
	}
}

// TestFailedBaseAfterRestoreDoesNotReopenIt: the base fails, the row is still ok with base_after failed, restore.json stays finished, and one line tells the
// operator now (C1R-8). Mutation: failing the row with the base fails the state check.
func TestFailedBaseAfterRestoreDoesNotReopenIt(t *testing.T) {
	e, ops := restoreEnv(t)
	rec := &recCapture{}
	be := &backup.Env{Rec: rec, Now: func() time.Time { return time.Date(2026, 12, 1, 11, 0, 5, 0, time.UTC) },
		BaseAfterRestore: func(context.Context) error { return errors.New("the disk is full: /secret/place") }}
	finishedState(t, ops, "11111111-2222-4333-8444-555555555555")
	var errb bytes.Buffer
	e.Stderr = &errb
	recordRestoreDone(context.Background(), e, restore.Config{Ops: ops}, be)
	if len(rec.got) != 1 || rec.got[0].Run.State != opsrec.StateOK || rec.got[0].Run.Detail["base_after"] != "failed" {
		t.Fatalf("records %+v", rec.got)
	}
	if st, _ := restore.Load(restore.Path(ops)); st.FinishedAt == "" {
		t.Fatal("restore.json was reopened")
	}
	if !strings.Contains(errb.String(), "base after the restore was not taken") || strings.Contains(errb.String(), "secret") {
		t.Fatalf("output %q", errb.String())
	}
}

// TestRestoreFailureIsRecordedWithTheStepUnderAnotherID: a run that ends in an error records failed with the step, under an id that is not the restore's.
func TestRestoreFailureIsRecordedWithTheStepUnderAnotherID(t *testing.T) {
	e, ops := restoreEnv(t)
	rec := &recCapture{}
	be := &backup.Env{Rec: rec, Now: time.Now}
	const id = "11111111-2222-4333-8444-555555555555"
	st := restore.State{RunID: id, StartedAt: "2026-12-01T10:00:00Z", Step: 5}
	if err := restore.Save(restore.Path(ops), st); err != nil {
		t.Fatal(err)
	}
	recordRestoreFailure(context.Background(), e, restore.Config{Ops: ops}, be, time.Now().Add(-time.Minute), errors.New("boom /secret/path"))
	if len(rec.got) != 1 {
		t.Fatalf("records %+v", rec.got)
	}
	r := rec.got[0].Run
	if r.State != opsrec.StateFailed || r.ID == id || r.Detail["step"] != json.Number("6") {
		t.Fatalf("row %+v", r)
	}
}

// TestServerEnvWritesTheServerRepositoryAndLeavesTheReadOneAlone (C1R-3): the Env that --repo gives to the drain, the catalog writer and the base after
// the restore is the server's, and the Env the command reads with is not changed. Mutation: handing the --repo Env on fails both checks.
func TestServerEnvWritesTheServerRepositoryAndLeavesTheReadOneAlone(t *testing.T) {
	be := &backup.Env{Paths: backup.Paths{Repo: "/mnt/usb/repo", Ops: "/ops"}}
	se := serverEnv(be, "/srv/ctrlz/repo")
	if se.Paths.Repo != "/srv/ctrlz/repo" || be.Paths.Repo != "/mnt/usb/repo" || se.Paths.Ops != "/ops" {
		t.Fatalf("server %q read %q", se.Paths.Repo, be.Paths.Repo)
	}
}

// TestMissingSecretStopsALiveRestoreInStep1: a live server whose Compose secret file is missing or empty (but for the two that are empty by design) is refused
// with the names before anything is written, and the flag --secrets goes on to the object. Mutation: moving the check after Start (the caller's order) is
// held by TestRestoreWithoutARepositoryFailsAndRecordsNothing's shape; dropping the refusal fails the first row.
func TestMissingSecretStopsALiveRestoreInStep1(t *testing.T) {
	root := t.TempDir()
	rel := filepath.Join(root, "release")
	sec := filepath.Join(root, "secrets")
	for p, body := range map[string]string{
		filepath.Join(rel, "deploy/compose/docker-compose.yml"): "secrets:\n  pg_super:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/pg_super\n  spool_key_prev:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/spool_key_prev\n  policy_key:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/policy_key\n",
		filepath.Join(sec, "pg_super"):                          "live",
		filepath.Join(sec, "spool_key_prev"):                    "",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rh := &restore.RealHost{Secrets: restore.SecretsConfig{Dir: sec, ReleaseDir: func() string { return rel }}}
	err := secretsPreflight(context.Background(), rh, &restoreFlags{}, nil, nil, filepath.Join(root, "repo"))
	if err == nil || !strings.Contains(err.Error(), "policy_key") || strings.Contains(err.Error(), "spool_key_prev") || !strings.Contains(err.Error(), "--secrets") {
		t.Fatalf("a missing file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sec, "policy_key"), []byte("live"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := secretsPreflight(context.Background(), rh, &restoreFlags{}, nil, nil, filepath.Join(root, "repo")); err != nil {
		t.Fatalf("every file there: %v", err)
	}
	// with --secrets the object is needed; none is in the catalog here, so the refusal is about the object
	err = secretsPreflight(context.Background(), rh, &restoreFlags{secrets: true}, []catalog.Line{{N: 1, Kind: catalog.KindBase}}, nil, filepath.Join(root, "repo"))
	if err == nil || !strings.Contains(err.Error(), "secrets object") {
		t.Fatalf("--secrets with no object: %v", err)
	}
}

// TestFinishRestoreRecordsAFailedRunAndTellsHowToGoOn (R2-5): finishRestore is the one place that ties the run to its record. A run that fails sends one
// failed row of kind restore and prints the way on, with the reminder of --repo when the catalog was read from elsewhere, and exits ExitFailed.
func TestFinishRestoreRecordsAFailedRunAndTellsHowToGoOn(t *testing.T) {
	e, ops := restoreEnv(t)
	var errb, outb bytes.Buffer
	e.Stderr, e.Stdout = &errb, &outb
	rec := &recCapture{}
	be := &backup.Env{Rec: rec, Now: time.Now}
	cfg := restore.Config{Ops: ops, Repo: t.TempDir(), Now: time.Now} // no restore.json: the run ends at once with an error
	code := finishRestore(context.Background(), e, cfg, restore.Plan{}, nil, be, time.Now().Add(-time.Minute), "/mnt/repo")
	if code != ExitFailed {
		t.Fatalf("exit %d", code)
	}
	if len(rec.got) != 1 || rec.got[0].Run.Kind != opsrec.KindRestore || rec.got[0].Run.State != opsrec.StateFailed {
		t.Fatalf("records %+v", rec.got)
	}
	if !strings.Contains(errb.String(), "restore full --resume") || !strings.Contains(errb.String(), "--repo /mnt/repo") || strings.Contains(outb.String(), "finished") {
		t.Fatalf("output %q / %q", errb.String(), outb.String())
	}
}

// TestResumeOfAFinishedRestoreOnlyWritesTheRecord (R3-5): a restore killed between finished_at and its record is resumed. The resume writes one ok row under
// the run id and nothing failed, and exits ok. Mutation: sending a failed record for the "finished already" answer of Run fails the state check.
func TestResumeOfAFinishedRestoreOnlyWritesTheRecord(t *testing.T) {
	e, ops := restoreEnv(t)
	var outb bytes.Buffer
	e.Stdout = &outb
	rec := &recCapture{}
	base := 0
	be := &backup.Env{Rec: rec, Now: func() time.Time { return time.Date(2026, 12, 1, 11, 0, 5, 0, time.UTC) },
		BaseAfterRestore: func(context.Context) error { base++; return nil }}
	const id = "11111111-2222-4333-8444-555555555555"
	finishedState(t, ops, id)
	if code := resumeFinished(context.Background(), e, restore.Config{Ops: ops}, be); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if len(rec.got) != 1 || rec.got[0].Run.ID != id || rec.got[0].Run.State != opsrec.StateOK || base != 1 {
		t.Fatalf("records %+v, bases %d", rec.got, base)
	}
	if !strings.Contains(outb.String(), "finished already") {
		t.Fatalf("output %q", outb.String())
	}
}
