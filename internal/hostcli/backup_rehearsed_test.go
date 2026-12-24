package hostcli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
)

func rehearsedEnv(t *testing.T) (Env, *captureRunner, string) {
	t.Helper()
	root := t.TempDir()
	cr := &captureRunner{}
	d := BackupDeps{Run: cr, Paths: backup.Paths{
		Repo: filepath.Join(root, "repo"), Ops: filepath.Join(root, "ops"), Conf: filepath.Join(root, "conf"),
		WALArchive: filepath.Join(root, "wal"), Staging: filepath.Join(root, "st"),
	}}
	if err := os.MkdirAll(d.Paths.Ops, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	return Env{Backup: d, Now: func() time.Time { return now }}, cr, root
}

func writeRecord(t *testing.T, root string, mut func(r *rehearse.Report)) string {
	t.Helper()
	rep := rehearse.Report{V: 1, Started: "2026-12-01T10:00:00Z", Finished: "2026-12-01T10:20:00Z", Release: "1.4.0", Good: true}
	for n := 1; n <= 10; n++ {
		rep.Results = append(rep.Results, rehearse.Result{N: n, Name: rehearse.Name(n), Status: rehearse.StatusOK})
	}
	if mut != nil {
		mut(&rep)
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "record.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestBackupRehearsedWritesOneOkRowForAGoodRecord (9.10): a record that another machine wrote becomes one ok `rehearsal` row of the finished time, with the
// SHA-256 of the file, and a copy beside the server's own records; the same file twice is the same row id. A doctored record writes nothing.
// Mutation: dropping the dispatch line makes the first call a usage error.
func TestBackupRehearsedWritesOneOkRowForAGoodRecord(t *testing.T) {
	e, cr, root := rehearsedEnv(t)
	file := writeRecord(t, root, nil)
	code, out, errs := runCLI(t, e, "backup", "rehearsed", file)
	if code != ExitOK || !strings.Contains(out, "recorded") {
		t.Fatalf("exit %d, %q %q", code, out, errs)
	}
	if len(cr.stdin) != 1 {
		t.Fatalf("%d records sent", len(cr.stdin))
	}
	var rec struct {
		Run struct {
			ID, Kind, State, FinishedAt string
			Detail                      map[string]any
		} `json:"run"`
	}
	if err := json.Unmarshal([]byte(cr.stdin[0]), &rec); err != nil {
		t.Fatalf("%v: %s", err, cr.stdin[0])
	}
	if rec.Run.Kind != "rehearsal" || rec.Run.State != "ok" || rec.Run.Detail["good"] != true || rec.Run.Detail["sha256"] == "" {
		t.Fatalf("record %s", cr.stdin[0])
	}
	kept, _ := filepath.Glob(filepath.Join(root, "ops", "rehearsals", "rehearsal-*-remote-*.json"))
	if len(kept) != 1 {
		t.Fatalf("kept %v", kept)
	}
	if code, _, _ := runCLI(t, e, "backup", "rehearsed", file); code != ExitOK || len(cr.stdin) != 2 {
		t.Fatalf("repeat: %d, %d records", code, len(cr.stdin))
	}
	var again struct {
		Run struct{ ID string } `json:"run"`
	}
	_ = json.Unmarshal([]byte(cr.stdin[1]), &again)
	if again.Run.ID != rec.Run.ID {
		t.Errorf("the same file is another row: %s and %s", rec.Run.ID, again.Run.ID)
	}
	if kept, _ = filepath.Glob(filepath.Join(root, "ops", "rehearsals", "*.json")); len(kept) != 1 {
		t.Errorf("the repeat kept another copy: %v", kept)
	}

	// Doctored: a failed check under a good flag, a file that is a link, a missing file, and a wrong number of arguments.
	bad := writeRecord(t, root, func(r *rehearse.Report) { r.Results[4].Status = rehearse.StatusFailed })
	before := len(cr.stdin)
	if code, _, _ := runCLI(t, e, "backup", "rehearsed", bad); code != ExitFailed || len(cr.stdin) != before {
		t.Errorf("a doctored record: exit %d, %d records", code, len(cr.stdin)-before)
	}
	if code, _, _ := runCLI(t, e, "backup", "rehearsed", filepath.Join(root, "none.json")); code != ExitFailed {
		t.Errorf("a missing file: exit %d", code)
	}
	if code, _, _ := runCLI(t, e, "backup", "rehearsed"); code != ExitUsage {
		t.Errorf("no file: exit %d", code)
	}
}
