package restore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The scratch recovery is steps 4 to 6 and nothing else: no service is stopped or started, no data is moved, restore.json is not made,
// and the catalog gets no `restore` line, because nothing of the live system changes.
func TestRecoverScratchTouchesNothingOfTheLiveSystem(t *testing.T) {
	r := newRunRig(t)
	p, err := Choose(r.in)
	if err != nil {
		t.Fatal(err)
	}
	linesBefore := lastLine(t, r.repo)
	if err := r.cfg.RecoverScratch(context.Background(), p, r.lines); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.host.calls, ","); got != "config,recover" {
		t.Fatalf("calls: %s", got)
	}
	if b, err := os.ReadFile(filepath.Join(r.host.data, "PG_VERSION")); err != nil || string(b) != "18\n" {
		t.Fatalf("the base was not extracted: %q %v", b, err)
	}
	if _, err := os.Lstat(Path(r.cfg.Ops)); err == nil {
		t.Fatal("a scratch recovery made restore.json")
	}
	if lastLine(t, r.repo) != linesBefore {
		t.Fatal("a scratch recovery changed the catalog")
	}
}

func scratchHost(t *testing.T) (*RealHost, *argRunner) {
	t.Helper()
	root := t.TempDir()
	r := &argRunner{}
	live := &RealHost{Run: r, Script: "/x/host-backup.sh", PGData: filepath.Join(root, "data"), Ops: filepath.Join(root, "ops"), PGUID: -1}
	if err := os.MkdirAll(live.Ops, 0o755); err != nil {
		t.Fatal(err)
	}
	return live, r
}

func TestScratchHostIsABeside(t *testing.T) {
	live, r := scratchHost(t)
	sc := live.ForScratch()
	if sc.PGData != live.PGData+ScratchSuffix || live.PGData == sc.PGData {
		t.Fatalf("scratch dir %q", sc.PGData)
	}
	// Only a scratch host removes its data, and only the scratch one.
	if err := os.MkdirAll(live.PGData, 0o755); err != nil {
		t.Fatal(err)
	}
	if live.ScratchRemoveData() == nil || live.ScratchStart(context.Background()) == nil {
		t.Fatal("the live host was treated as a scratch")
	}
	if _, err := os.Stat(live.PGData); err != nil {
		t.Fatal("the live data directory was touched")
	}
	if err := os.MkdirAll(filepath.Join(sc.PGData, "base"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.do = func(a []string) ([]byte, error) {
		if a[1] == "pg-image" {
			return []byte("postgres:18\n"), nil
		}
		return nil, nil
	}
	if err := sc.ScratchStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := r.calls[len(r.calls)-1]
	if last[1] != "scratch-start" || last[2] != "postgres:18" || last[3] != sc.PGData {
		t.Fatalf("scratch-start: %v", last)
	}
	// ScratchStop does every verb and removes the directory even when one verb fails.
	r.calls = nil
	r.do = func(a []string) ([]byte, error) {
		if a[1] == "scratch-stop" {
			return nil, errors.New("down")
		}
		return nil, nil
	}
	if err := sc.ScratchStop(context.Background()); err == nil {
		t.Fatal("a failed verb was swallowed")
	}
	var verbs []string
	for _, c := range r.calls {
		verbs = append(verbs, c[1])
	}
	if strings.Join(verbs, ",") != "scratch-stop,recover-stop,feed-remove" {
		t.Fatalf("verbs: %v", verbs)
	}
	if _, err := os.Stat(sc.PGData); err == nil {
		t.Fatal("the scratch data directory stayed")
	}
	if _, err := os.Stat(live.PGData); err != nil {
		t.Fatal("the live data directory went with it")
	}
}

func TestScratchDumpAndLoadKeepTheFileShort(t *testing.T) {
	live, r := scratchHost(t)
	sc := live.ForScratch()
	p, err := sc.ScratchDump(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p) != live.Ops || !strings.HasPrefix(filepath.Base(p), "tenant-stage-") || !strings.HasSuffix(p, ".sql") {
		t.Fatalf("the dump path %q", p)
	}
	if c := r.calls[len(r.calls)-1]; c[1] != "scratch-dump" || c[2] != p {
		t.Fatalf("scratch-dump: %v", c)
	}
	// A path outside ops, and a name that is not a stage's, are refused and nothing is run.
	n := len(r.calls)
	for _, bad := range []string{"/etc/passwd", filepath.Join(live.Ops, "restore.json"), filepath.Join(live.Ops, "..", "tenant-stage-x.sql")} {
		if live.LoadFile(context.Background(), bad) == nil {
			t.Errorf("%s was loaded", bad)
		}
	}
	if len(r.calls) != n {
		t.Fatal("a refused file reached the database")
	}
	// The file is streamed to psql and removed, loaded or not.
	for _, fail := range []bool{false, true} {
		f := filepath.Join(live.Ops, "tenant-stage-ab.sql")
		if err := os.WriteFile(f, []byte("SELECT 1;\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var got string
		rr := &stdinRunner{do: func(in io.Reader) error {
			b, _ := io.ReadAll(in)
			got = string(b)
			if fail {
				return errors.New("boom")
			}
			return nil
		}}
		live.Run = rr
		err := live.LoadFile(context.Background(), f)
		if (err != nil) != fail || got != "SELECT 1;\n" || rr.verb != "psql" {
			t.Fatalf("fail=%v: err %v, got %q, verb %q", fail, err, got, rr.verb)
		}
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("fail=%v: the stage file stayed", fail)
		}
	}
}

type stdinRunner struct {
	do   func(io.Reader) error
	verb string
}

func (r *stdinRunner) Run(context.Context, string, ...string) ([]byte, error) { return nil, nil }
func (r *stdinRunner) RunStdin(_ context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	r.verb = args[1]
	return nil, r.do(in)
}

// The database of a rehearsal is a beside of its own and its verbs carry the container name, so a rehearsal and a tenant restore started by
// hand never share a directory or a container; the tenant scratch's verbs carry no name (the script's default).
func TestRehearsalHostHasItsOwnDirectoryAndContainer(t *testing.T) {
	live, r := scratchHost(t)
	rh := live.ForRehearsal()
	if rh.PGData != live.PGData+RehearsalSuffix || rh.Container != RehearsalContainer || rh.PGData == live.ForScratch().PGData {
		t.Fatalf("%q %q", rh.PGData, rh.Container)
	}
	if err := os.MkdirAll(rh.PGData, 0o755); err != nil {
		t.Fatal(err)
	}
	r.do = func(a []string) ([]byte, error) {
		if a[1] == "pg-image" {
			return []byte("postgres:18\n"), nil
		}
		return nil, nil
	}
	if err := rh.ScratchStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := r.calls[len(r.calls)-1]
	if len(last) != 5 || last[1] != "scratch-start" || last[4] != RehearsalContainer {
		t.Fatalf("scratch-start of a rehearsal: %v", last)
	}
	r.calls = nil
	if err := rh.ScratchStop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.calls[0][1] != "scratch-stop" || r.calls[0][len(r.calls[0])-1] != RehearsalContainer {
		t.Fatalf("scratch-stop of a rehearsal: %v", r.calls[0])
	}
	if last := r.calls[1]; last[1] != "recover-stop" || len(last) != 2 {
		t.Fatalf("recover-stop carries a name: %v", last)
	}
	if err := live.ScratchRemoveData(); err == nil {
		t.Fatal("the live host removes its data")
	}
}
