package restore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

type mu struct{ m sync.Mutex }

func (l *mu) Lock(context.Context) (func(), error) { l.m.Lock(); return l.m.Unlock, nil }

// fakeHost records what a restore does to it and can fail one step.
type fakeHost struct {
	t    *testing.T
	data string
	// ops is the ops directory of the run: the work directory is below it, as on the real host (WorkDir of host.go). It was beside the data directory,
	// which is inside the volume of the database, so a test that planted a link there watched this fake's own work directory being made through it.
	ops      string
	feed     string
	calls    []string
	failAt   string
	needed   string // the segment recovery asks for
	gotWAL   string
	promoted time.Time
	// killAfterMove panics once the data is moved, the way a SIGKILL ends the process before restore.json is written again.
	killAfterMove bool
	// killAt panics right after the named call has done its work, for every step (13.2 X6).
	killAt string
	// moved is true once the data directory is gone from its place. movedOnFail makes a failing move do its rename first, the way a
	// move that fails in its last sync has.
	moved, movedOnFail bool
}

func (h *fakeHost) rec(s string) error {
	h.calls = append(h.calls, s)
	if h.killAt == s {
		panic("killed after " + s)
	}
	if h.failAt == s {
		return errors.New("boom " + s)
	}
	return nil
}
func (h *fakeHost) StopServices(context.Context) error { return h.rec("stop") }
func (h *fakeHost) DrainWAL(context.Context) error     { return h.rec("drain") }
func (h *fakeHost) InstallConfig(_ context.Context, dir string) error {
	if dir != h.data {
		h.t.Errorf("the release's config went to %s, not the data directory", dir)
	}
	return h.rec("config")
}
func (h *fakeHost) PlanMoveAside(context.Context) (string, error) {
	if h.moved {
		return "", nil
	}
	return "/var/lib/pre-restore-1", nil
}
func (h *fakeHost) MoveAsideData(_ context.Context, name string) error {
	if name != "/var/lib/pre-restore-1" {
		h.t.Errorf("the data was moved to %q, not the planned name", name)
	}
	err := h.rec("move")
	if err == nil || h.movedOnFail {
		h.moved = true
	}
	if err == nil && h.killAfterMove {
		panic("killed after the move")
	}
	return err
}
func (h *fakeHost) StartServices(context.Context) error { return h.rec("start") }
func (h *fakeHost) DataDir() string                     { return h.data }
func (h *fakeHost) WorkDir() string                     { return WorkDir(h.ops) }
func (h *fakeHost) FeedDir() string                     { return h.feed }
func (h *fakeHost) Recover(ctx context.Context, rec Recovery, pump func(context.Context) error) (Promotion, error) {
	if err := h.rec("recover"); err != nil {
		return Promotion{}, err
	}
	conf, _ := os.ReadFile(filepath.Join(h.data, "postgresql.auto.conf"))
	if !strings.Contains(string(conf), "recovery_target_timeline = '1'") || !strings.Contains(string(conf), DefaultFetchPath) {
		h.t.Errorf("recovery settings: %s", conf)
	}
	if _, err := os.Lstat(filepath.Join(h.data, "recovery.signal")); err != nil {
		h.t.Error("no recovery.signal")
	}
	// The container asks; the host's pump answers.
	os.WriteFile(filepath.Join(h.feed, "req", h.needed), nil, 0o600)
	if err := pump(ctx); err != nil {
		return Promotion{}, err
	}
	b, _ := os.ReadFile(filepath.Join(h.feed, "out", h.needed))
	h.gotWAL = string(b)
	return Promotion{At: h.promoted, Timeline: 2, ForkLSN: "0/5000000"}, nil
}
func (h *fakeHost) Verify(context.Context, catalog.Line) error { return h.rec("verify") }
func (h *fakeHost) ReplayFacts(context.Context, State) (Heads, error) {
	return Heads{HeadID: 70, CutHeadID: 90, CutHeadHash: strings.Repeat("c", 64)}, h.rec("facts")
}
func (h *fakeHost) RestoreOthers(context.Context, State) error { return h.rec("others") }

type runRig struct {
	cfg   Config
	host  *fakeHost
	lines []catalog.Line
	in    Inputs
	repo  string
	now   time.Time
}

func newRunRig(t *testing.T) *runRig {
	t.Helper()
	r := &runRig{repo: t.TempDir(), now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	ops := t.TempDir()
	id, _ := age.GenerateHybridIdentity()
	rc, _ := seal.ParseRecipients([]byte(id.Recipient().String() + "\n"))
	signer, err := catalog.GenerateKey(rngReader{})
	if err != nil {
		t.Fatal(err)
	}
	w := &catalog.Writer{Dir: r.repo, Signer: signer, Lock: &mu{}, Now: func() time.Time { return r.now }}
	r.host = &fakeHost{t: t, data: filepath.Join(t.TempDir(), "data"), ops: ops, feed: t.TempDir(), promoted: r.now.Add(-time.Minute)}
	r.cfg = Config{Repo: r.repo, Ops: ops, Host: r.host, Identities: []age.Identity{id}, Writer: w, Now: func() time.Time { return r.now }, PGUID: -1}

	base := outer(t, []ent{{name: "PG_VERSION", body: "18\n"}}, []ent{{name: segName(1, 3), body: "w"}})
	var plain bytes.Buffer
	plain.ReadFrom(base)
	put := func(rel string, body []byte) seal.Result {
		p := filepath.Join(r.repo, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o750)
		f, _ := os.Create(p)
		defer f.Close()
		res, err := seal.Seal(f, bytes.NewReader(body), rc)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	bres := put("base/base-20261201T100000Z-1.zst.age", plain.Bytes())
	l1, err := w.Append(context.Background(), catalog.Line{Kind: catalog.KindBase, Name: "base-20261201T100000Z-1.zst.age", Size: bres.CipherSize, SHA256: bres.CipherSHA256,
		SysID: "7512345678901234567", Rcpt: rc.Hash, Timeline: 1, StartLSN: "0/3000028", EndLSN: "0/3000100",
		StartTime: ts(-2 * time.Second), EndTime: ts(0), PGVersion: "18.7", Migration: 138, Release: "1.0.0",
		Counts: &catalog.Counts{AdminUsers: 1, Plans: 1, Tenants: 1, Users: 1, AuditLog: 1}})
	if err != nil {
		t.Fatal(err)
	}
	wname := segName(1, 3) + ".zst.age"
	wres := put("wal/00000001/"+wname, []byte("wal-three"))
	r.now = r.now.Add(time.Minute)
	l2, err := w.Append(context.Background(), catalog.Line{Kind: catalog.KindWAL, Name: wname, Size: wres.CipherSize, SHA256: wres.CipherSHA256,
		SysID: "7512345678901234567", Rcpt: rc.Hash, Timeline: 1, Plain: wres.PlainSHA256})
	if err != nil {
		t.Fatal(err)
	}
	r.lines = []catalog.Line{l1, l2}
	r.host.needed = segName(1, 3)
	r.in = Inputs{Lines: r.lines, Exists: all}
	return r
}

// addSegment gives the rig one more WAL segment of timeline 1: an object and its line, which step 1 reads and hashes.
func (r *runRig) addSegment(t *testing.T, seg uint64) {
	t.Helper()
	name := segName(1, seg) + ".zst.age"
	body := []byte("wal segment after the base")
	p := filepath.Join(r.repo, "wal", "00000001", name)
	if err := os.WriteFile(p, body, 0o640); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	l := r.lines[len(r.lines)-1]
	l.N, l.Name, l.Size, l.SHA256 = l.N+1, name, int64(len(body)), hex.EncodeToString(sum[:])
	r.lines = append(r.lines, l)
	r.in.Lines = r.lines
}

type rngReader struct{}

func (rngReader) Read(p []byte) (int, error) { return randRead(p) }

func (r *runRig) open(t *testing.T) bool {
	t.Helper()
	open, err := hostlock.RestoreOpen(Path(r.cfg.Ops))
	if err != nil {
		t.Fatal(err)
	}
	return open
}

// The whole restore in order, over the fakes: the base is extracted from a sealed object, recovery settings are written, the feeder
// answers the request, the restore line lands in the catalog, and only then is restore.json closed with a time hostlock accepts.
func TestRunFullRestore(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.open(t) {
		t.Fatal("a started restore is not open")
	}
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.host.calls, ","); got != "stop,drain,move,config,recover,verify,facts,others,start" {
		t.Fatalf("order: %s", got)
	}
	if r.host.gotWAL != "wal-three" {
		t.Fatalf("recovery was fed %q", r.host.gotWAL)
	}
	if b, err := os.ReadFile(filepath.Join(r.host.data, "PG_VERSION")); err != nil || string(b) != "18\n" {
		t.Fatalf("data dir: %q %v", b, err)
	}
	if r.open(t) {
		t.Fatal("a finished restore is still open")
	}
	st, _ := Load(Path(r.cfg.Ops))
	if st.Step != 10 || st.FinishedAt == "" || st.PreRestore != "/var/lib/pre-restore-1" || st.ForkLSN != "0/5000000" {
		t.Fatalf("state: %+v", st)
	}
	last := lastLine(t, r.repo)
	if last.Kind != catalog.KindRestore || last.Restore.Timeline != 2 || last.Restore.Parent != 1 || last.Restore.ForkLSN != "0/5000000" || last.Restore.Flags[0] != "no-replay" {
		t.Fatalf("restore line: %+v", last)
	}
	if last.Restore.HeadID != 70 || last.Restore.CutHeadID != 90 || last.Restore.CutHeadHash != strings.Repeat("c", 64) {
		t.Fatalf("the audit values of the restore line: %+v", last.Restore)
	}
}

func lastLine(t *testing.T, dir string) catalog.Line {
	t.Helper()
	names, _ := catalog.ListFiles(dir)
	b, _ := os.ReadFile(filepath.Join(dir, names[len(names)-1]))
	rows := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	l, err := catalog.ParseLine(rows[len(rows)-1])
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// A step that fails leaves the restore open at the step before it, and the next run goes on from there without repeating the steps
// that finished (stopping services and moving the data twice would move the restored directory aside).
func TestRunResumesAfterAFailedStep(t *testing.T) {
	for _, failAt := range []string{"stop", "drain", "move", "config", "recover", "verify", "facts", "others", "start"} {
		t.Run(failAt, func(t *testing.T) {
			r := newRunRig(t)
			ctx := context.Background()
			p, err := r.cfg.Start(ctx, r.in, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.host.failAt = failAt
			if err := r.cfg.Run(ctx, p, r.lines); err == nil {
				t.Fatal("the failure was swallowed")
			}
			if !r.open(t) {
				t.Fatal("a failed restore is closed")
			}
			r.host.failAt = ""
			r.host.calls = nil
			if err := r.cfg.Run(ctx, p, r.lines); err != nil {
				t.Fatal(err)
			}
			// Step 2 runs again whenever step 3 has not finished: a service started in between must be stopped, and what it wrote counts
			// (P7A5-r2-3).
			if redo := failAt == "stop" || failAt == "drain" || failAt == "move"; redo != (len(r.host.calls) > 0 && r.host.calls[0] == "stop") {
				t.Fatalf("step 2 on the resume after a failure at %s: %v", failAt, r.host.calls)
			}
			for _, c := range r.host.calls {
				if c == "stop" && failAt != "stop" && failAt != "drain" && failAt != "move" || c == "move" && failAt != "stop" && failAt != "drain" && failAt != "move" {
					t.Fatalf("a finished step ran again: %v", r.host.calls)
				}
			}
			if r.open(t) {
				t.Fatal("still open after the resume")
			}
		})
	}
}

func TestStartAndAbort(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	if _, err := r.cfg.Start(ctx, r.in, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.cfg.Start(ctx, r.in, nil); err == nil {
		t.Fatal("a second restore was started over the first")
	}
	if err := r.cfg.Abort(ctx); err != nil || r.open(t) {
		t.Fatalf("abort at step 1: %v", err)
	}
	// A refusal of step 1 records nothing, so the system stays as it is.
	r.in.To = t0.Add(-time.Hour)
	if _, err := r.cfg.Start(ctx, r.in, nil); err == nil {
		t.Fatal("a target before every base was accepted")
	}
	if _, err := os.Lstat(Path(r.cfg.Ops)); err == nil {
		t.Fatal("a refused start left restore.json")
	}
	// Step 2 has stopped the services and step 3 failed in the drain, before anything moved: abort works and starts the services again
	// (9.6 step 2, P7A5-r4-1).
	r.in.To = time.Time{}
	p, _ := r.cfg.Start(ctx, r.in, nil)
	r.host.failAt = "drain"
	_ = r.cfg.Run(ctx, p, r.lines)
	r.host.failAt, r.host.calls = "", nil
	if err := r.cfg.Abort(ctx); err != nil || r.open(t) {
		t.Fatalf("abort after step 2: %v", err)
	}
	if got := strings.Join(r.host.calls, ","); got != "start" {
		t.Fatalf("abort did not start the services: %q", got)
	}
	// A failed start leaves the record removed and says so.
	p, _ = r.cfg.Start(ctx, r.in, nil)
	r.host.failAt = "start"
	if err := r.cfg.Abort(ctx); err == nil || r.open(t) {
		t.Fatalf("abort with a service that does not start: %v", err)
	}
	r.host.failAt = ""
	// A move that failed before it moved anything leaves the data in place and step 3 undone: abort works, and the saved name is gone
	// (P7A5-r5-1). It keeps working however often the move fails.
	p, _ = r.cfg.Start(ctx, r.in, nil)
	r.host.failAt = "move"
	_ = r.cfg.Run(ctx, p, r.lines)
	if st, _ := Load(Path(r.cfg.Ops)); st.PreRestore != "" {
		t.Fatalf("a move that moved nothing left the name %q", st.PreRestore)
	}
	_ = r.cfg.Run(ctx, p, r.lines)
	if err := r.cfg.Abort(ctx); err != nil || r.open(t) {
		t.Fatalf("abort after a move that moved nothing: %v", err)
	}
	// Once the data is moved aside, even by a move that then failed, an abort is refused: only finishing closes it.
	r.host.failAt, r.host.movedOnFail = "move", true
	p, _ = r.cfg.Start(ctx, r.in, nil)
	_ = r.cfg.Run(ctx, p, r.lines)
	if err := r.cfg.Abort(ctx); err == nil || !r.open(t) {
		t.Fatalf("abort after the data was moved: %v", err)
	}
	if st, _ := Load(Path(r.cfg.Ops)); st.PreRestore != "/var/lib/pre-restore-1" {
		t.Fatalf("the name of the moved data was dropped: %+v", st)
	}
}

// A kill between the move and the save of step 3 used to lose the name of the old data directory, which `restore cleanup` needs. The
// name is saved before the move, so the resumed run keeps it, abort is refused, and the host is asked to move to the same name again
// (P7A5-r4-2).
func TestKillAfterTheMoveKeepsTheName(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, _ := r.cfg.Start(ctx, r.in, nil)
	r.host.killAfterMove = true
	func() {
		defer func() { _ = recover() }()
		_ = r.cfg.Run(ctx, p, r.lines)
		t.Error("the run was not killed")
	}()
	st, err := Load(Path(r.cfg.Ops))
	if err != nil || st.Step != 2 || st.PreRestore != "/var/lib/pre-restore-1" {
		t.Fatalf("state after the kill: %+v %v", st, err)
	}
	if err := r.cfg.Abort(ctx); err == nil {
		t.Fatal("abort after the data was moved")
	}
	r.host.killAfterMove = false
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if st, _ := Load(Path(r.cfg.Ops)); st.PreRestore != "/var/lib/pre-restore-1" || st.FinishedAt == "" {
		t.Fatalf("state after the resume: %+v", st)
	}
}

// A name saved by an earlier run stays when the resumed move fails and a data directory is present again (a fresh initdb after a service
// restart): that directory says nothing about where the old data went, so the name is kept and abort stays refused (P7A5-r1-2).
func TestResumedMoveFailureKeepsTheSavedName(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, _ := r.cfg.Start(ctx, r.in, nil)
	st, err := Load(Path(r.cfg.Ops))
	if err != nil {
		t.Fatal(err)
	}
	// The first run saved the name, moved the data and was killed before it saved step 3. The host has a data directory again
	// (moved is false), and the move to the saved name now fails.
	st.Step, st.PreRestore = 2, "/var/lib/pre-restore-1"
	if err := Save(Path(r.cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	r.host.failAt = "move"
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("the failed move was not reported")
	}
	if st, _ := Load(Path(r.cfg.Ops)); st.PreRestore != "/var/lib/pre-restore-1" {
		t.Fatalf("the saved name was dropped: %+v", st)
	}
	if err := r.cfg.Abort(ctx); err == nil || !r.open(t) {
		t.Fatalf("abort while the old data may sit under the saved name: %v", err)
	}
}

// The base of the plan is checked against its line before a byte is extracted, and a failed check leaves no data directory behind.
func TestRunRefusesAlteredBase(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, _ := r.cfg.Start(ctx, r.in, nil)
	path := filepath.Join(r.repo, "base", "base-20261201T100000Z-1.zst.age")
	b, _ := os.ReadFile(path)
	b[len(b)-3] ^= 1
	os.WriteFile(path, b, 0o640)
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("an altered base was restored")
	}
	if _, err := os.Lstat(filepath.Join(r.host.data, "PG_VERSION")); err == nil {
		t.Fatal("an altered base was extracted")
	}
	if !r.open(t) {
		t.Fatal("closed after a failure")
	}
}

// restore.json is what hostlock reads: an RFC 3339 finished_at closes it and nothing else does.
func TestStateFileAgreesWithHostlock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "restore.json")
	for _, c := range []struct {
		fin  string
		open bool
	}{{"", true}, {"2026-12-01T12:00:00Z", false}} {
		if err := Save(p, State{Step: 3, FinishedAt: c.fin}); err != nil {
			t.Fatal(err)
		}
		if open, err := hostlock.RestoreOpen(p); err != nil || open != c.open {
			t.Fatalf("finished_at %q: open=%v err=%v", c.fin, open, err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none")); !errors.Is(err, ErrNoRestore) {
		t.Fatal(err)
	}
}

// Step 1 checks every object, not the lines alone, before anything stops (P7A5-r1-6): a WAL object that retention removed or that is
// damaged, a damaged base, and a history file that is missing all end the start with the services untouched and nothing recorded.
func TestStartChecksTheObjectsBeforeAnythingStops(t *testing.T) {
	wal := func(r *runRig) string { return filepath.Join(r.repo, "wal", "00000001", segName(1, 3)+".zst.age") }
	base := func(r *runRig) string { return filepath.Join(r.repo, "base", "base-20261201T100000Z-1.zst.age") }
	cases := map[string]func(r *runRig){
		"a WAL object that is gone": func(r *runRig) { os.Remove(wal(r)) },
		"a WAL object that differs": func(r *runRig) {
			b, _ := os.ReadFile(wal(r))
			b[len(b)-3] ^= 1
			os.WriteFile(wal(r), b, 0o640)
		},
		"a base that differs": func(r *runRig) {
			b, _ := os.ReadFile(base(r))
			b[len(b)-3] ^= 1
			os.WriteFile(base(r), b, 0o640)
		},
		"a base that is cut": func(r *runRig) {
			b, _ := os.ReadFile(base(r))
			os.WriteFile(base(r), b[:len(b)-2], 0o640)
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRunRig(t)
			damage(r)
			if _, err := r.cfg.Start(context.Background(), r.in, nil); !errors.Is(err, ErrObject) {
				t.Fatalf("start: %v", err)
			}
			if _, err := os.Lstat(Path(r.cfg.Ops)); err == nil {
				t.Fatal("a refused start left restore.json")
			}
			if len(r.host.calls) != 0 {
				t.Fatalf("the host was touched: %v", r.host.calls)
			}
		})
	}
}

// A step 10 that is repeated (the services failed to start) does not write a second restore line (P7A5-r1-10).
func TestFinishWritesTheRestoreLineOnce(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.host.failAt = "start"
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("the failure was swallowed")
	}
	r.host.failAt = ""
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	files, _ := catalog.ReadFiles(r.repo)
	if n := bytes.Count(bytes.Join(files, nil), []byte(`"kind":"restore"`)); n != 1 {
		t.Fatalf("restore lines: %d", n)
	}
}

// Step 5 writes postgresql.auto.conf and recovery.signal as root, after the extracted tree was given to the postgres user. The tree is
// given again after step 5, or the container would skip the unreadable settings and stop at step 6 for good (P7A5-r2-7). PGUID is
// not negative here, and the chown is recorded, since the test is not root.
func TestRunGivesTheRecoverySettingsToThePostgresUser(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	chowned := map[string]int{}
	r.cfg.PGUID = 999
	r.cfg.Chown = func(path string, uid, gid int) error {
		if uid != 999 || gid != 999 {
			t.Errorf("chown %s to %d:%d", path, uid, gid)
		}
		chowned[filepath.ToSlash(path)] = uid
		return nil
	}
	p, err := r.cfg.Start(ctx, r.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.host.failAt = "recover"
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("the failure was swallowed")
	}
	data := filepath.ToSlash(r.host.data)
	for _, f := range []string{"/PG_VERSION", "/postgresql.auto.conf", "/recovery.signal"} {
		if _, ok := chowned[data+f]; !ok {
			t.Errorf("%s was not given to the postgres user", f)
		}
	}
	if _, ok := chowned[filepath.ToSlash(filepath.Join(r.host.feed, "req"))]; !ok {
		t.Error("req/ was not given to the container")
	}
	if _, ok := chowned[filepath.ToSlash(filepath.Join(r.host.feed, "out"))]; ok {
		t.Error("out/ was given to the container: it could plant a link for the root feeder")
	}
}

// pinHost is a fakeHost that pins facts in step 2 and wants to hear, on a repeat, what the first run decided.
type pinHost struct {
	*fakeHost
	path, sum        string
	gotPath, gotSum  string
	gotNone, gotDown bool
	resumeCalls      int
}

func (h *pinHost) PinnedFacts() (string, string) { return h.path, h.sum }
func (h *pinHost) ResumeFacts(p, s string, none, down bool) {
	h.resumeCalls++
	h.gotPath, h.gotSum, h.gotNone, h.gotDown = p, s, none, down
}

// C1-r1-1: step 3 saves that postgres was told to stop before it does it, and a repeated step 2 is told the pinned file, its hash and that fact.
func TestARepeatedStepTwoIsToldWhatTheFirstOneDecided(t *testing.T) {
	r := newRunRig(t)
	ph := &pinHost{fakeHost: r.host, path: "/ops/facts-1.jsonl", sum: "abc"}
	r.cfg.Host = ph
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.host.failAt = "drain"
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("the failure was swallowed")
	}
	st, err := Load(Path(r.cfg.Ops))
	if err != nil {
		t.Fatal(err)
	}
	if st.Step != 2 || st.FactsFile != ph.path || !st.DBStopped || st.FactsNone {
		t.Fatalf("state after a failed drain: %+v", st)
	}
	r.host.failAt = ""
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if ph.resumeCalls != 2 || ph.gotPath != ph.path || ph.gotSum != "abc" || ph.gotNone || !ph.gotDown {
		t.Fatalf("the repeat was told %q %q none=%v down=%v after %d calls", ph.gotPath, ph.gotSum, ph.gotNone, ph.gotDown, ph.resumeCalls)
	}
}

// The lines Run is given were read before the drain of step 3. A segment the drain archived must still be fed: answered `.none` it would
// end a recovery to the end of the WAL before it, and nothing would say so.
func TestRunFeedsTheSegmentsThatTheDrainArchived(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	rc, err := seal.ParseRecipients([]byte(r.cfg.Identities[0].(*age.HybridIdentity).Recipient().String() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	name := segName(1, 4) + ".zst.age"
	var object bytes.Buffer
	res, err := seal.Seal(&object, strings.NewReader("wal-four"), rc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.repo, "wal", "00000001", name), object.Bytes(), 0o640); err != nil {
		t.Fatal(err)
	}
	drained := r.lines[len(r.lines)-1]
	drained.N, drained.Name, drained.Size, drained.SHA256, drained.Plain = drained.N+1, name, res.CipherSize, res.CipherSHA256, res.PlainSHA256
	now := append(append([]catalog.Line(nil), r.lines...), drained)
	r.cfg.Reread = func(context.Context) ([]catalog.Line, error) { return now, nil }
	r.host.needed = segName(1, 4)
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if r.host.gotWAL != "wal-four" {
		t.Fatalf("recovery was fed %q", r.host.gotWAL)
	}
}
