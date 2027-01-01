package hostcli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// scheduleRun is the programs a backup run starts: it keeps each command line and the records sent to the admin container, and
// answers the one query a `wal` run cannot do without.
type scheduleRun struct {
	calls, records []string
	systemctlFails bool
}

func (r *scheduleRun) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

func (r *scheduleRun) RunStdin(_ context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, line)
	var stdin string
	if in != nil {
		b, _ := io.ReadAll(in)
		stdin = string(b)
	}
	switch {
	case strings.HasSuffix(line, "ops-record"):
		r.records = append(r.records, stdin)
		return nil, nil
	case name == "systemctl":
		if r.systemctlFails {
			return nil, errors.New("refused")
		}
		return nil, nil
	case strings.HasSuffix(line, " psql") && strings.Contains(stdin, "system_identifier"):
		return []byte("7000000000000000001\n"), nil
	}
	return nil, errors.New("not in this test")
}

func (r *scheduleRun) ran(part string) int {
	n := 0
	for _, c := range r.calls {
		if strings.Contains(c, part) {
			n++
		}
	}
	return n
}

type scheduleRig struct {
	env Env
	run *scheduleRun
	p   backup.Paths
	now time.Time
}

func newScheduleRig(t *testing.T) *scheduleRig {
	t.Helper()
	root := t.TempDir()
	r := &scheduleRig{run: &scheduleRun{}, now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), p: backup.Paths{
		Repo: filepath.Join(root, "repo"), Ops: filepath.Join(root, "ops"), Conf: filepath.Join(root, "conf"),
		WALArchive: filepath.Join(root, "wal"), Staging: filepath.Join(root, "st"),
	}}
	for _, d := range []string{r.p.WALArchive, r.p.Staging} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.env = Env{
		Backup: BackupDeps{Run: r.run, Paths: r.p}, Now: func() time.Time { return r.now },
		LockPath: filepath.Join(root, "lock"), RestorePath: filepath.Join(root, "restore.json"),
		LockWait: 50 * time.Millisecond, TimerLockWait: 20 * time.Second,
		Facts: func() hostcheck.Facts {
			return hostcheck.Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
		},
	}
	return r
}

// init is `backup init` without the CLI's lock and account.
func (r *scheduleRig) init(t *testing.T) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := backup.Keygen(dir, nil); err != nil {
		t.Fatal(err)
	}
	recipients, err := os.ReadFile(filepath.Join(dir, "recipients.txt"))
	if err != nil {
		t.Fatal(err)
	}
	be := &backup.Env{Paths: r.p, Now: r.env.Now, Lock: catalog.FileLock{Path: filepath.Join(r.p.Ops, "catalog.lock")}}
	if _, err := be.Init(context.Background(), recipients, -1); err != nil {
		t.Fatal(err)
	}
}

// unitArgs is the arguments of the ExecStart line of the backup unit of run.
func unitArgs(t *testing.T, run string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "host", "units", "ctrlz-backup-"+run+".service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(l, "ExecStart=/usr/local/sbin/ctrlz "); ok {
			return strings.Fields(rest)
		}
	}
	t.Fatalf("the unit of %s has no ExecStart of the tool", run)
	return nil
}

// The four timers run from the install on. On a panel with no `backup init` each unit's command succeeds, says nothing, makes no
// repository and records the status row only, which is what raises backup_no_recipient.
//
// Mutation: a unit passing an argument the tool does not take, a base or nightly run that records a failed run or fails (a failed
// unit every night on a new panel), the minute run printing "not initialised", or taking the catalog lock before its directory is
// there.
func TestEveryBackupUnitIsQuietBeforeInit(t *testing.T) {
	for _, run := range []string{"wal", "base", "clickhouse", "nightly"} {
		r := newScheduleRig(t)
		code, out, errs := runCLI(t, r.env, unitArgs(t, run)...)
		if code != ExitOK || out != "" || errs != "" {
			t.Errorf("%s: exit %d, out %q, err %q", run, code, out, errs)
		}
		if len(r.run.records) != 1 || !strings.Contains(r.run.records[0], `"initialised":false`) || strings.Contains(r.run.records[0], `"run":`) {
			t.Errorf("%s: records %q", run, r.run.records)
		}
		if len(r.run.calls) != 1 {
			t.Errorf("%s: started %q", run, r.run.calls)
		}
		for _, p := range []string{r.p.Repo, r.p.Conf, filepath.Join(r.p.WALArchive, ".on")} {
			if _, err := os.Lstat(p); err == nil {
				t.Errorf("%s: made %s", run, filepath.Base(p))
			}
		}
	}
}

// A command someone typed is told that it did nothing.
func TestTypedBaseBeforeInitSaysNothingWasBackedUp(t *testing.T) {
	r := newScheduleRig(t)
	code, _, errs := runCLI(t, r.env, "backup", "run", "base")
	if code != ExitFailed || !strings.Contains(errs, "nothing was backed up") {
		t.Fatalf("exit %d, %q", code, errs)
	}
}

// The first minute run after `backup init` needs a base. Under the timer it starts the base unit and ends, so that the next minute's
// run is not held back for as long as the base takes; when systemd refuses, the base is taken in place.
//
// Mutation: running the base inside the timer's wal run, or giving it up when the start is refused.
func TestTimerWALRunStartsTheBaseUnit(t *testing.T) {
	for _, refused := range []bool{false, true} {
		r := newScheduleRig(t)
		r.init(t)
		r.run.systemctlFails = refused
		code, _, errs := runCLI(t, r.env, unitArgs(t, "wal")...)
		if r.run.ran("systemctl start --no-block ctrlz-backup-base.service") != 1 {
			t.Fatalf("refused %v: the base unit was not asked for: %q", refused, r.run.calls)
		}
		inPlace := strings.Contains(errs, "backup run base:")
		if inPlace != refused {
			t.Errorf("refused %v: a base in place %v (exit %d, %q)", refused, inPlace, code, errs)
		}
		if !refused && code != ExitOK {
			t.Errorf("exit %d: %q", code, errs)
		}
	}
}

// A queued file that cannot be archived fails the minute run and does not stop it from asking for the base that opens the recovery window
// again: the two have nothing to do with each other, and with no base there is no restore to a time (BACKUPFIX-S2-3).
//
// Mutation: the run returning before NeedBase when it has a conflict or an oversized file.
func TestAQueuedFileThatCannotBeArchivedStillGetsTheBase(t *testing.T) {
	r := newScheduleRig(t)
	r.init(t)
	const seg = "000000010000000000000003"
	queue := func(body string) {
		if err := os.WriteFile(filepath.Join(r.p.WALArchive, seg), []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	queue("first")
	runCLI(t, r.env, unitArgs(t, "wal")...)
	queue("other")
	r.run.calls = nil
	r.now = r.now.Add(time.Minute)
	code, _, errs := runCLI(t, r.env, unitArgs(t, "wal")...)
	if code != ExitFailed || !strings.Contains(errs, "differ from their line") {
		t.Fatalf("exit %d, %q", code, errs)
	}
	if r.run.ran("systemctl start --no-block ctrlz-backup-base.service") != 1 {
		t.Fatalf("the base unit was not asked for: %q", r.run.calls)
	}
}

// The nightly run hashes for minutes while the minute timer goes on archiving (archive_timeout is a minute). A segment that lands then
// is no problem: the run stores a good verify and goes on to retention (BACKUPFIX-C3-1).
//
// Mutation: Verify judging the object tree against the catalog it read before it hashed. The nightly then reports "an object has no line",
// raises backup_verify_failed and returns before retention, so old backups are never deleted.
func TestNightlyWithAWALRunBesideItStillRunsRetention(t *testing.T) {
	r := newScheduleRig(t)
	r.init(t)
	queue := func(name string) {
		if err := os.WriteFile(filepath.Join(r.p.WALArchive, name), []byte("segment "+name), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	wal := unitArgs(t, "wal")
	queue("000000010000000000000003")
	if code, _, errs := runCLI(t, r.env, wal...); code != ExitOK {
		t.Fatalf("the first wal run: exit %d, %q", code, errs)
	}
	beside := r.env // without the seam, so the run inside it does not run another
	ran := 0
	r.env.Backup.AfterCatalogRead = func() {
		ran++
		queue("000000010000000000000004")
		if code, _, errs := runCLI(t, beside, wal...); code != ExitOK {
			t.Errorf("the wal run beside the nightly: exit %d, %q", code, errs)
		}
	}
	code, out, errs := runCLI(t, r.env, unitArgs(t, "nightly")...)
	if ran != 1 {
		t.Fatalf("the wal run beside the verify ran %d times", ran)
	}
	if code != ExitOK || strings.Contains(errs, "problem:") {
		t.Fatalf("exit %d, %q", code, errs)
	}
	// Printed after retention only.
	if !strings.Contains(out, "; deleted ") {
		t.Fatalf("retention did not run: %q", out)
	}
}

// The nightly run of a repository that cannot be worked on still removes the plain tar of a database that a killed restore left.
// Mutation: the sweep moved below the early returns of backupNightly.
func TestTheNightlyRunSweepsPlainCopiesBeforeItFails(t *testing.T) {
	r := newScheduleRig(t)
	r.init(t)
	runCLI(t, r.env, unitArgs(t, "wal")...)
	if err := os.Remove(r.p.SignKeyFile()); err != nil {
		t.Fatal(err)
	}
	work := restore.WorkDir(r.p.Ops)
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	tar := filepath.Join(work, ".base-1.tar")
	if err := os.WriteFile(tar, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI(t, r.env, unitArgs(t, "nightly")...); code != ExitFailed {
		t.Fatalf("exit %d, %q", code, errs)
	}
	if _, err := os.Lstat(tar); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the plain tar is still there: %v", err)
	}
}

// A repository that lost its key can take nothing more. Its runs fail: quiet success here would be a panel with no backup and no
// failed unit.
//
// Mutation: the minute run judging "not initialised" by the key alone.
func TestARunOfARepositoryThatLostItsKeyFails(t *testing.T) {
	r := newScheduleRig(t)
	r.init(t)
	runCLI(t, r.env, unitArgs(t, "wal")...) // writes the catalog's first line
	if err := os.Remove(r.p.SignKeyFile()); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(10 * time.Minute)
	for _, run := range []string{"wal", "base"} {
		if code, _, errs := runCLI(t, r.env, unitArgs(t, run)...); code != ExitFailed || errs == "" {
			t.Errorf("%s: exit %d, %q", run, code, errs)
		}
	}
}

// A timer's run waits for the host lock past the ten seconds of a typed command (D31): the nightly run of 03:00 meets a base that is
// still going.
//
// Mutation: ignoring --timer for the lock wait.
func TestTimerRunWaitsForTheHostLock(t *testing.T) {
	r := newScheduleRig(t)
	r.init(t)
	hold := func() *hostlock.Lock {
		l, err := hostlock.Acquire(context.Background(), r.env.LockPath, "test", 0)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := hold()
	if code, _, errs := runCLI(t, r.env, "backup", "run", "base"); code != ExitLockBusy {
		t.Fatalf("typed: exit %d, %q", code, errs)
	}
	released := make(chan error, 1)
	go func() {
		time.Sleep(500 * time.Millisecond)
		released <- l.Release()
	}()
	code, _, errs := runCLI(t, r.env, unitArgs(t, "base")...)
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	// The base itself fails here (no PostgreSQL); what matters is that it got the lock and ran.
	if code == ExitLockBusy || !slices.ContainsFunc(r.run.records, func(s string) bool { return strings.Contains(s, `"kind":"base"`) }) {
		t.Fatalf("the timer's run did not wait: exit %d, %q", code, errs)
	}
}
