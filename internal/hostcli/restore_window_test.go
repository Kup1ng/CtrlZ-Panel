package hostcli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// T407-backup-S4: a chain with a line dated after this server's clock is restored after a confirmation that names both the point and that
// time, and both times are shown. Mutations: the run refused outright, as it was until that date came; the point alone accepted as the
// confirmation.
func TestRestoreOverAChainWithFutureLinesTakesAConfirmationThatNamesBothTimes(t *testing.T) {
	e, _ := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	c.now = r7Now.Add(30 * 24 * time.Hour) // a clock that once ran a month ahead wrote this line
	c.wal(4, "wal four, written while the clock was ahead")
	ahead := c.now.UTC().Format(catalog.TimeLayout)
	host := &r7Host{data: t.TempDir(), owner: true}
	args := []string{"--verify-key", c.vk, "--last-worked", r7Typed(c), "--to", c.baseEnd()}

	ask := r7Full(t, e, host, args...)
	if ask.code != ExitUsage || host.drains != 0 {
		t.Fatalf("exit %d, %d drains: %q", ask.code, host.drains, ask.err)
	}
	want := c.baseEnd() + ",lines-up-to-" + ahead
	if got := r7Confirm(t, ask); got != want {
		t.Fatalf("the confirmation asked for is %q, want %q", got, want)
	}
	for _, say := range []string{r7Now.Format(catalog.TimeLayout), ahead, "set it and start again"} {
		if !strings.Contains(ask.out, say) {
			t.Errorf("the warning lacks %q: %q", say, ask.out)
		}
	}
	if res := r7Full(t, e, host, append(args, "--confirm", c.baseEnd())...); res.code != ExitUsage || host.drains != 0 {
		t.Fatalf("the point alone was taken: exit %d, %q", res.code, res.err)
	}
	// Typed whole it goes on to the steps, which this host stops at step 3.
	if res := r7Full(t, e, host, append(args, "--confirm", want)...); host.drains != 1 {
		t.Fatalf("the confirmed run did not go on: exit %d, %q", res.code, res.err)
	}
}

// T407-backup-C1: a time between the point of an old base and the next base is refused before anything stops, with the point by name; the
// point itself is planned and said to be one. Mutation: restore full planning either without looking at the objects.
func TestRestoreFullSaysAPointRestoreAndRefusesATimeInTheHole(t *testing.T) {
	e, ops := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	c.now = c.walAt.Add(time.Hour)
	c.wal(4, "wal four")
	gone := filepath.Join(c.repo, "wal", "00000001", "000000010000000000000004.zst.age")
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	host := &r7Host{data: t.TempDir(), owner: true}
	args := []string{"--verify-key", c.vk, "--last-worked", r7Typed(c)}

	hole := r7Full(t, e, host, append(args, "--to", c.walAt.Add(30*time.Minute).Format(catalog.TimeLayout))...)
	if hole.code != ExitFailed || !strings.Contains(hole.err, "--to "+c.baseEnd()) || !strings.Contains(hole.err, "off-site copy") || host.drains != 0 {
		t.Fatalf("a time in the hole: exit %d, %q", hole.code, hole.err)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a refusal wrote restore.json")
	}
	point := r7Full(t, e, host, append(args, "--to", c.baseEnd())...)
	if point.code != ExitUsage || !strings.Contains(point.out, "point restore") || r7Confirm(t, point) != c.baseEnd() {
		t.Fatalf("the point: exit %d, out %q, err %q", point.code, point.out, point.err)
	}
}

// The rehearsal's random second comes from the windows, so it never falls into a hole of the WAL (T407-backup-C4: 26 of 58 picks failed).
// Mutation: a window that runs from the old base to the newest line across the missing segment.
func TestTheRehearsalsRandomSecondAlwaysPassesStepOne(t *testing.T) {
	c := newR7Chain(t, filepath.Join(t.TempDir(), "repo"))
	c.now = c.walAt.Add(time.Hour)
	c.wal(4, "wal four")
	if err := os.Remove(filepath.Join(c.repo, "wal", "00000001", "000000010000000000000004.zst.age")); err != nil {
		t.Fatal(err)
	}
	files, err := catalog.ReadFiles(c.repo)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := catalogKeys(c.vk)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := catalog.Verify(files, keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	exists := func(l catalog.Line) bool {
		_, err := os.Lstat(filepath.Join(c.repo, filepath.FromSlash(catalog.ObjectPath(l))))
		return err == nil
	}
	for range 20 {
		to, err := randomSecond(chain.Lines, exists, r7Now)
		if err != nil {
			t.Fatal(err)
		}
		p, err := restore.Choose(restore.Inputs{Lines: chain.Lines, To: to, Exists: exists})
		if err == nil {
			err = restore.VerifyObjects(c.repo, chain.Lines, p)
		}
		if err != nil {
			t.Fatalf("the pick %s: %v", to.Format(catalog.TimeLayout), err)
		}
	}
}

// `restore full --resume` keeps the base recorded at the start and is not refused by a step of the clock that the lines written since
// show: the drain of step 3 is the first to write with the right clock, and the data is about to move. Mutation: the resume calling step 1
// without the recorded base (refused for the clock, and only the undo is left).
func TestAResumeIsNotRefusedByAClockStepThatShowedAfterTheStart(t *testing.T) {
	e, _ := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	c.now = c.walAt.Add(time.Hour)
	c.wal(4, "wal four")
	c.now = c.walAt.Add(2 * time.Hour)
	c.wal(5, "wal five")
	host := &r7Host{data: t.TempDir(), owner: true}
	host.onDrain = func() {
		if host.drains == 1 {
			c.now = c.walAt.Add(20 * time.Minute)
			c.wal(6, "wal six, dated by a clock that was set back")
		}
	}
	args := []string{"--verify-key", c.vk, "--last-worked", c.walAt.Add(2 * time.Hour).UTC().Format(catalog.TimeLayout),
		"--to", c.walAt.Add(30 * time.Minute).UTC().Format(catalog.TimeLayout)}
	ask := r7Full(t, e, host, args...)
	if ask.code != ExitUsage {
		t.Fatalf("the plan was not asked to be confirmed: %+v", ask)
	}
	if res := r7Full(t, e, host, append(args, "--confirm", r7Confirm(t, ask))...); host.drains != 1 {
		t.Fatalf("the confirmed run did not reach the drain: exit %d, %q", res.code, res.err)
	}
	res := r7Full(t, e, host, "--resume", "--verify-key", c.vk)
	if host.drains != 2 {
		t.Fatalf("the resume did not go on: exit %d, %q", res.code, res.err)
	}
}

// The plan of a recovery to a time says that the clock was set back after its base: the dates cannot always show from when the clock had
// been wrong, so the operator is the last check. Mutation: the plan printed without the note.
func TestThePlanSaysThatTheClockWasSetBack(t *testing.T) {
	e, _ := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	c.now = c.walAt.Add(2 * time.Hour)
	c.wal(4, "wal four")
	c.now = c.walAt.Add(20 * time.Minute)
	c.wal(5, "wal five, dated by a clock that was set back")
	ask := r7Full(t, e, &r7Host{data: t.TempDir(), owner: true}, "--verify-key", c.vk,
		"--last-worked", c.walAt.Add(2*time.Hour).UTC().Format(catalog.TimeLayout), "--to", c.walAt.UTC().Format(catalog.TimeLayout))
	if ask.code != ExitUsage || !strings.Contains(ask.out, "note: the clock of this server was set back from") {
		t.Fatalf("no note: exit %d, %q %q", ask.code, ask.out, ask.err)
	}
}
