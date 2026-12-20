package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// restoringCH is fakeCH that also restores: it reads the plain copy the host put on the disk at the moment it is asked, the way ClickHouse
// would, and can fail.
type restoringCH struct {
	*fakeCH
	got   []byte
	asked string
	fail  bool
	mode  os.FileMode
}

func (r *restoringCH) Restore(_ context.Context, name string) error {
	r.asked = name
	fi, err := os.Lstat(filepath.Join(r.dir, name))
	if err != nil {
		return err
	}
	r.mode = fi.Mode()
	r.got, err = os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		return err
	}
	if r.fail {
		return errors.New("backup: the ClickHouse RESTORE failed (1)")
	}
	return nil
}

func chRestoreRig(t *testing.T) (*rig, *restoringCH) {
	t.Helper()
	r, f := chRig(t)
	rc := &restoringCH{fakeCH: f}
	r.env.CH = rc
	if _, err := r.env.CHRun(testCtx()); err != nil {
		t.Fatal(err)
	}
	return r, rc
}

func leftOnDisk(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// The set comes back from the repository object: the container is asked to restore a plain copy that is the very zip that was backed up, the
// copy has the name this tool makes, and it is gone afterwards, whether ClickHouse took it or refused it.
func TestCHRestoreGivesTheContainerTheSetAndRemovesIt(t *testing.T) {
	r, rc := chRestoreRig(t)
	for _, fail := range []bool{false, true} {
		rc.fail = fail
		err := r.env.CHRestore(testCtx(), r.ids, r.lines(), time.Time{})
		if (err != nil) != fail {
			t.Fatalf("fail=%v: %v", fail, err)
		}
		if string(rc.got) != string(rc.body) || !chRestoreRe.MatchString(rc.asked) {
			t.Fatalf("the container was asked for %q and read %d bytes", rc.asked, len(rc.got))
		}
		if rc.mode.Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Errorf("the plain copy had mode %v", rc.mode)
		}
		for _, n := range leftOnDisk(t, rc.dir) {
			if strings.HasPrefix(n, "restore-") {
				t.Fatalf("the plain copy %s stayed (fail=%v)", n, fail)
			}
		}
	}
}

// The newest set at or before the target is chosen, and a target before every set is an error that says so; nothing is put on the disk.
func TestCHRestoreChoosesBySetTime(t *testing.T) {
	r, rc := chRestoreRig(t)
	first := r.lineKinds(catalog.KindClickHouse)[0]
	r.now = r.now.Add(48 * time.Hour)
	rc.body = []byte(strings.Repeat("PK-second-zip", 2000))
	if _, err := r.env.CHRun(testCtx()); err != nil {
		t.Fatal(err)
	}
	sets := r.lineKinds(catalog.KindClickHouse)
	if len(sets) != 2 {
		t.Fatalf("sets: %d", len(sets))
	}
	at, _ := time.Parse(catalog.TimeLayout, first.Time)
	if err := r.env.CHRestore(testCtx(), r.ids, r.lines(), at.Add(time.Hour)); err != nil || strings.Contains(string(rc.got), "second") {
		t.Fatalf("a target between the sets restored the later one: %v", err)
	}
	if err := r.env.CHRestore(testCtx(), r.ids, r.lines(), time.Time{}); err != nil || !strings.Contains(string(rc.got), "second") {
		t.Fatalf("no target did not restore the newest: %v", err)
	}
	rc.asked = ""
	if err := r.env.CHRestore(testCtx(), r.ids, r.lines(), at.Add(-time.Hour)); err == nil || rc.asked != "" {
		t.Fatalf("a target before every set: %v asked=%q", err, rc.asked)
	}
}

// An object that is not the one the signed line names is refused before the container is asked, and an object the identities cannot open is
// too; neither leaves a plain copy.
func TestCHRestoreRefusesAnAlteredObject(t *testing.T) {
	r, rc := chRestoreRig(t)
	line := r.lineKinds(catalog.KindClickHouse)[0]
	path := filepath.Join(r.env.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(line)))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A line whose hash differs from the object (the object is intact and opens).
	ls := r.lines()
	for i := range ls {
		if ls[i].N == line.N {
			ls[i].SHA256 = strings.Repeat("0", 64)
		}
	}
	rc.asked = ""
	if err := r.env.CHRestore(testCtx(), r.ids, ls, time.Time{}); err == nil || !strings.Contains(err.Error(), "does not match its line") || rc.asked != "" {
		t.Fatalf("a hash that differs: %v asked=%q", err, rc.asked)
	}
	// A damaged object.
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(path, b, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := r.env.CHRestore(testCtx(), r.ids, r.lines(), time.Time{}); err == nil || rc.asked != "" {
		t.Fatalf("a damaged object: %v asked=%q", err, rc.asked)
	}
	for _, n := range leftOnDisk(t, rc.dir) {
		if strings.HasPrefix(n, "restore-") {
			t.Fatalf("a refused restore left %s", n)
		}
	}
}

// ClickHouse that is not wired for a restore is an error that names the problem, and the SQL is closed to names this tool does not make.
func TestCHRestoreNeedsARestorerAndAClosedName(t *testing.T) {
	r, _ := chRig(t)
	if err := r.env.CHRestore(testCtx(), r.ids, nil, time.Time{}); err == nil || !strings.Contains(err.Error(), "no ClickHouse restore is wired") {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{"", "ch-20261201T100000Z.zip", "restore-x.zip", "restore-20261201T100000Z.zip'; DROP", "../restore-20261201T100000Z.zip", "restore-20261201T100000Z.zip\n"} {
		if _, err := CHRestoreSQL(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	sql, err := CHRestoreSQL("restore-20261201T100000Z.zip")
	if err != nil || !strings.HasPrefix(sql, "RESTORE TABLE ctrlz.counts_5m") || !strings.Contains(sql, "DATABASE ctrlz_meta FROM Disk('backups', 'restore-20261201T100000Z.zip')") {
		t.Fatalf("%q %v", sql, err)
	}
}

// ScriptCH.Restore runs the verb with the migrator user, takes the answer from ClickHouse and not from the exit code, and keeps what the
// client printed out of its errors.
func TestScriptCHRestoreUsesTheMigratorAndJudgesTheAnswer(t *testing.T) {
	run := &recRunner{}
	s := ScriptCH{Run: run, Script: "/s/host-backup.sh"}
	run.out = "id-1\tRESTORED\n"
	if err := s.Restore(testCtx(), "restore-20261201T100000Z.zip"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(run.calls[0], " "); got != "sh /s/host-backup.sh chclient migrator" || !strings.HasPrefix(run.stdin, "RESTORE TABLE") {
		t.Fatalf("call %q stdin %q", got, run.stdin)
	}
	run.out = "secret-row-value\n"
	err := s.Restore(testCtx(), "restore-20261201T100000Z.zip")
	if err == nil || strings.Contains(err.Error(), "secret-row-value") {
		t.Fatalf("%v", err)
	}
}

// The next ClickHouse restore removes the plain copies that a killed run left, of the restore and of the backup alike (13.2 X6), and never
// a file of another name.
func TestCHRestoreRemovesWhatAKilledRunLeft(t *testing.T) {
	r, rc := chRestoreRig(t)
	for _, n := range []string{"restore-20250101T000000Z.zip", "ch-20250101T000000Z.zip"} {
		if err := os.WriteFile(filepath.Join(rc.dir, n), []byte("plain"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(rc.dir, "keep.txt")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.env.CHRestore(testCtx(), r.ids, r.lines(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	for _, n := range leftOnDisk(t, rc.dir) {
		if strings.HasPrefix(n, "restore-") || strings.HasPrefix(n, "ch-") {
			t.Errorf("%s stays", n)
		}
	}
	if _, err := os.Lstat(other); err != nil {
		t.Fatal("a file of another name was removed")
	}
}
