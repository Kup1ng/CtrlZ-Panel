package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// fakeCH writes a "backup" file on the disk the way ClickHouse would, and can fail after writing a partial one.
type fakeCH struct {
	dir     string
	body    []byte
	fail    bool
	nothing bool
	names   []string
	// swap, when set, is called with the path of the finished copy before the host reads it: the clickhouse container can replace it.
	swap func(path string) error
}

func (f *fakeCH) Backup(_ context.Context, name string) error {
	f.names = append(f.names, name)
	if f.nothing {
		return nil
	}
	if err := os.WriteFile(filepath.Join(f.dir, name), f.body, 0o600); err != nil {
		return err
	}
	if f.swap != nil {
		if err := f.swap(filepath.Join(f.dir, name)); err != nil {
			return err
		}
	}
	if f.fail {
		return errors.New("backup: the ClickHouse BACKUP failed (1)")
	}
	return nil
}

func chRig(t *testing.T) (*rig, *fakeCH) {
	t.Helper()
	r := newRig(t)
	r.env.Paths.CHBackups = filepath.Join(filepath.Dir(r.env.Paths.Repo), "chbackups")
	if err := os.MkdirAll(r.env.Paths.CHBackups, 0o700); err != nil {
		t.Fatal(err)
	}
	f := &fakeCH{dir: r.env.Paths.CHBackups, body: []byte(strings.Repeat("PK-zip-of-parts", 2000))}
	r.env.CH = f
	return r, f
}

func (r *rig) lineKinds(k catalog.Kind) []catalog.Line {
	var out []catalog.Line
	for _, l := range r.lines() {
		if l.Kind == k {
			out = append(out, l)
		}
	}
	return out
}

func TestCHRunMakesAnObjectWithALineAndRemovesThePlainCopy(t *testing.T) {
	r, f := chRig(t)
	rep, err := r.env.CHRun(testCtx())
	if err != nil {
		t.Fatal(err)
	}
	ls := r.lineKinds(catalog.KindClickHouse)
	if len(ls) != 1 || ls[0].Name != rep.Object || ls[0].Size != rep.Size || rep.Size == 0 {
		t.Fatalf("lines %+v rep %+v", ls, rep)
	}
	if string(r.open("clickhouse/"+rep.Object)) != string(f.body) {
		t.Fatal("the object does not hold the copy")
	}
	if ents, _ := os.ReadDir(r.env.Paths.CHBackups); len(ents) != 0 {
		t.Fatalf("the plain copy is still on the disk: %v", ents)
	}
	if !regexp.MustCompile(`^ch-\d{8}T\d{6}Z\.zip$`).MatchString(f.names[0]) {
		t.Fatalf("the copy is named %q", f.names[0])
	}
	if v := r.verify(); !v.OK() {
		t.Fatal(v.Problems)
	}
}

func TestCHRunFailureLeavesNoLineAndNoCopy(t *testing.T) {
	r, f := chRig(t)
	f.fail = true
	if _, err := r.env.CHRun(testCtx()); err == nil {
		t.Fatal("a failed BACKUP is a success")
	}
	if len(r.lineKinds(catalog.KindClickHouse)) != 0 {
		t.Fatal("a line for a failed run")
	}
	if ents, _ := os.ReadDir(r.env.Paths.CHBackups); len(ents) != 0 {
		t.Fatalf("the partial copy stays: %v", ents)
	}
	if ents, _ := os.ReadDir(filepath.Join(r.env.Paths.Repo, "clickhouse")); len(ents) != 0 {
		t.Fatalf("an object stays: %v", ents)
	}
	f.fail, f.nothing = false, true
	if _, err := r.env.CHRun(testCtx()); err == nil {
		t.Fatal("a BACKUP that left no file is a success")
	}
}

func TestCHRunRemovesWhatAKilledRunLeft(t *testing.T) {
	r, _ := chRig(t)
	stale := filepath.Join(r.env.Paths.CHBackups, "ch-20261130T043000Z.zip")
	other := filepath.Join(r.env.Paths.CHBackups, "keep-me.txt")
	for _, p := range []string{stale, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// An object of a killed run: renamed into the repository, its line never written.
	if err := os.MkdirAll(filepath.Join(r.env.Paths.Repo, "clickhouse"), 0o750); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(r.env.Paths.Repo, "clickhouse", "clickhouse-20261130T043000Z-1.zst.age")
	if err := os.WriteFile(orphan, []byte("junk"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.CHRun(testCtx()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Fatal("the old plain copy was not removed")
	}
	if _, err := os.Stat(orphan); err == nil {
		t.Fatal("the orphan object was not removed")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("a file that is not ours was removed")
	}
	if v := r.verify(); !v.OK() {
		t.Fatal(v.Problems)
	}
}

func TestCHRunTwiceInASecondMakesTwoNames(t *testing.T) {
	r, _ := chRig(t)
	a, err := r.env.CHRun(testCtx())
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.env.CHRun(testCtx())
	if err != nil || a.Object == b.Object {
		t.Fatalf("%q %q %v", a.Object, b.Object, err)
	}
}

func TestCHRunNeedsAClientAndARecipient(t *testing.T) {
	r, _ := chRig(t)
	r.env.CH = nil
	if _, err := r.env.CHRun(testCtx()); err == nil {
		t.Fatal("no client, no run")
	}
}

// The tables of the set are the BACKUP grants of ctrlz_backup. A table a migration adds is granted and listed in one change or this fails.
func TestCHBackupTablesAreTheGrants(t *testing.T) {
	b, err := os.ReadFile("../../../deploy/compose/clickhouse/users.xml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "<ctrlz_backup>")
	j := strings.Index(s, "</ctrlz_backup>")
	if i < 0 || j < i {
		t.Fatal("users.xml has no ctrlz_backup")
	}
	var got []string
	for _, m := range regexp.MustCompile(`GRANT BACKUP ON ctrlz\.(\w+)</query>`).FindAllStringSubmatch(s[i:j], -1) {
		got = append(got, m[1])
	}
	want := CHBackupTables()
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("the grants are %v, the set backs up %v", got, want)
	}
	if !strings.Contains(s[i:j], "GRANT BACKUP ON ctrlz_meta.*") {
		t.Fatal("ctrlz_meta is not granted")
	}
}

func TestScriptCH(t *testing.T) {
	r := &recRunner{out: "6f1d0b0e-0000-0000-0000-000000000000\tBACKUP_CREATED\n"}
	ch := ScriptCH{Run: r, Script: "/s/host-backup.sh"}
	if err := ch.Backup(testCtx(), "ch-20261201T043000Z.zip"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.calls[0], " ") != "sh /s/host-backup.sh chclient backup" {
		t.Fatalf("calls %v", r.calls)
	}
	for _, want := range []string{"BACKUP TABLE ctrlz.counts_5m", "TABLE ctrlz.agg_domain", "DATABASE ctrlz_meta", "TO Disk('backups', 'ch-20261201T043000Z.zip')", " SETTINGS deduplicate_files = 0;"} {
		if !strings.Contains(r.stdin, want) {
			t.Errorf("the statement lacks %q: %s", want, r.stdin)
		}
	}
	if strings.Contains(r.stdin, "dns_raw") || strings.Contains(strings.Join(r.calls[0], " "), "ctrlz.") {
		t.Fatal("dns_raw is backed up, or the statement is an argument")
	}
	r.out = "x\tBACKUP_FAILED\n"
	if ch.Backup(testCtx(), "ch-20261201T043000Z.zip") == nil {
		t.Fatal("a backup that did not report created is a success")
	}
	r.calls = nil
	for _, bad := range []string{"", "x.zip", "ch-1.zip", "../ch-20261201T043000Z.zip", "ch-20261201T043000Z.zip'; DROP", "ch-20261201T043000Z.tar"} {
		if ch.Backup(testCtx(), bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if len(r.calls) != 0 {
		t.Fatal("a refused name started a program")
	}
}
