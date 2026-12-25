package restore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// symlink makes a link, and skips the test where the system does not let an ordinary user make one.
func symlink(t *testing.T, target, at string) {
	t.Helper()
	if err := os.Symlink(target, at); err != nil {
		t.Skip("no symlinks here:", err)
	}
}

func empty(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 0 {
		t.Errorf("something was written outside: %v %v", ents, err)
	}
}

// HOST-1 of D166: the level above the live data directory is inside the volume the postgres container writes. Swapped for a link between the start
// of a restore and step 4, root would extract the files of the base into whatever directory the link names. The extraction is refused and nothing
// is written there.
//
// Mutation: extract without requireDir of the data directory's parent.
func TestExtractRefusesALinkAboveTheDataDirectory(t *testing.T) {
	r := newRunRig(t)
	volume, host := t.TempDir(), t.TempDir()
	above := filepath.Join(volume, "18")
	r.host.data = filepath.Join(above, "docker")
	p, err := r.cfg.Start(context.Background(), r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	symlink(t, host, above)
	if err := r.cfg.extract(p); err == nil {
		t.Fatal("the base was extracted through a link")
	}
	empty(t, host)
}

// A scratch recovery writes nothing into the volume of the live database, so a link put there (where the scratch used to be) is never followed,
// and its plain copies are in the work directory, which only root can enter.
//
// Mutation: ForScratch beside the live data directory, or the tar made beside it.
func TestAScratchExtractionStaysInTheWorkDirectory(t *testing.T) {
	r := newRunRig(t)
	live, _ := newHost(t)
	volume, host := t.TempDir(), t.TempDir()
	live.PGData = filepath.Join(volume, "docker")
	sc := live.ForScratch()
	symlink(t, host, live.PGData+ScratchSuffix)
	r.cfg.Host = sc
	p, err := Choose(r.in)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.cfg.extract(p); err != nil {
		t.Fatal(err)
	}
	empty(t, host)
	if b, err := os.ReadFile(filepath.Join(sc.PGData, "PG_VERSION")); err != nil || string(b) != "18\n" {
		t.Fatalf("the base is not in the scratch directory: %q %v", b, err)
	}
	ents, err := os.ReadDir(volume)
	if err != nil || len(ents) != 1 {
		t.Errorf("the volume of the live database was written: %v %v", ents, err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(WorkDir(live.Ops)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("the work directory: %v %v", fi, err)
		}
	}
}

// chownTree gives away only what is in the tree: a data directory that is a link is refused, and a link in the tree is changed itself and not
// walked into.
//
// Mutation: chownTree without requireDir (os.OpenRoot follows the link and the host's files are given to uid 999), or a walk that follows links.
func TestChownTreeFollowsNoLink(t *testing.T) {
	host := t.TempDir()
	if err := os.WriteFile(filepath.Join(host, "authorized_keys"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	var changed []string
	c := Config{PGUID: 999, Chown: func(p string, _, _ int) error { changed = append(changed, p); return nil }}
	data := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(data, "base"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(data, "pg_tblspc")
	symlink(t, host, link)
	if err := c.chownTree(data); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(changed, []string{data, filepath.Join(data, "base"), link}) {
		t.Errorf("changed %q", changed)
	}
	changed = nil
	swapped := filepath.Join(t.TempDir(), "data")
	symlink(t, host, swapped)
	if err := c.chownTree(swapped); err == nil || len(changed) != 0 {
		t.Errorf("a data directory that is a link: %v, changed %q", err, changed)
	}
}

// PlanMoveAside is the first act on the data directory in step 3: a link above it stops the restore there, with nothing moved.
//
// Mutation: PlanMoveAside without the look at the parent.
func TestPlanMoveAsideRefusesALinkAboveTheDataDirectory(t *testing.T) {
	h, _ := newHost(t)
	volume, host := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(host, "docker"), 0o700); err != nil {
		t.Fatal(err)
	}
	above := filepath.Join(volume, "18")
	symlink(t, host, above)
	h.PGData = filepath.Join(above, "docker")
	if d, err := h.PlanMoveAside(context.Background()); err == nil || d != "" {
		t.Errorf("planned %q through a link: %v", d, err)
	}
}

// A scratch recovery that does not fit on the disk of the work directory is refused before anything is extracted.
//
// Mutation: RecoverScratch not asking Config.ScratchSpace.
func TestAScratchThatDoesNotFitExtractsNothing(t *testing.T) {
	r := newRunRig(t)
	live, run := newHost(t)
	sc := live.ForScratch()
	r.cfg.Host = sc
	r.cfg.ScratchSpace = func(work string, base catalog.Line) error {
		if work != WorkDir(live.Ops) || !strings.HasPrefix(base.Name, "base-") {
			t.Errorf("asked about %q %q", work, base.Name)
		}
		return errors.New("disk: full")
	}
	p, err := Choose(r.in)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.cfg.RecoverScratch(context.Background(), p, r.lines); err == nil || !strings.Contains(err.Error(), "disk: full") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Lstat(sc.PGData); err == nil {
		t.Error("the base was extracted")
	}
	if len(run.verbs) != 0 {
		t.Errorf("verbs ran: %v", run.verbs)
	}
}
