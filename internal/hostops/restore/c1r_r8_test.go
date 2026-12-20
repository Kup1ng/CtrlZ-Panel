package restore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Tests of the round 7 review of lane C1R: the paths of a restore on a new server (`install --restore` leaves no database, no volume and no data directory) and
// of the move-aside remedy of `--last`, driven through Config.Run, so that the steps are tried over the state they run in and not over a directory that a test
// made for them.

// TestStopServicesOnANewServerTakesNoFactsAndGoesOn (C1R-R2-1): `install --restore` starts no postgres container, so the psql verb fails, and there is no data
// directory either. That is a new server and step 2 goes on; a database that does not answer over a data directory that exists is still refused (the
// existing tests hold that). Mutation: the old code returned "the live database does not answer" here, so the restore of a lost server never got past step 2.
func TestStopServicesOnANewServerTakesNoFactsAndGoesOn(t *testing.T) {
	h, r := newHost(t)
	r.psql = func(string) (string, error) { return "", errors.New("service \"postgres\" is not running") }
	if err := os.RemoveAll(h.PGData); err != nil {
		t.Fatal(err)
	}
	if err := h.StopServices(context.Background()); err != nil {
		t.Fatalf("a new server: %v", err)
	}
	if p, _ := h.PinnedFacts(); p != "" {
		t.Errorf("facts were pinned from nowhere: %s", p)
	}
	// The same failure over a data directory is a stopped system with state in it: refused.
	if err := os.MkdirAll(h.PGData, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := h.StopServices(context.Background()); err == nil {
		t.Fatal("a database that does not answer over an existing data directory was taken for a new server")
	}
	// A path that cannot be examined is no proof that nothing is there: a file in the way gives "not a directory", which is not "not found".
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(filepath.Join(h.PGData, "PG_VERSION"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		h.PGData = filepath.Join(h.PGData, "PG_VERSION", "x")
		if err := h.StopServices(context.Background()); err == nil {
			t.Fatal("an unreadable path was taken for a new server")
		}
	}
}

// noSecretsHost hides the SecretsPlacer of a RealHost (which would read /opt and /etc of the machine the test runs on) and every other optional interface: what
// is left is the Host of the steps.
type noSecretsHost struct{ Host }

// TestRunOverARealHostInTheStateInstallRestoreLeaves (C1R-R2-1, C1R-R2-2, C1R-R2-6): a RealHost over a runner with no postgres container (every psql fails) and a
// data directory whose parent does not exist, as on a server where Compose never ran. Steps 2, 3 and 4 must pass: the facts are none, the drain and the move
// find nothing to do, and the base is extracted into directories that the step makes. The run then stops at step 5, where the test's release has no configuration,
// which proves that it got that far. Mutations: the old StopServices fails at step 2; the old extract fails at step 4 with "no such file" on the temporary tar.
func TestRunOverARealHostInTheStateInstallRestoreLeaves(t *testing.T) {
	r := newRunRig(t)
	h, run := newHost(t)
	run.psql = func(string) (string, error) { return "", errors.New("not running") }
	root := t.TempDir()
	h.PGData = filepath.Join(root, "volumes", "ctrlz_pgdata", "_data", "18", "docker")
	h.Drain = func(context.Context) error { t.Error("a drain ran over no data directory"); return nil }
	r.cfg.Host = noSecretsHost{h}
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	err = r.cfg.Run(ctx, p, r.lines)
	if err == nil || !strings.Contains(err.Error(), "step 5") {
		t.Fatalf("the run should stop at step 5, the release of the test has no configuration: %v", err)
	}
	st, lerr := Load(Path(r.cfg.Ops))
	if lerr != nil || st.Step != 4 || st.PreRestore != "" {
		t.Fatalf("state %+v %v", st, lerr)
	}
	if b, err := os.ReadFile(filepath.Join(h.PGData, "PG_VERSION")); err != nil || string(b) != "18\n" {
		t.Fatalf("the base was not extracted into the new directory: %q %v", b, err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Dir(h.PGData)); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("the directory above the data directory: %v %v", fi, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(h.PGData), ".base-*.tar")); len(left) != 0 {
		t.Errorf("a plain tar was left: %v", left)
	}
	if !run.did("svc-stop") || !run.did("pg-stop") {
		t.Errorf("verbs: %v", run.verbs)
	}
}

// serverChainRig is a restore whose verified catalog is in one directory (--repo) and whose writer appends to another, empty one that does not exist yet: the
// move-aside flow of `restore full --last` and the new server.
func serverChainRig(t *testing.T) (r *runRig, server string) {
	t.Helper()
	r = newRunRig(t)
	server = filepath.Join(t.TempDir(), "server-repo")
	// A line after the anchor, which the thief signed with the stolen key: it is in the --repo files and never in the chain of the server.
	forged, err := r.cfg.Writer.Append(context.Background(), catalog.Line{Kind: catalog.KindGap, Reason: "forged", SysID: "7512345678901234567"})
	if err != nil {
		t.Fatal(err)
	}
	_ = forged
	r.cfg.ServerRepo = server
	r.cfg.Last = "2:" + strings.Repeat("a", 64)
	w := *r.cfg.Writer
	w.Dir = server
	r.cfg.Writer = &w
	return r, server
}

// seededHost is a fakeHost whose drain looks at the repository of the server, as the real drain needs it.
type seededHost struct {
	*fakeHost
	server string
	seen   int
}

func (h *seededHost) DrainWAL(ctx context.Context) error {
	files, err := catalog.ReadFiles(h.server)
	if err != nil {
		h.t.Errorf("the drain found no catalog in the repository of the server: %v", err)
		return h.rec("drain")
	}
	for _, f := range files {
		h.seen += strings.Count(string(f), "\n")
	}
	return h.rec("drain")
}

// TestTheServerRepositoryHoldsTheCutCatalogBeforeTheDrainAndTheWriterExtendsIt (C1R-R2-3, C1R-SEC-r2-1): the move-aside remedy of an in-place `--last` run gives the
// verified catalog as --repo and leaves the repository of the server empty. Step 3 must find it seeded when its drain starts (the drain needs a catalog to list and
// a system identifier to sign with), without any secrets step having run (the host here places none, as a live server does), and the restore line of step 10 must
// extend the cut chain and not start a new one. Mutation: with the copy left in placeSecrets only, the drain finds no directory, and the writer of step 10 makes a
// chain of one line that Verify refuses at line 1 with the wrong previous hash.
func TestTheServerRepositoryHoldsTheCutCatalogBeforeTheDrainAndTheWriterExtendsIt(t *testing.T) {
	r, server := serverChainRig(t)
	h := &seededHost{fakeHost: r.host, server: server}
	r.cfg.Host = h
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if h.seen != 2 {
		t.Fatalf("the drain saw %d lines of the server's repository, want the 2 verified ones and not the forged third", h.seen)
	}
	files, err := catalog.ReadFiles(server)
	if err != nil {
		t.Fatal(err)
	}
	text := string(files[0])
	for _, f := range files[1:] {
		text += string(f)
	}
	if strings.Contains(text, "forged") {
		t.Fatal("the line after the anchor reached the server's chain")
	}
	keys, err := catalog.ParseVerifyKeys([]byte(r.cfg.Writer.Signer.PublicText() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	chain, err := catalog.Verify(files, keys, nil)
	if err != nil {
		t.Fatalf("the chain of the server does not verify: %v", err)
	}
	if n := len(chain.Lines); n < 3 || chain.Lines[0].Kind != catalog.KindBase || chain.Lines[n-1].Kind != catalog.KindRestore {
		t.Fatalf("the chain of the server is %d lines, newest %s: it should be the cut chain and the restore line", n, chain.Lines[n-1].Kind)
	}
}

// TestSeedingTheServerRepositoryRepeatsAfterAKill: the seed is made again by a resume, finishes a copy that a kill cut by its marker, and leaves a repository that
// the drain already wrote to alone.
func TestSeedingTheServerRepositoryRepeatsAfterAKill(t *testing.T) {
	r, server := serverChainRig(t)
	h := &seededHost{fakeHost: r.host, server: server}
	r.cfg.Host = h
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	r.host.failAt = "move"
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("the failure was swallowed")
	}
	before, _ := catalog.ReadFiles(server)
	r.host.failAt = ""
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if len(before) == 0 {
		t.Fatal("the seed did not happen before the failure at step 3")
	}
}

// TestCopyCatalogTakesNoNoticeOfAFileAfterTheAnchor (C1R-SEC-r2-3): under --last a file that holds only rows after the anchor is untrusted text, whatever it
// looks like: a thief or a broken pull can leave it with no final newline, and that must not stop a restore that needs no row of it. Before the anchor the torn
// middle file is still a change, and without the anchor so is a torn file that is not the newest. Mutation: the old check ran on every file and refused all three.
func TestCopyCatalogTakesNoNoticeOfAFileAfterTheAnchor(t *testing.T) {
	lines, rows := gapLines(t, 4)
	mk := func(files ...string) string {
		from := t.TempDir()
		for i, f := range files {
			wf(t, filepath.Join(from, "catalog-20261"+string(rune('0'+i))+".jsonl"), f, 0o640)
		}
		return from
	}
	verified := lines[:2]
	// The anchor is in the first file; the second has a row with no newline, and a third follows it.
	from := mk(rows[0]+rows[1], rows[2][:len(rows[2])-1], rows[3])
	n, dropped, err := copyCatalog(from, t.TempDir(), verified, true)
	if err != nil || n != 1 || dropped < 2 {
		t.Fatalf("after the anchor: copied %d, dropped %d, %v", n, dropped, err)
	}
	// The anchor is inside a file that is not the newest and that ends without a newline after it.
	from = mk(rows[0]+rows[1]+rows[2][:len(rows[2])-1], rows[3])
	if n, _, err := copyCatalog(from, t.TempDir(), verified, true); err != nil || n != 1 {
		t.Fatalf("a torn tail after the anchor in the anchor's file: copied %d, %v", n, err)
	}
	// Before the anchor it is a change, and the error says which file.
	from = mk(rows[0]+rows[1][:len(rows[1])-1], rows[2])
	_, _, err = copyCatalog(from, t.TempDir(), lines[:3], true)
	if !errors.Is(err, errCatalogChanged) || !strings.Contains(err.Error(), "catalog-20261") {
		t.Fatalf("a torn file before the anchor: %v", err)
	}
	// Without the anchor a torn file that is not the newest is a change as before.
	from = mk(rows[0]+rows[1], rows[2][:len(rows[2])-1], rows[3])
	if _, _, err := copyCatalog(from, t.TempDir(), lines, false); err == nil {
		t.Fatal("without --last a torn middle file was copied")
	}
}

// TestScratchRecoveryIsNotRefusedForMemory (C1R-SEC-r2-2): `restore tenant` and `restore rehearse` recover in a scratch directory beside the whole running stack,
// where MemAvailable is low on a healthy server. Only the full restore, which has stopped the stack, refuses for memory. Mutation: the check in every
// InstallConfig refuses both scratch hosts here.
func TestScratchRecoveryIsNotRefusedForMemory(t *testing.T) {
	h, r := newHost(t)
	os.WriteFile(filepath.Join(h.ConfDir, "postgresql.conf"), []byte("c"), 0o600)
	os.WriteFile(filepath.Join(h.ConfDir, "pg_hba.conf"), []byte("h"), 0o600)
	h.MemAvailable = func() (uint64, error) { return 1 << 30, nil }
	for name, sh := range map[string]*RealHost{"tenant": h.ForScratch(), "rehearsal": h.ForRehearsal()} {
		if err := os.MkdirAll(sh.PGData, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := sh.InstallConfig(context.Background(), sh.PGData); err != nil {
			t.Errorf("%s: refused for memory: %v", name, err)
		}
	}
	if !r.did("feed-create") {
		t.Error("the feed was not made")
	}
	if err := h.InstallConfig(context.Background(), h.PGData); err == nil {
		t.Error("the full restore was not refused for memory")
	}
}
