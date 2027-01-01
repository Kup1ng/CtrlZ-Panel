package restore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

type feedRig struct {
	repo, dir string
	lines     []catalog.Line
	id        age.Identity
	rc        *seal.Recipients
}

func newFeedRig(t *testing.T, segs int) *feedRig {
	t.Helper()
	r := &feedRig{repo: t.TempDir(), dir: t.TempDir()}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	r.id = id
	if r.rc, err = seal.ParseRecipients([]byte(id.Recipient().String() + "\n")); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(r.dir, "req"), 0o700)
	os.MkdirAll(filepath.Join(r.dir, "out"), 0o700)
	for i := 0; i < segs; i++ {
		name := segName(1, uint64(3+i)) + ".zst.age"
		p := filepath.Join(r.repo, "wal", "00000001", name)
		os.MkdirAll(filepath.Dir(p), 0o750)
		f, _ := os.Create(p)
		res, err := seal.Seal(f, strings.NewReader(fmt.Sprintf("segment %d", i)), r.rc)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		r.lines = append(r.lines, catalog.Line{N: int64(i + 1), Kind: catalog.KindWAL, Name: name, Timeline: 1, Size: res.CipherSize, SHA256: res.CipherSHA256, Plain: res.PlainSHA256})
	}
	return r
}

func (r *feedRig) feeder() *Feeder {
	return &Feeder{Repo: r.repo, Dir: r.dir, Lines: r.lines, Identities: []age.Identity{r.id}}
}

func (r *feedRig) ask(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, "req", name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *feedRig) out(name string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(r.dir, "out", name))
	return string(b), err == nil
}

// restore_command's request is answered with the decrypted segment, the next ones are decrypted ahead, and a name the repository does
// not hold is answered `.none` so that recovery ends there instead of waiting.
func TestFeederAnswersAndReadsAhead(t *testing.T) {
	r := newFeedRig(t, 5)
	f := r.feeder()
	r.ask(t, segName(1, 3))
	r.ask(t, segName(1, 99))
	if n, err := f.Step(context.Background()); err != nil || n != 2 {
		t.Fatalf("step: %d %v", n, err)
	}
	if b, ok := r.out(segName(1, 3)); !ok || b != "segment 0" {
		t.Fatalf("answer: %q %v", b, ok)
	}
	if _, ok := r.out(segName(1, 7)); !ok {
		t.Fatal("not read ahead")
	}
	if _, ok := r.out(segName(1, 99) + ".none"); !ok {
		t.Fatal("no `.none` for a missing file")
	}
	if ents, _ := os.ReadDir(filepath.Join(r.dir, "req")); len(ents) != 0 {
		t.Fatal("requests were left")
	}
}

// A repository file that does not match its line is never published: recovery would replay forged WAL.
func TestFeederRefusesAnAlteredObject(t *testing.T) {
	r := newFeedRig(t, 2)
	// A different but valid age object under the same name: its hashes differ from the line's.
	p := filepath.Join(r.repo, "wal", "00000001", r.lines[0].Name)
	f, _ := os.Create(p)
	seal.Seal(f, strings.NewReader("forged"), r.rc)
	f.Close()
	r.ask(t, segName(1, 3))
	if _, err := r.feeder().Step(context.Background()); err == nil {
		t.Fatal("served a forged object")
	}
	if _, ok := r.out(segName(1, 3)); ok {
		t.Fatal("published a forged object")
	}
	if ents, _ := os.ReadDir(filepath.Join(r.dir, "out")); len(ents) != 0 {
		t.Fatalf("left %d files", len(ents))
	}
}

// Names a container could send to climb out of the tmpfs get no file and no path.
func TestFeederRefusesOddNames(t *testing.T) {
	r := newFeedRig(t, 1)
	for _, n := range []string{"..evil", ".hidden", "a.b.c.d.e.f"} {
		r.ask(t, n)
	}
	if _, err := r.feeder().Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(r.dir, "evil")); err == nil {
		t.Fatal("a name escaped")
	}
}

// The tmpfs holds a bounded number of segments: those already replayed are deleted as recovery moves on.
func TestFeederSweepsReplayedSegments(t *testing.T) {
	r := newFeedRig(t, 8)
	f := r.feeder()
	for i := 0; i < 8; i++ {
		r.ask(t, segName(1, uint64(3+i)))
		if _, err := f.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := r.out(segName(1, 3)); ok {
		t.Fatal("the first segment is still there")
	}
	if _, ok := r.out(segName(1, 10)); !ok {
		t.Fatal("the last segment is missing")
	}
}

func TestFetchScriptShape(t *testing.T) {
	s := string(FetchScript())
	for _, want := range []string{"$dir/req/$f", ".none", "case \"$f\" in", "exit 1"} {
		if !strings.Contains(s, want) {
			t.Errorf("fetch.sh lacks %q", want)
		}
	}
}

// fetch.sh answers 1 only for a file the repository does not have (recovery then ends); every fault is above 125, which PostgreSQL
// treats as fatal, so a late or dead feeder cannot promote a cluster that lacks WAL (P7A5-r1-11).
func TestFetchScriptExitCodes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script runs in a Linux container")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	run := func(feed string, wait string, args ...string) int {
		t.Helper()
		path := filepath.Join(t.TempDir(), "fetch.sh")
		if err := os.WriteFile(path, FetchScript(), 0o755); err != nil {
			t.Fatal(err)
		}
		pre := "export CTRLZ_WALFEED='" + feed + "' CTRLZ_WALFEED_WAIT=" + wait + "\nexec sh \"$@\""
		_, err := hostexec.Runner{}.Run(context.Background(), "sh", append([]string{"-c", pre, "_", path}, args...)...)
		if err == nil {
			return 0 // ExitCode answers -1 for no error at all, which is not an exit status
		}
		return hostops.ExitCode(err)
	}
	feed := t.TempDir()
	for _, d := range []string{"req", "out"} {
		if err := os.MkdirAll(filepath.Join(feed, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dst := filepath.Join(t.TempDir(), "seg")
	if got := run(feed, "1", "000000010000000000000009", dst); got != 255 {
		t.Errorf("no answer in time: exit %d", got)
	}
	if err := os.WriteFile(filepath.Join(feed, "out", "000000010000000000000009.none"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run(feed, "1", "000000010000000000000009", dst); got != 1 {
		t.Errorf("a file the repository lacks: exit %d", got)
	}
	if err := os.WriteFile(filepath.Join(feed, "out", "00000001000000000000000A"), []byte("seg"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run(feed, "1", "00000001000000000000000A", dst); got != 0 {
		t.Errorf("a published file: exit %d", got)
	}
	if b, _ := os.ReadFile(dst); string(b) != "seg" {
		t.Errorf("the copy: %q", b)
	}
	if got := run(filepath.Join(feed, "missing"), "1", "00000001000000000000000B", dst); got != 255 {
		t.Errorf("a request that cannot be written: exit %d", got)
	}
	if got := run(feed, "1", "../evil", dst); got != 255 {
		t.Errorf("a name outside the grammar: exit %d", got)
	}
}

// The container owns req/ in the restored system's worst case. A link it plants for req or out must never lead the root feeder out of
// the feed, to delete or write a file of the host (P7A5-r2-6).
func TestFeederRefusesALinkedDirectory(t *testing.T) {
	for _, which := range []string{"req", "out"} {
		t.Run(which, func(t *testing.T) {
			r := newFeedRig(t, 1)
			outside := t.TempDir()
			victim := filepath.Join(outside, "000000010000000000000003")
			if err := os.WriteFile(victim, []byte("host file"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(r.dir, which)
			if err := os.RemoveAll(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, link); err != nil {
				t.Skipf("no symlinks here: %v", err)
			}
			if _, err := r.feeder().Step(context.Background()); err == nil {
				t.Fatal("a feed directory that is a link was followed")
			}
			if b, err := os.ReadFile(victim); err != nil || string(b) != "host file" {
				t.Fatalf("a file outside the feed was changed: %q %v", b, err)
			}
			ents, _ := os.ReadDir(outside)
			if len(ents) != 1 {
				t.Fatalf("something was written outside the feed: %d entries", len(ents))
			}
		})
	}
}

// A request that is a link, or a name that is not a WAL name, is removed as itself and answers nothing outside req/.
func TestFeederRemovesALinkedRequestAsALink(t *testing.T) {
	r := newFeedRig(t, 1)
	outside := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(outside, []byte("host file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(r.dir, "req", "000000010000000000000003")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if _, err := r.feeder().Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "host file" {
		t.Fatalf("the link's target was touched: %q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(r.dir, "req", "000000010000000000000003")); !os.IsNotExist(err) {
		t.Fatalf("the link stayed: %v", err)
	}
}

// drop removes the object of a line and keeps the line, as retention does.
func (r *feedRig) drop(t *testing.T, i int) {
	t.Helper()
	if err := os.Remove(filepath.Join(r.repo, "wal", "00000001", r.lines[i].Name)); err != nil {
		t.Fatal(err)
	}
}

// A line whose object is gone is answered `.none` only past what a recovery with a target was proven to read: the run 53077206699 had a
// point restore whose PostgreSQL read ahead past the end of the base, into WAL that was removed, and the feeder failed the restore.
func TestFeederAMissingObjectEndsOnlyARecoveryThatCanStillEndRight(t *testing.T) {
	base := catalog.Line{Timeline: 1}
	first := []string{segName(1, 3)}
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		plan Plan
		ends bool // `.none`; otherwise the run fails
	}{
		{"point, past the base", Plan{Timeline: 1, Base: base, Target: at, Point: true, Needed: first}, true},
		{"to a time, past the segment of the target", Plan{Timeline: 1, Base: base, Target: at, Needed: first}, true},
		{"to a time, before the target", Plan{Timeline: 1, Base: base, Target: at, Needed: []string{segName(1, 3), segName(1, 4)}}, false},
		{"point, inside the base", Plan{Timeline: 1, Base: base, Target: at, Point: true, Needed: []string{segName(1, 4)}}, false},
		// No target, so PostgreSQL would promote whatever it has: a hole must never be the quiet end of the WAL.
		{"to the end of the WAL, past what step 1 saw", Plan{Timeline: 1, Base: base, Needed: first}, false},
		{"no plan", Plan{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newFeedRig(t, 3)
			r.drop(t, 1)
			f := r.feeder()
			f.Plan = c.plan
			// The segment before it is served; reading ahead into the hole fails nothing.
			r.ask(t, segName(1, 3))
			if _, err := f.Step(context.Background()); err != nil {
				t.Fatalf("the segment before the hole: %v", err)
			}
			r.ask(t, segName(1, 4))
			_, err := f.Step(context.Background())
			_, none := r.out(segName(1, 4) + ".none")
			if c.ends {
				if err != nil || !none {
					t.Fatalf("want `.none`: %v %v", none, err)
				}
				if len(f.lost) != 1 || f.lost[0] != segName(1, 4) {
					t.Fatalf("a failed recovery would not be told: %v", f.lost)
				}
				return
			}
			if !errors.Is(err, ErrMissingWAL) || none {
				t.Fatalf("want a loud stop: `.none` %v, %v", none, err)
			}
		})
	}
}

// A history file that is gone: the base holds the one of its own timeline, one above the target only says that the number is taken, and
// one between the two is needed.
func TestFeederAMissingHistoryFileNeverFreesATimelineNumber(t *testing.T) {
	r := newFeedRig(t, 1)
	for _, tl := range []int{2, 3, 4} {
		r.lines = append(r.lines, catalog.Line{N: int64(10 + tl), Kind: catalog.KindWAL, Name: fmt.Sprintf("%08X.history.zst.age", tl), Timeline: tl})
	}
	f := r.feeder()
	f.Plan = Plan{Timeline: 3, Base: catalog.Line{Timeline: 2}, Target: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	r.ask(t, "00000002.history")
	r.ask(t, "00000004.history")
	if _, err := f.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.out("00000002.history.none"); !ok {
		t.Fatal("the base's own copy is not left to PostgreSQL")
	}
	if b, ok := r.out("00000004.history"); !ok || b != "" {
		t.Fatalf("a taken number: %q %v", b, ok)
	}
	if _, ok := r.out("00000004.history.none"); ok {
		t.Fatal("a taken timeline number was given out again")
	}
	r.ask(t, "00000003.history")
	if _, err := f.Step(context.Background()); !errors.Is(err, ErrMissingWAL) {
		t.Fatalf("the target's history: %v", err)
	}
}

// What an earlier recovery left in the feed would answer fetch.sh before the feeder does.
func TestPrepareFeedRemovesTheAnswersOfAnEarlierRecovery(t *testing.T) {
	feed := t.TempDir()
	for _, n := range []string{"out/" + segName(1, 4) + ".none", "out/" + segName(1, 3), "req/" + segName(1, 5)} {
		p := filepath.Join(feed, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := (Config{PGUID: -1}).prepareFeed(feed); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"req", "out"} {
		if ents, err := os.ReadDir(filepath.Join(feed, d)); err != nil || len(ents) != 0 {
			t.Fatalf("%s: %v %v", d, ents, err)
		}
	}
}
