package restore

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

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
	s := string(FetchScript)
	for _, want := range []string{"$dir/req/$f", ".none", "case \"$f\" in", "exit 1"} {
		if !strings.Contains(s, want) {
			t.Errorf("fetch.sh lacks %q", want)
		}
	}
}
