package hostcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// Tests of the fixes of the last C1R review: the --last anchor kept across --resume (F1), the preflight on a new server (F3), and the end-to-end paths
// that hold them (F7). They drive restoreFull itself, over a real signed catalog, with a Host that only records the lines it was built from.

type r6Lock struct{ mu sync.Mutex }

func (l *r6Lock) Lock(context.Context) (func(), error) { l.mu.Lock(); return l.mu.Unlock, nil }

// lineHost is a restore.Host that is never called: the run is expected to stop at step 1, and the lines it was built from are what the test reads.
type lineHost struct {
	restore.Host
}

// anchoredChain writes a chain of five signed gap lines into the repository of e, the way the real writer does, and returns the verify key file and the
// anchor of line 3 together with the hash of line 5 (the line a thief appended after it, signed with the same sign.key).
func anchoredChain(t *testing.T, e Env) (verifyKey string, anchor3 string, anchor5 string) {
	t.Helper()
	repo := e.Backup.Paths.Repo
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	s, err := catalog.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	w := &catalog.Writer{Dir: repo, Signer: s, Lock: &r6Lock{}, Now: func() time.Time { return now }, Mode: 0o640}
	for i := 0; i < 5; i++ {
		if _, err := w.Append(context.Background(), catalog.Line{Kind: catalog.KindGap, Time: now.Format(catalog.TimeLayout), SysID: "7512345678901234567", Reason: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	verifyKey = filepath.Join(t.TempDir(), "verify.pub")
	if err := os.WriteFile(verifyKey, []byte(s.PublicText()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := catalog.ReadFiles(repo)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := catalog.Verify(files, []ed25519.PublicKey{s.Public()}, nil)
	if err != nil || len(chain.Lines) != 5 {
		t.Fatalf("the test's chain: %v", err)
	}
	return verifyKey, "3:" + chain.Hashes[2], "5:" + chain.Hashes[4]
}

// runFull parses the flags and runs restoreFull itself (no lock: the command wrapper is not the subject). built is the number of lines the Host was
// made from, or -1 when no host was built, which is the case of a refusal before the chain is read.
func runFull(t *testing.T, e Env, args ...string) (code int, built int, errText string) {
	t.Helper()
	var out, errb bytes.Buffer
	e.Stdout, e.Stderr, e.Stdin = &out, &errb, strings.NewReader("")
	rf, c := parseRestoreFull(e, args)
	if rf == nil {
		t.Fatalf("flags %v: exit %d", args, c)
	}
	built = -1
	d := RestoreDeps{
		Host: func(_ *backup.Env, lines []catalog.Line, _ io.Writer) restore.Host {
			built = len(lines)
			return &lineHost{}
		},
		Identities: func(string, io.Reader) ([]age.Identity, error) { return nil, nil },
	}
	return restoreFull(context.Background(), e, d, rf), built, errb.String()
}

// TestResumeReadsTheChainWithTheAnchorOfTheRun (F1, F7): a run started with --last 3 and stopped is resumed without the flag, and still reads three lines; the
// forged lines 4 and 5 that a thief signed with the stolen sign.key do not come back. A resume that gives another --last, or gives one to a run that had none,
// is refused before the chain is read. Mutation: the old code verified a resume with whatever was typed, so `built` is 5 in the second case (fails the
// first comparison), and the refusals ran on (built is 3 or 5, not -1).
func TestResumeReadsTheChainWithTheAnchorOfTheRun(t *testing.T) {
	e, ops := restoreEnv(t)
	vk, a3, a5 := anchoredChain(t, e)

	// The first run: the anchor cuts the chain at line 3 (the run stops at step 1 here, which is enough: it is the chain the plan is made from).
	if code, built, _ := runFull(t, e, "--last", a3, "--verify-key", vk); code != ExitFailed || built != 3 {
		t.Fatalf("a fresh run with the anchor: exit %d, %d lines", code, built)
	}
	// What Start leaves behind, with the anchor in it.
	if err := restore.Save(restore.Path(ops), restore.State{StartedAt: "2026-12-01T10:00:00Z", Step: 1, Last: a3}); err != nil {
		t.Fatal(err)
	}
	// The resume without --last reads the same three lines.
	if code, built, _ := runFull(t, e, "--resume", "--verify-key", vk); code != ExitFailed || built != 3 {
		t.Fatalf("a resume without the flag: exit %d, %d lines (the anchor was forgotten)", code, built)
	}
	// The same flag typed again is fine.
	if _, built, _ := runFull(t, e, "--resume", "--last", a3, "--verify-key", vk); built != 3 {
		t.Fatalf("a resume with the same anchor: %d lines", built)
	}
	// Another anchor, even a valid one of the same chain, is refused: the plan was made from line 3.
	if code, built, msg := runFull(t, e, "--resume", "--last", a5, "--verify-key", vk); code != ExitUsage || built != -1 || !strings.Contains(msg, "--last differs") {
		t.Fatalf("another anchor: exit %d, built %d, %q", code, built, msg)
	}
	// A run that began without an anchor is not narrowed by one on the resume.
	if err := restore.Save(restore.Path(ops), restore.State{StartedAt: "2026-12-01T10:00:00Z", Step: 1}); err != nil {
		t.Fatal(err)
	}
	if code, built, _ := runFull(t, e, "--resume", "--last", a3, "--verify-key", vk); code != ExitUsage || built != -1 {
		t.Fatalf("an anchor on a run that had none: exit %d, built %d", code, built)
	}
	// And the run that had none reads all five lines, as before.
	if _, built, _ := runFull(t, e, "--resume", "--verify-key", vk); built != 5 {
		t.Fatalf("a resume of a run with no anchor: %d lines", built)
	}
}

// TestAnchorIsFormattedAndParsedBack: restore.json keeps the anchor in the text form parseLast reads.
func TestAnchorIsFormattedAndParsedBack(t *testing.T) {
	h := strings.Repeat("c", 64)
	a, err := parseLast("12:" + h)
	if err != nil || formatLast(a) != "12:"+h || formatLast(nil) != "" {
		t.Fatalf("%v %q", err, formatLast(a))
	}
	if _, err := resumeAnchor("", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := resumeAnchor("garbage", nil); err == nil {
		t.Error("a bad anchor in restore.json was accepted")
	}
	if got, err := resumeAnchor("12:"+h, nil); err != nil || got.N != 12 {
		t.Fatalf("%+v %v", got, err)
	}
}

// TestPreflightMeasuresADiskOnANewServer (F3): the data directory of a new server does not exist (`install --restore` never ran the stack, and the pgdata
// volume is made by Compose on its first `up`), and statfs fails on a path that is not there. The preflight measures the nearest directory that does exist.
// Mutation: the old code passed the missing directory to FreeBytes, so the stub below fails and the run is refused with "could not be measured".
func TestPreflightMeasuresADiskOnANewServer(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	p := restore.Plan{Newest: now.Add(-time.Hour), To: now.Add(-time.Hour), Base: catalog.Line{N: 3, Size: 1 << 20}}
	var asked string
	d := okDeps(false)
	d.FreeBytes = func(path string) (uint64, error) {
		asked = path
		if _, err := os.Stat(path); err != nil {
			return 0, err // what syscall.Statfs does
		}
		return 500 << 30, nil
	}
	if pr := preflightProblems(p, d, now, now.Add(-time.Hour), false); len(pr) != 0 {
		t.Fatalf("a new server was refused: %v", pr)
	}
	if asked == "" {
		t.Fatal("the disk was not measured")
	}
}

func TestExistingAncestorWalksUpToADirectoryThatExists(t *testing.T) {
	root := t.TempDir()
	if got := existingAncestor(filepath.Join(root, "volumes", "pgdata", "_data")); got != root {
		t.Errorf("a missing path: %q, want %q", got, root)
	}
	if got := existingAncestor(root); got != root {
		t.Errorf("an existing path: %q", got)
	}
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := existingAncestor(filepath.Join(root, "a", "b", "c", "d")); got != filepath.Join(root, "a", "b") {
		t.Errorf("one level deep: %q", got)
	}
	if got := existingAncestor(filepath.Join(root, "x", "..", "a", "zzz")); got != filepath.Join(root, "a") {
		t.Errorf("a cleaned path: %q", got)
	}
}
