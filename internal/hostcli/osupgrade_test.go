package hostcli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

type neverRun struct{ t *testing.T }

func (n neverRun) Run(context.Context, string, ...string) ([]byte, error) {
	n.t.Error("a program was started")
	return nil, nil
}

func (n neverRun) RunStdin(context.Context, io.Reader, string, ...string) ([]byte, error) {
	n.t.Error("a program was started")
	return nil, nil
}

// `os` is a command of the table with its own usage, and `os upgrade` is a guarded command: a caller that is not root on Ubuntu 24.04
// is refused before any program starts.
// Mutation: putting notBuilt back in the table answers ExitNotBuilt to both; calling hostops.OSUpgrade outside guarded() starts a
// program for the non-root caller.
func TestOSIsInTheCommandTable(t *testing.T) {
	var stderr bytes.Buffer
	e := Env{
		Stdout: &bytes.Buffer{}, Stderr: &stderr, Now: func() time.Time { return time.Unix(1, 0) },
		Facts: func() hostcheck.Facts {
			return hostcheck.Facts{Euid: 1000, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
		},
		LockPath: t.TempDir() + "/lock", RestorePath: t.TempDir() + "/restore.json", TrustDir: t.TempDir(), SecretsDir: t.TempDir(),
	}
	e.Ops.Run = neverRun{t}
	for _, args := range [][]string{{"os"}, {"os", "upgrade"}, {"os", "install", "f"}, {"os", "upgrade", "--force"}, {"os", "upgrade", "a", "b"}, {"os", "upgrade", "--repair"}, {"os", "upgrade", "--yes"}} {
		stderr.Reset()
		if got := Run(context.Background(), args, e); got != ExitUsage || !strings.Contains(stderr.String(), osUpUsage) {
			t.Errorf("%v: exit %d, %q", args, got, stderr.String())
		}
	}
	stderr.Reset()
	if got := Run(context.Background(), []string{"os", "upgrade", "set.ctrlz", "--repair", "--yes"}, e); got == ExitUsage {
		t.Errorf("the flags of os upgrade are refused: %q", stderr.String())
	}
	stderr.Reset()
	if got := Run(context.Background(), []string{"os", "upgrade", "set.ctrlz"}, e); got == ExitOK || got == ExitUsage || got == ExitNotBuilt || !strings.Contains(stderr.String(), "os upgrade") {
		t.Errorf("a non-root caller: exit %d, %q", got, stderr.String())
	}
}

// testdata/apply-debs.sh is the script an os set carries: packaging/install/apply-debs.sh of the Node repository, which owns it, at
// the commit below. It is a copy only so a test can run it; a set the release tool builds takes the file from the Node checkout.
// A change of the script is copied here with its new hash and commit, and never edited here.
const (
	applyDebsCommit = "878946cc9ecb15f2d0661c8fa50e29e90387c78d"
	applyDebsSHA256 = "37d813d6b759f8748df6061475dba1f702a487f886bae39771fea19ed7f0e576"
)

// The hash holds the copy to what it was taken from, wherever the tests run. Mutations: an edit of the copy, or a copy taken from
// somewhere else.
func TestApplyDebsCopyHasThePinnedHash(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "apply-debs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != applyDebsSHA256 {
		t.Errorf("testdata/apply-debs.sh has sha256 %s, want that of Node %s", got, applyDebsCommit)
	}
}

// That the copy is still what the Node carries is seen only where a Node checkout is there to read: CTRLZ_NODE_DIR, or the one beside
// this repository. It has no build tag, since the machines that have both checkouts are not the Linux ones.
//
// Mutation: a script the Node has changed since.
func TestApplyDebsCopyIsThePinnedNodeFile(t *testing.T) {
	node := os.Getenv("CTRLZ_NODE_DIR")
	if node == "" {
		node = filepath.Join(mainCheckout(t, filepath.Join("..", "..")), "..", "Ctrl Z Node")
		if _, err := os.Stat(node); err != nil {
			msg := "no Node checkout beside this repository (CTRLZ_NODE_DIR names another): the copy is not compared with the Node's file"
			// GitHub checks out the one repository, and its shards fail on a skip they do not know. The hash test holds the copy there.
			if os.Getenv("GITHUB_ACTIONS") == "true" {
				t.Log(msg)
				return
			}
			t.Skip(msg)
		}
	}
	ours, err := os.ReadFile(filepath.Join("testdata", "apply-debs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := os.ReadFile(filepath.Join(node, "packaging", "install", "apply-debs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ours, theirs) {
		t.Errorf("testdata/apply-debs.sh is not the Node's packaging/install/apply-debs.sh: copy it here with its new hash and commit")
	}
}

// mainCheckout is the checkout the repository at root belongs to. A linked worktree lies elsewhere, so what stands beside the repository
// does not stand beside it: its `.git` file names its git directory, whose `commondir` names the repository's own.
func mainCheckout(t *testing.T, root string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, ".git"))
	if err != nil {
		return root // a directory, or no git at all
	}
	dir, linked := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
	if !linked {
		return root
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	common, err := os.ReadFile(filepath.Join(dir, "commondir"))
	if err != nil {
		return root
	}
	d := strings.TrimSpace(string(common))
	if !filepath.IsAbs(d) {
		d = filepath.Join(dir, d)
	}
	return filepath.Dir(d)
}
