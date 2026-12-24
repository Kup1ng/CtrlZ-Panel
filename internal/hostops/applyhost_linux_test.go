//go:build linux

package hostops

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func asOwner(t *testing.T, uid int) {
	t.Helper()
	prev := fileOwner
	fileOwner = func(os.FileInfo) (int, int, bool) { return uid, uid, true }
	t.Cleanup(func() { fileOwner = prev })
}

// A tool at its place that is a link to the release's own bytes is replaced by a file: after `adopt`, root runs that place from a
// timer, and the copy behind the link is deleted some day. Mutations: an early return that follows links, or that looks at the
// bytes alone.
func TestApplyHostReplacesALinkedTool(t *testing.T) {
	asOwner(t, 0)
	hp := scratchHostPaths(t)
	staged := filepath.Join(t.TempDir(), "ctrlz")
	writeAt(t, staged, "tool")
	if err := os.Chmod(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(hp.Tool), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(staged, hp.Tool); err != nil {
		t.Fatal(err)
	}
	if err := ApplyHost(context.Background(), ApplyHostInput{HostDir: releaseHost(t, "tool"), Paths: hp, Run: wrapRun{&recRun{}}}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(hp.Tool); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o755 {
		t.Errorf("the tool's place: %v, %v", fi, err)
	}
}

// A file with the right bytes and mode that is not root's is written anew, and one that is root's is left alone. Mutations: the
// owner not looked at (in mkdirWrite or in the firewall run's keepFile), or every file written again.
func TestAFileThatIsNotRootsIsWrittenAnew(t *testing.T) {
	writers := map[string]func(p string) error{
		"mkdirWrite": func(p string) error { return mkdirWrite(p, []byte("x"), 0o644) },
		"keepFile": func(p string) error {
			(&applyRun{}).keepFile(p, []byte("x"), 0o644, "file")
			return nil
		},
	}
	for name, write := range writers {
		for _, uid := range []int{0, 1000} {
			asOwner(t, uid)
			p := filepath.Join(t.TempDir(), "f")
			writeAt(t, p, "x")
			if err := os.Chmod(p, 0o644); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := write(p); err != nil {
				t.Fatal(err)
			}
			after, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if kept := os.SameFile(before, after); kept != (uid == 0) {
				t.Errorf("%s over a file of uid %d: kept %v", name, uid, kept)
			}
		}
	}
}
