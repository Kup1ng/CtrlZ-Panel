//go:build unix

package hubinstall

import (
	"errors"
	"fmt"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// within runs f and fails the test when it has not returned in ten seconds: a reader that opens a FIFO without O_NONBLOCK never does.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return: a FIFO in the bundles directory hung the reader", what)
	}
}

// replaceWithFifo removes p and makes a FIFO in its place, the way a compromised worker can in a directory it writes.
func replaceWithFifo(t *testing.T, p string) {
	t.Helper()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := mkfifo(p); err != nil {
		t.Skipf("no FIFO on this file system: %v", err)
	}
}

// O2b-r1-4 (p6-ops 6.2 item 8): the hub reads the directory the worker writes through one os.Root, opens files O_NOFOLLOW|O_NONBLOCK and
// takes only regular files; a link that leaves the tree is refused by os.Root.
//
// Fails if: a read opens a file with os.Open (a FIFO blocks it for good, and loadRoot did so while it held the mutex of every request).
func TestAFifoOrALinkInTheBundlesDirectoryDoesNotHangOrLeadTheHub(t *testing.T) {
	now := time.Now()
	newHub := func(t *testing.T) (h *Handler, bundles, trust string) {
		t.Helper()
		bundles, trust = t.TempDir(), t.TempDir()
		writeBundle(t, bundles, now)
		rj, err := os.ReadFile(filepath.Join(bundles, "root.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(trust, "root.json"), rj, 0o644); err != nil {
			t.Fatal(err)
		}
		return New(Config{BundlesDir: bundles, TrustDir: trust, Now: func() time.Time { return now }}), bundles, trust
	}

	t.Run("a FIFO as the manifest", func(t *testing.T) {
		h, bundles, _ := newHub(t)
		replaceWithFifo(t, filepath.Join(bundles, "node", "1", "manifest.json"))
		within(t, "OpenBundleFile", func() {
			if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "manifest.json"); !errors.Is(err, ErrNoFile) {
				t.Errorf("err = %v, want ErrNoFile", err)
			}
		})
	})
	t.Run("a FIFO as the root, and the mutex stays free", func(t *testing.T) {
		h, _, trust := newHub(t)
		replaceWithFifo(t, filepath.Join(trust, "root.json"))
		within(t, "loadRoot", func() {
			if _, _, err := h.loadRoot(); err == nil {
				t.Error("a FIFO was read as a root")
			}
		})
		within(t, "a second loadRoot", func() { _, _, _ = h.loadRoot() })
	})
	t.Run("a FIFO as a listed file", func(t *testing.T) {
		h, bundles, _ := newHub(t)
		if f, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "manifest.json"); err != nil { // the manifest is verified and cached
			t.Fatal(err)
		} else {
			f.Close()
		}
		replaceWithFifo(t, filepath.Join(bundles, "node", "1", "bin", "x"))
		within(t, "OpenBundleFile", func() {
			if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "bin/x"); !errors.Is(err, ErrNoFile) {
				t.Errorf("err = %v, want ErrNoFile", err)
			}
		})
	})
	t.Run("a link out of the tree as a listed file", func(t *testing.T) {
		h, bundles, _ := newHub(t)
		x := filepath.Join(bundles, "node", "1", "bin", "x")
		body, err := os.ReadFile(x)
		if err != nil {
			t.Fatal(err)
		}
		// The file the link names holds the same bytes, so only where it is can refuse it. (A link that stays inside the tree is followed by
		// os.Root, and the node checks every file against the manifest it signed.)
		outside := filepath.Join(t.TempDir(), "z")
		if err := os.WriteFile(outside, body, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(x); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, x); err != nil {
			t.Skipf("no symlinks here: %v", err)
		}
		if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "bin/x"); !errors.Is(err, ErrNoFile) {
			t.Errorf("a link out of the tree was served: %v", err)
		}
	})
	t.Run("a link as the bundle directory", func(t *testing.T) {
		h, bundles, _ := newHub(t)
		other := t.TempDir()
		if err := os.Rename(filepath.Join(bundles, "node", "1"), filepath.Join(other, "1")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(other, "1"), filepath.Join(bundles, "node", "1")); err != nil {
			t.Skipf("no symlinks here: %v", err)
		}
		if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "manifest.json"); !errors.Is(err, ErrNoFile) {
			t.Errorf("a bundle behind a link out of the tree was served: %v", err)
		}
	})
}

// mkfifo makes a FIFO with the host's mkfifo (no shell, a path in t.TempDir): syscall is not allowed in a test file, since it can start
// any program, and the lint that says so lists this file for mkfifo.
func mkfifo(p string) error {
	if _, err := exec.LookPath("mkfifo"); err != nil {
		return err
	}
	out, err := exec.Command("mkfifo", "--", filepath.ToSlash(p)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("mkfifo: %w: %s", err, out)
	}
	return nil
}
