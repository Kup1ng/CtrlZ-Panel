//go:build unix

package bundleroot

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Fails if: a file is opened without O_NONBLOCK (a FIFO planted by the worker blocks the open for good), or a FIFO is read as a file.
func TestAFifoIsRefusedAndNeverBlocks(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "root.json"), 0o644); err != nil {
		t.Skipf("no FIFO on this file system: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "d", "x"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		tr := New(dir)
		if _, err := tr.ReadFile("root.json", 100); err == nil {
			t.Error("a FIFO was read as a file")
		}
		if _, err := tr.ReadFile("d/x", 100); err == nil {
			t.Error("a FIFO below a directory was read as a file")
		}
		if _, err := tr.ReadDir("root.json"); err == nil {
			t.Error("a FIFO was listed as a directory")
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a FIFO blocked the reader")
	}
}

// Fails if: a link that leaves the tree is followed.
func TestALinkOutOfTheTreeIsNotFollowed(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "f")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "d")); err != nil {
		t.Fatal(err)
	}
	tr := New(dir)
	if b, err := tr.ReadFile("f", 100); err == nil {
		t.Errorf("a link out of the tree was read: %q", b)
	}
	if b, err := tr.ReadFile("d/secret", 100); err == nil {
		t.Errorf("a file below a directory link out of the tree was read: %q", b)
	}
	if _, err := tr.ReadDir("d"); err == nil {
		t.Error("a directory link out of the tree was listed")
	}
}
