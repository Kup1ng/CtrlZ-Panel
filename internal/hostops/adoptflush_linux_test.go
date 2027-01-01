package hostops

import (
	"os"
	"path/filepath"
	"testing"
)

// The way back sets the mode of the node file, which lies in a directory the worker writes. A link there must not have root change a
// file outside that directory, here or in setOwnerMode, which reaches the mode by setMode alone. Mutation: os.Chmod by name.
func TestSetModeStaysInItsDirectory(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(t.TempDir(), "of-root"), filepath.Join(dir, "nodes.json")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	mode := func() os.FileMode {
		fi, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	if err := setMode(link, 0o644); err == nil || mode() != 0o600 {
		t.Errorf("through a link: %v, mode %o", err, mode())
	}
	if err := setMode(target, 0o640); err != nil || mode() != 0o640 {
		t.Errorf("a file: %v, mode %o", err, mode())
	}
	if err := setMode(dir, 0o750); err != nil {
		t.Errorf("a directory: %v", err)
	}
}
