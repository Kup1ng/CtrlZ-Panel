//go:build linux

package restore

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestMakeParentMakesEveryDirectoryItCreatedReadableUnderARestrictiveUmask (C1R-R3-2): on a new server the volume directories `ctrlz_pgdata` and `_data` are made by
// the same MkdirAll as the version directory. Root's umask is often 077 (the host scripts set it), and the postgres container, uid 999, cannot enter a 0700 `_data`,
// which is the root of its volume. Every directory the call made is 0755; one that was there is left as it is. Mutation: chmod of the leaf only leaves the two above it
// at 0700.
func TestMakeParentMakesEveryDirectoryItCreatedReadableUnderARestrictiveUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root := t.TempDir()
	existing := filepath.Join(root, "volumes")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(existing, "ctrlz_pgdata", "_data", "18")
	if err := makeParent(leaf); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{leaf, filepath.Dir(leaf), filepath.Dir(filepath.Dir(leaf))} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v", d, fi, err)
		}
	}
	if fi, err := os.Stat(existing); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("a directory that was there was changed: %v %v", fi, err)
	}
}
