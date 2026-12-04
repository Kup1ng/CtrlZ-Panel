package hub

import (
	"path/filepath"
	"testing"
)

// HA-r1-1: the mark directory is beside the NTS directory whatever way the operator spells it, and never inside it or in the working directory.
func TestNTSMarkDirIsBesideTheNTSDirectory(t *testing.T) {
	root := t.TempDir() // absolute on every host, unlike a bare /var path on Windows
	want := filepath.Join(root, "nts-mark")
	for _, in := range []string{filepath.Join(root, "nts"), filepath.Join(root, "nts") + string(filepath.Separator), filepath.Join(root, ".", "nts", "")} {
		if got := ntsMarkDir(in); got != want {
			t.Errorf("ntsMarkDir(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"nts", "./nts", "a/b/nts"} {
		if got := ntsMarkDir(in); got != "" {
			t.Errorf("ntsMarkDir(%q) = %q, want no mark directory for a relative NTS directory", in, got)
		}
	}
}
