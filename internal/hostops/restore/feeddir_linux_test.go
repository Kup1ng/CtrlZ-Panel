//go:build linux

package restore

import (
	"os"
	"path/filepath"
	"testing"
)

// The container reads out/ as "other". A restore run from a root shell with umask 027 or 077 (a common hardening) used to make out/
// 0750 or 0700, so no published WAL file was visible and recovery waited out its 600 s and stopped. The modes are set by chmod and not
// left to the umask, and a directory left by an earlier try with a wrong mode is corrected (P7A5-r3-2). The test makes the wrong
// modes itself instead of setting the process umask, since syscall is not allowed in a test file (the escape-hatch lint): a directory
// that Mkdir made under a strict umask has exactly the modes planted here.
func TestPrepareFeedSetsTheModesWhateverTheyWere(t *testing.T) {
	for _, wrong := range []os.FileMode{0o700, 0o750, 0o777} {
		feed := t.TempDir()
		for _, name := range []string{"req", "out"} {
			p := filepath.Join(feed, name)
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, wrong); err != nil {
				t.Fatal(err)
			}
		}
		fresh := t.TempDir()
		c := Config{PGUID: -1}
		if err := c.prepareFeed(feed); err != nil {
			t.Fatalf("mode %#o: %v", wrong, err)
		}
		if err := c.prepareFeed(fresh); err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{feed, fresh} {
			for name, want := range map[string]os.FileMode{"req": 0o700, "out": 0o755} {
				fi, err := os.Lstat(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if got := fi.Mode().Perm(); got != want {
					t.Errorf("start mode %#o: %s has mode %#o, want %#o", wrong, name, got, want)
				}
			}
		}
	}
}
