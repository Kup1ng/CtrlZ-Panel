//go:build linux

package restore

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The container reads out/ as "other". A restore run from a root shell with umask 027 or 077 (a common hardening) used to make out/
// 0750 or 0700, so no published WAL file was visible and recovery waited out its 600 s and stopped. The modes are set, not masked, and
// an out/ left by an earlier try with a wrong mode is corrected (P7A5-r3-2). The umask is process-wide, so this test does not run in
// parallel with another.
func TestPrepareFeedSetsTheModesWhateverTheUmask(t *testing.T) {
	for _, mask := range []int{0o027, 0o077} {
		old := syscall.Umask(mask)
		feed := t.TempDir()
		// An earlier try left out/ closed to the container.
		if err := os.Mkdir(filepath.Join(feed, "out"), 0o700); err != nil {
			syscall.Umask(old)
			t.Fatal(err)
		}
		c := Config{PGUID: -1}
		err := c.prepareFeed(feed)
		fresh := t.TempDir()
		err2 := c.prepareFeed(fresh)
		syscall.Umask(old)
		if err != nil || err2 != nil {
			t.Fatalf("umask %#o: %v %v", mask, err, err2)
		}
		for _, dir := range []string{feed, fresh} {
			for name, want := range map[string]os.FileMode{"req": 0o700, "out": 0o755} {
				fi, err := os.Lstat(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if got := fi.Mode().Perm(); got != want {
					t.Errorf("umask %#o: %s has mode %#o, want %#o", mask, name, got, want)
				}
			}
		}
	}
}
