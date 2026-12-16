//go:build linux

package backup

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// P7B6-r1-12: the plain copy lives in a directory the clickhouse container writes, so the host reads it as hostile input. A name swapped for
// a link to a file outside the directory, or for a FIFO, ends the run with an error and puts nothing into the repository.
func TestCHRunRefusesACopySwappedForALinkOrAFIFO(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "kek_root")
	if err := os.WriteFile(secret, []byte("THE-ROOT-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"link", "fifo"} {
		r, f := chRig(t)
		f.swap = func(path string) error {
			if err := os.Remove(path); err != nil {
				return err
			}
			if name == "link" {
				return os.Symlink(secret, path)
			}
			return syscall.Mkfifo(path, 0o600)
		}
		done := make(chan error, 1)
		go func() { _, err := r.env.CHRun(testCtx()); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("%s: a swapped copy was archived", name)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the run waits on the copy for ever", name)
		}
		if len(r.lineKinds("clickhouse")) != 0 {
			t.Fatalf("%s: a line for a copy that was not a file", name)
		}
		var sb strings.Builder
		_ = filepath.WalkDir(filepath.Join(r.env.Paths.Repo, "clickhouse"), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				sb.WriteString(p + "\n")
			}
			return nil
		})
		if sb.Len() != 0 {
			t.Fatalf("%s: the repository holds %s", name, sb.String())
		}
	}
}
