//go:build linux

package backup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
			return mkfifo(path)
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

// mkfifo makes a FIFO with the host's mkfifo (no shell, a path in t.TempDir): syscall is not allowed in a test file, since it can start any
// program, and the lint that says so lists this file for mkfifo.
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

// BACKUPFIX-S1-1: the pull account writes the directory of its ack file, and root reads it every minute. A FIFO there is refused at once.
//
// Mutation: readNoLink opening without untrustedOpenFlags; the open then waits for a writer that never comes and the minute run hangs.
func TestReadAckDoesNotWaitOnAFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ack")
	if err := mkfifo(path); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readNoLink(path); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was read as the ack file")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the read of the ack file waits on a FIFO")
	}
}
