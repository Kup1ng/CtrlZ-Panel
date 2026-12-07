//go:build unix

package updates_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// The inbox is a place an upload or a person can plant anything in (p6-ops 6.2 item 2): none of these may be followed, waited on or
// imported, and none may stop the next good file.

func TestALinkInTheInboxIsRemovedAndItsTargetIsNeitherReadNorTouched(t *testing.T) {
	k := newKit(t, nil)
	outside := filepath.Join(t.TempDir(), "outside.ctrlz")
	a := k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1)
	if err := os.WriteFile(outside, a, 0o644); err != nil {
		t.Fatal(err)
	}
	// The name is the hash of the target's bytes, so only the link check can refuse it.
	name := k.put(a)
	if err := os.Remove(filepath.Join(k.inbox, name)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(k.inbox, name)); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	k.tick()
	if len(k.db.bundles) != 0 {
		t.Fatal("a file reached through a link was imported")
	}
	if len(k.inboxNames()) != 0 {
		t.Fatalf("the link stays: %v", k.inboxNames())
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("the target of the link was removed")
	}
}

func TestAFifoInTheInboxDoesNotHangThePass(t *testing.T) {
	k := newKit(t, nil)
	name := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	if err := os.Remove(filepath.Join(k.inbox, name)); err != nil {
		t.Fatal(err)
	}
	if err := mkfifo(filepath.Join(k.inbox, name)); err != nil {
		t.Skipf("no fifo here: %v", err)
	}
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "y"}, 0, 1))
	done := make(chan struct{})
	go func() { defer close(done); k.tick() }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the pass is blocked on a FIFO")
	}
	if _, ok := k.db.bundle("node", 202612041300); !ok {
		t.Fatal("the good file after the FIFO was not imported")
	}
	for _, n := range k.inboxNames() {
		if n == name {
			t.Fatal("the FIFO stays in the inbox")
		}
	}
}

func TestALinkWhereAKindDirectoryShouldBeIsRemovedAndNothingOutsideIsTouched(t *testing.T) {
	k := newKit(t, nil)
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "999"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(k.bundles, "node")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	k.tick()
	if _, err := os.Stat(filepath.Join(outside, "999")); err != nil {
		t.Fatalf("the start removed a directory outside the bundles tree: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(k.bundles, "node")); err == nil {
		t.Fatal("the link stays where the tree of a kind should be")
	}
}

func TestPublishRefusesALinkInTheDirectory(t *testing.T) {
	k := newKit(t, nil)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := publishDir(t, map[string]string{"asn.mmdb": "x"})
	if err := os.Symlink(secret, filepath.Join(dir, "country.mmdb")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if _, err := k.eng.Publish(t.Context(), signv1.Kind_KIND_GEOIP, dir, nil); err == nil {
		t.Fatal("a link in the directory was published")
	}
	if len(k.db.bundles) != 0 || !k.stagingEmpty() {
		t.Fatal("a refused publish left a row or files")
	}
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
