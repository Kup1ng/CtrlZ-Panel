//go:build linux

package hostcli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// These tests take the host lock, which is flock and so Linux only.

func TestBundleImportLandsInTheInboxUnderItsHash(t *testing.T) {
	h := newBundleImpHost(t)
	src := h.bundle(signv1.Kind_KIND_NODE)
	if got := h.call("import", src); got != ExitOK {
		t.Fatalf("exit %d: %s", got, h.stderr.String())
	}
	raw, _ := os.ReadFile(src)
	sum := sha256.Sum256(raw)
	want := hex.EncodeToString(sum[:]) + ".ctrlz"
	if got := h.inboxNames(); len(got) != 1 || got[0] != want {
		t.Fatalf("inbox %v, want %s", got, want)
	}
	if len(h.chowned) != 1 || !strings.HasSuffix(strings.Fields(h.chowned[0])[0], ".part") || !strings.HasSuffix(h.chowned[0], " 65532:65532") {
		t.Errorf("chown calls %v, want one on the .part to 65532:65532", h.chowned)
	}
	if !strings.Contains(h.stdout.String(), want) || strings.Contains(h.stdout.String()+h.stderr.String(), bundleImpMarker) {
		t.Errorf("output %q", h.stdout.String())
	}
	// The lock is released: a second command takes it at once.
	l, err := hostlock.Acquire(context.Background(), h.lock, "x", 0)
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	l.Release()
}

func TestBundleImportRefusesAPanelBundleWithExitOne(t *testing.T) {
	h := newBundleImpHost(t)
	if got := h.call("import", h.bundle(signv1.Kind_KIND_PANEL)); got != ExitFailed || !strings.Contains(h.stderr.String(), "panel bundle is not imported") {
		t.Errorf("exit %d: %q", got, h.stderr.String())
	}
	if len(h.inboxNames()) != 0 || len(h.chowned) != 0 {
		t.Error("a refused kind reached the inbox")
	}
}

func TestBundleImportWaitsForTheLockAndNamesItsHolder(t *testing.T) {
	h := newBundleImpHost(t)
	held, err := hostlock.Acquire(context.Background(), h.lock, "ctrlz-host install", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if got := h.call("import", h.bundle(signv1.Kind_KIND_NODE)); got != ExitLockBusy || !strings.Contains(h.stderr.String(), "ctrlz-host install") {
		t.Errorf("exit %d: %q", got, h.stderr.String())
	}
	if len(h.inboxNames()) != 0 {
		t.Error("an import ran without the lock")
	}
	// verify reads only and takes no lock.
	if got := h.call("verify", h.bundle(signv1.Kind_KIND_NODE)); got != ExitOK {
		t.Errorf("verify under another command's lock: exit %d", got)
	}
}

func TestBundleImportEndsWithRestoreOpenWhileARestoreIsOpen(t *testing.T) {
	h := newBundleImpHost(t)
	if err := os.WriteFile(h.restore, []byte(`{"started_at":"2026-12-01T10:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := h.call("import", h.bundle(signv1.Kind_KIND_NODE)); got != ExitRestore {
		t.Errorf("exit %d, want %d", got, ExitRestore)
	}
	if len(h.inboxNames()) != 0 {
		t.Error("an import ran over an open restore")
	}
}

func TestBundleImportRefusesWhenTheDiskLacksRoom(t *testing.T) {
	h := newBundleImpHost(t)
	h.free = 1 << 20 // below 10 percent of the 2 TiB filesystem
	if code := h.call("import", h.bundle(signv1.Kind_KIND_NODE)); code != ExitFailed {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "not enough free space") || len(h.inboxNames()) != 0 || len(h.chowned) != 0 {
		t.Errorf("stderr %q, inbox %v, chown %v", h.stderr.String(), h.inboxNames(), h.chowned)
	}
}

// The inbox of a held panel (root:65532 0750, Plan.md D109) takes no file by hand: the worker could read it and never remove it. Mutation:
// the command calling the seam of the install instead of Import, or an exit 0.
func TestBundleImportRefusesAHeldInbox(t *testing.T) {
	h := newBundleImpHost(t)
	h.inboxUID = 0
	if err := os.Chmod(h.inbox, 0o750); err != nil {
		t.Fatal(err)
	}
	if got := h.call("import", h.bundle(signv1.Kind_KIND_NODE)); got != ExitFailed || !strings.Contains(h.stderr.String(), "nothing was copied") {
		t.Errorf("exit %d: %q", got, h.stderr.String())
	}
	if len(h.inboxNames()) != 0 || len(h.chowned) != 0 || h.stdout.Len() != 0 {
		t.Errorf("a refused import reached the inbox %v, chown %v, or said %q", h.inboxNames(), h.chowned, h.stdout.String())
	}
	// verify reads only and says nothing about the inbox.
	if got := h.call("verify", h.bundle(signv1.Kind_KIND_NODE)); got != ExitOK {
		t.Errorf("verify on a held host: exit %d", got)
	}
}
