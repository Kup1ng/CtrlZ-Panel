package hostops

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// leafBefore puts the leaf the old hub left where the new one keeps it, an hour old by the rig's clock.
func (h *windowRig) leafBefore() (leaf, mark string) {
	h.t.Helper()
	leaf = filepath.Join(h.wenv.Host.Chrony, "ctrlz-nts", "nts.crt")
	writeAt(h.t, leaf, "leaf")
	at := h.now.Add(-time.Hour)
	if err := os.Chtimes(leaf, at, at); err != nil {
		h.t.Fatal(err)
	}
	return leaf, ntsMark(filepath.Join(h.env.Paths.Opt, "releases", "26.12.1"))
}

// A converted panel's chrony reads the leaf of the release's hub at once and not at the next renewal: it is restarted after the hub
// is up and checked, and marked. The mark is a file the release's manifest does not name, and the finish verifies that release.
// Mutations: no restart; a restart before the hub runs; no mark; a kept release with the mark refused.
func TestAdoptRestartsChronyOnTheNewHubsLeaf(t *testing.T) {
	h := newWindowRig(t)
	leaf, mark := h.leafBefore()
	h.start()
	if err, _ := h.job(0); err != nil {
		t.Fatalf("job: %v\n%s", err, strings.Join(h.window, "\n"))
	}
	h.adopted("run")
	apps := slices.Index(h.window, "upgrade apps")
	if apps < 0 || !slices.Contains(h.window[apps:], "systemctl restart chrony.service") {
		t.Fatalf("no restart of chrony after the hub:\n%s", strings.Join(h.window, "\n"))
	}
	m, err := os.Stat(mark)
	if err != nil {
		t.Fatal(err)
	}
	l, err := os.Stat(leaf)
	if err != nil || !m.ModTime().After(l.ModTime()) {
		t.Fatalf("the mark is not newer than the leaf: %v", err)
	}
}

// NTS is no part of the conversion: a chrony that does not restart is told, and the run ends adopted. Mutation: the step returns it.
func TestAdoptGoesOnWhenChronyDoesNotRestart(t *testing.T) {
	h := newWindowRig(t)
	_, mark := h.leafBefore()
	out := &bytes.Buffer{}
	h.wenv.Out = out
	h.start()
	h.broken = "chrony"
	if err, _ := h.job(0); err != nil {
		t.Fatalf("job: %v\n%s", err, out)
	}
	h.broken = ""
	h.adopted("run")
	if !strings.Contains(out.String(), "adopt: warning: chrony did not restart") {
		t.Errorf("no warning:\n%s", out)
	}
	if _, err := os.Lstat(mark); err == nil {
		t.Error("a chrony that did not restart was marked")
	}
}

// A run that fails at the commit, after chrony's restart, goes back whole: chrony is restarted on the old files and the mark, a claim
// about the release's leaf, goes. Mutation: the way back leaves the mark.
func TestAdoptWayBackUndoesTheRestartOfChrony(t *testing.T) {
	h := newWindowRig(t)
	_, mark := h.leafBefore()
	before := h.hostFiles()
	lock, refused := h.wenv.storeLock, false
	h.wenv.storeLock = func(ctx context.Context) (func(), error) {
		// The first write of adopt.json with the mark there is that of step 11.
		if _, err := os.Lstat(mark); err == nil && !refused {
			refused = true
			return nil, errBroken
		}
		return lock(ctx)
	}
	h.start()
	if err, _ := h.job(0); err == nil || !refused {
		t.Fatalf("the run did not fail after chrony's restart: %v", err)
	}
	h.back()
	h.wentBack("commit", before)
	if !slices.Contains(h.window, "systemctl restart chrony.service") {
		t.Error("the way back did not restart chrony")
	}
	if _, err := os.Lstat(mark); err == nil {
		t.Error("the mark stayed")
	}
}

// The mark is let through as an empty plain file and nothing else: a link in its place could name any file of the host, an empty one too.
// Mutation: VerifyKept asks os.Stat, which follows the link, so a link to an empty file passes for the mark.
func TestKeptReleaseRefusesALinkAsTheChronyMark(t *testing.T) {
	tk := newTreeKit(t)
	k := tk.stage(t, "26.11.0", time.Hour, 1, 0)
	mark := ntsMark(k.Dir)
	if err := os.MkdirAll(filepath.Dir(mark), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"empty": "", "full": "x"} {
		target := filepath.Join(t.TempDir(), name)
		writeAt(t, target, content)
		_ = os.Remove(mark)
		if err := os.Symlink(target, mark); err != nil {
			t.Skipf("no symbolic link can be made here: %v", err)
		}
		if err := tk.tree.VerifyKept(k); !errors.Is(err, ErrReleaseNotKept) || !strings.Contains(err.Error(), ntsMarkInRelease+" is not a plain file") {
			t.Errorf("a link to the %s file at the mark: %v", name, err)
		}
	}
}

// `install` and `adopt` leave the mark of chrony's start in the release, which its manifest does not name. That one file, empty, is
// no change of the release: refused, it closes the way back to it. Anything else there still is. Mutations: no exemption; one without
// the size; one for the whole nts-mark directory.
func TestKeptReleaseWithTheChronyMark(t *testing.T) {
	tk := newTreeKit(t)
	k := tk.stage(t, "26.11.0", time.Hour, 1, 0)
	mark := ntsMark(k.Dir)
	writeAt(t, mark, "")
	if err := tk.tree.VerifyKept(k); err != nil {
		t.Fatalf("a release with the mark: %v", err)
	}
	writeAt(t, mark, "x")
	if err := tk.tree.VerifyKept(k); err == nil {
		t.Error("a mark that holds something passed")
	}
	writeAt(t, mark, "")
	writeAt(t, filepath.Join(filepath.Dir(mark), "other"), "")
	if err := tk.tree.VerifyKept(k); err == nil {
		t.Error("another file beside the mark passed")
	}
}
