package hubinstall

import (
	"bytes"
	"errors"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// O2b-r1-3: the root is the trust anchor of every new node, so it is read from the trust directory, which no container writes, and never
// from the bundles directory, which the worker writes (p6-ops 3.3). A worker that put its own root.json and a bundle signed by it into
// /srv/ctrlz/bundles must not become what a new node trusts.
//
// Fails if: loadRoot reads root.json from BundlesDir (the forged root is served and the forged bundle verifies).
func TestTheRootIsReadFromTheTrustDirNotTheBundlesDir(t *testing.T) {
	now := time.Now()
	bundles := t.TempDir()
	writeBundle(t, bundles, now) // a root and a bundle signed by it, as a compromised worker could write them

	genuine := t.TempDir()
	writeBundle(t, genuine, now) // the owner's own root, another key set
	want, err := os.ReadFile(filepath.Join(genuine, "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	trust := t.TempDir()
	if err := os.WriteFile(filepath.Join(trust, "root.json"), want, 0o644); err != nil {
		t.Fatal(err)
	}

	h := New(Config{BundlesDir: bundles, TrustDir: trust, Now: func() time.Time { return now }})
	_, got, err := h.loadRoot()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the root served is not the trust directory's: %v", err)
	}
	if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "manifest.json"); !errors.Is(err, ErrNoFile) {
		t.Errorf("a bundle signed by the root of the bundles directory verified: %v", err)
	}

	// An empty trust directory is no root at all, though the bundles directory holds one.
	h = New(Config{BundlesDir: bundles, TrustDir: t.TempDir(), Now: func() time.Time { return now }})
	if _, _, err := h.loadRoot(); err == nil {
		t.Error("a root was read from the bundles directory")
	}
	if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "manifest.json"); !errors.Is(err, ErrNoFile) {
		t.Errorf("a bundle was served with no root in the trust directory: %v", err)
	}
}
