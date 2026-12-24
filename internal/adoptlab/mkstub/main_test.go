package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// TestMakeGivesEveryBundleOfAPanelRelease. Mutations it catches: a kind of release.PanelKinds left out (`build panel` would
// stop the job after its images are built), and a dnsroot stand-in with a file that `pack` refuses.
func TestMakeGivesEveryBundleOfAPanelRelease(t *testing.T) {
	dir := t.TempDir()
	made, err := Make(dir, time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	kinds := release.PanelKinds()
	if len(made) != len(kinds) {
		t.Fatalf("made %d bundles, a panel release carries %d", len(made), len(kinds))
	}
	for i, s := range made {
		if s.Kind != kinds[i] {
			t.Errorf("bundle %d is %v, want %v", i, s.Kind, kinds[i])
		}
		if _, err := os.Stat(release.UnsignedPath(filepath.Join(dir, s.Name))); err != nil {
			t.Errorf("%s has no unsigned manifest beside it: %v", s.Name, err)
		}
	}
	root := []*signv1.FileEntry{{Path: "root.zone"}}
	if err := manifest.CheckNodeFiles(&signv1.Manifest{Kind: signv1.Kind_KIND_DNSROOT, Files: root}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "dnsroot", root[0].Path)); err != nil {
		t.Errorf("the dnsroot stand-in has no %s: %v", root[0].Path, err)
	}
}
