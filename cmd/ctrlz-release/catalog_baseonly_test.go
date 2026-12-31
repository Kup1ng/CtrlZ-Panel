package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// noClientDeps is the registry the real binary ships with and a fetch client that must never be made. The real client trusts a file that the
// build machine of the first catalogue (Windows) does not have, so making it at all would end the night's build.
func noClientDeps(t *testing.T) deps {
	t.Helper()
	return deps{
		registry: source.Load,
		getter: func(*source.Registry) (fetch.Getter, error) {
			t.Error("a fetch client was made for a bundle of the base alone")
			return nil, os.ErrPermission
		},
		inActions: func() bool { return false },
	}
}

// The whole build-machine path of the first catalogue (D100): fetch, check and build dir with --base-only, the offline signing step with a test
// key, pack, and the panel's reader of the archive, which gets a directory with no source and the whole base. The import of such a directory
// is held by the importer's and the worker's own tests (TestAMadeBaseGoesThroughTheFirstCatalogueCheck and, over Postgres,
// TestABaseAloneBundleMakesTheFirstCatalogueThroughTheWorker).
//
// Mutations that fail it: a client made or a source asked; a flag that one of the three commands drops; a base file lost on the way.
func TestABaseAloneBundleIsBuiltSignedAndPacked(t *testing.T) {
	d := noClientDeps(t)
	reg, err := d.registry()
	if err != nil {
		t.Fatal(err)
	}
	baseDir := writeBase(t)
	in := filepath.Join(t.TempDir(), "in")
	code, out, e := doWith(t, d, "catalog", "fetch", "--class", "services", "--base", baseDir, "--base-only", "--out", in)
	if code != 0 || out != "base\t2 services\nservices: 0 sources, 0 not ok\n" {
		t.Fatalf("fetch: %d %q %q", code, out, e)
	}
	if code, _, e := doWith(t, d, "catalog", "check", "--class", "services", "--base-only", "--dir", in); code != 0 {
		t.Fatalf("check: %d %q", code, e)
	}
	bundle := filepath.Join(t.TempDir(), "services")
	if code, _, e := doWith(t, d, "build", "dir", "--kind", "services", "--base-only", "--from", in, "--out", bundle); code != 0 {
		t.Fatalf("build dir: %d %q", code, e)
	}
	k := newSignKit(t)
	k.sign(t, bundle, 4)
	file := filepath.Join(t.TempDir(), "services.ctrlz")
	if code, _, e := doWith(t, d, "pack", "--dir", bundle, "--root", k.root, "--out", file); code != 0 {
		t.Fatalf("pack: %d %q", code, e)
	}
	got := unpack(t, k, file, signv1.Kind_KIND_SERVICES)
	m, err := fetcher.ReadManifest(os.DirFS(got), reg, source.ClassServices)
	if err != nil || len(m.Sources) != 0 {
		t.Fatalf("the importer's reader: %+v, %v", m, err)
	}
	files, err := base.ReadFS(os.DirFS(filepath.Join(got, offline.BaseDir)))
	if err != nil || len(files) != len(base.Names()) {
		t.Fatalf("base in the bundle: %d files, %v", len(files), err)
	}
	for name, b := range files {
		want, err := os.ReadFile(filepath.Join(baseDir, name))
		if err != nil || string(want) != string(b) {
			t.Errorf("base/%s of the bundle is not the base's file (%v)", name, err)
		}
	}
}

// What stays refused: without the flag a directory with no source is neither passed nor built, and the flag is for services alone. A refused
// build leaves no bundle and no unsigned manifest that somebody could sign.
//
// Mutations that fail it: zero sources accepted without --base-only; the flag accepted for another kind, or ignored for one that has no base.
func TestBaseOnlyIsAskedForAndOnlyForServices(t *testing.T) {
	d := noClientDeps(t)
	in := filepath.Join(t.TempDir(), "in")
	if code, _, e := doWith(t, d, "catalog", "fetch", "--class", "services", "--base", writeBase(t), "--base-only", "--out", in); code != 0 {
		t.Fatalf("fetch: %q", e)
	}
	if code, _, e := doWith(t, d, "catalog", "check", "--class", "services", "--dir", in); code != 1 || !strings.Contains(e, "holds no source") {
		t.Errorf("check without the flag: %d %q", code, e)
	}
	refused := func(label string, args ...string) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "out")
		if code, _, _ := doWith(t, d, append(args, "--out", out)...); code != 1 {
			t.Errorf("%s: code %d, want 1", label, code)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a directory was left", label)
		}
		if _, err := os.Stat(release.UnsignedPath(out)); err == nil {
			t.Errorf("%s: an unsigned manifest was left", label)
		}
	}
	refused("build dir without the flag", "build", "dir", "--kind", "services", "--from", in)
	refused("build dir of filters", "build", "dir", "--kind", "filters", "--base-only", "--from", in)
	refused("build dir of a kind with no check", "build", "dir", "--kind", "xray", "--base-only", "--from", in)
	refused("fetch of filters", "catalog", "fetch", "--class", "filters", "--base-only")
	refused("fetch of geoip", "catalog", "fetch", "--class", "geoip", "--base-only")
	refused("fetch with no base", "catalog", "fetch", "--class", "services", "--base-only")
	if code, _, _ := doWith(t, d, "catalog", "check", "--class", "filters", "--base-only", "--dir", in); code != 1 {
		t.Errorf("check of filters with the flag: %d", code)
	}
}
