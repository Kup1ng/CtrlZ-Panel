package offline_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

func baseOnlyChk(reg *source.Registry, class source.Class) offline.Check {
	c := chk(reg, class)
	c.BaseOnly = true
	return c
}

func runBaseOnly(t *testing.T, reg *source.Registry, class source.Class, g fetch.Getter, b fstest.MapFS) (string, offline.Report, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "dir")
	f := offline.Fetch{Check: baseOnlyChk(reg, class), Getter: g, Out: out}
	if b != nil {
		f.Base = b
	}
	rep, err := f.Run(context.Background())
	return out, rep, err
}

// The first catalogue is the base alone (D100): no source is asked although the registry announces one, sources.json lists none, and the base
// is written from the judged bytes. A build machine needs no fetch client for it.
//
// Mutations that fail it: a base-only run that asks a source; one that needs a getter; one that writes no sources.json, or lists a source; a
// base that is not written.
func TestABaseAloneRunAsksNothingAndWritesAnEmptyListAndTheBase(t *testing.T) {
	reg := registry(t)
	b := goodBase(t)
	g := served()
	for name, getter := range map[string]fetch.Getter{"a getter that would answer": g, "no getter": nil} {
		dir, rep, err := runBaseOnly(t, reg, source.ClassServices, getter, b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(rep.Sources) != 0 || rep.BaseServices != 2 || len(rep.Failed()) != 0 {
			t.Fatalf("%s: report %+v, want no source and 2 base services", name, rep)
		}
		m, err := fetcher.ReadManifest(os.DirFS(dir), reg, source.ClassServices)
		if err != nil || len(m.Sources) != 0 {
			t.Fatalf("%s: the importer's reader: %+v, %v", name, m, err)
		}
		for n, f := range b {
			if got := read(t, filepath.Join(dir, offline.BaseDir, n)); !bytes.Equal(got, f.Data) {
				t.Errorf("%s: base/%s differs from the base that was judged", name, n)
			}
		}
		top, err := os.ReadDir(dir)
		if err != nil || len(top) != 2 {
			t.Fatalf("%s: %d entries at the top (%v), want sources.json and base/", name, len(top), err)
		}
	}
	if g.requests() != 0 {
		t.Fatalf("%d requests in a base-only run", g.requests())
	}
}

// No source is accepted only when it was asked for and a base that passes stands there. Every other empty directory is refused as before.
//
// Mutations that fail it: zero sources accepted without the flag; accepted with no base, or with a base the panel refuses; the flag taken for a
// class that has no base; a directory that lists a source signed as the base alone; a stray file let through.
func TestZeroSourcesNeedTheFlagAndAJudgedBase(t *testing.T) {
	reg := registry(t)
	good := func() string {
		t.Helper()
		dir, _, err := runBaseOnly(t, reg, source.ClassServices, nil, goodBase(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := offline.Directory(os.DirFS(dir), baseOnlyChk(reg, source.ClassServices)); err != nil {
			t.Fatalf("the unedited directory fails: %v", err)
		}
		return dir
	}
	if _, err := offline.Directory(os.DirFS(good()), chk(reg, source.ClassServices)); err == nil {
		t.Error("a directory with no source passed without the flag")
	}
	for name, edit := range map[string]func(dir string) error{
		"the base removed": func(dir string) error { return os.RemoveAll(filepath.Join(dir, "base")) },
		"a base the panel refuses": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "base", base.FileNoRedirect), []byte("domain a.example-ir.com\n"), 0o600)
		},
		"a stray file": func(dir string) error { return os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600) },
	} {
		dir := good()
		if err := edit(dir); err != nil {
			t.Fatal(err)
		}
		if _, err := offline.Directory(os.DirFS(dir), baseOnlyChk(reg, source.ClassServices)); err == nil {
			t.Errorf("%s: the directory passed", name)
		}
	}

	// A directory with a source is a different bundle from the base alone.
	full, _, err := run(t, reg, source.ClassServices, served(), goodBase(t), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := offline.Directory(os.DirFS(full), baseOnlyChk(reg, source.ClassServices)); err == nil {
		t.Error("a directory with a source passed as the base alone")
	}

	// filters and geoip have no base: the flag is refused, and their empty list stays refused without it.
	for _, class := range []source.Class{source.ClassFilters, source.ClassGeoIP} {
		for label, b := range map[string]fstest.MapFS{"with a base": goodBase(t), "without one": nil} {
			g := served()
			dir, _, err := runBaseOnly(t, reg, class, g, b)
			if err == nil || g.requests() != 0 {
				t.Errorf("%s %s: a base-only run: %v, %d requests", class, label, err, g.requests())
			}
			if _, serr := os.Stat(dir); serr == nil {
				t.Errorf("%s %s: the refused run left a directory", class, label)
			}
		}
		empty := fstest.MapFS{fetcher.ManifestName: {Data: []byte(`{"version":1,"class":"` + string(class) + `","sources":[]}`)}}
		if _, err := offline.Directory(empty, chk(reg, class)); err == nil {
			t.Errorf("%s: an empty directory passed", class)
		}
		if _, err := offline.Directory(empty, baseOnlyChk(reg, class)); err == nil {
			t.Errorf("%s: an empty directory passed with the flag", class)
		}
	}

	// And a base-only run needs its base.
	dir, _, err := runBaseOnly(t, reg, source.ClassServices, nil, nil)
	if err == nil {
		t.Error("a base-only run with no base")
	}
	if _, serr := os.Stat(dir); serr == nil {
		t.Error("the refused run left a directory")
	}
}
