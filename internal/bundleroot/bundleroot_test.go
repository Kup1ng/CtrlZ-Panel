package bundleroot

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func write(t *testing.T, dir, rel, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Fails if: ReadFile reads a file past its limit (a manifest of any size is parsed), or refuses one at the limit.
func TestReadFileHoldsTheLimit(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a/f", "12345")
	tr := New(dir)
	if b, err := tr.ReadFile("a/f", 5); err != nil || string(b) != "12345" {
		t.Fatalf("at the limit: %q, %v", b, err)
	}
	if _, err := tr.ReadFile("a/f", 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
}

// Fails if: a name that is not a plain path under the tree is opened, or a directory is read as a file.
func TestOnlyRegularFilesUnderTheTreeAreOpened(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "d/f", "x")
	write(t, filepath.Dir(dir), "outside-"+filepath.Base(dir), "secret")
	tr := New(dir)
	for _, name := range []string{"", ".", "..", "../outside-" + filepath.Base(dir), "/d/f", "d//f", "d/../d/f"} {
		if _, _, err := tr.OpenFile(name); err == nil {
			t.Errorf("%q was opened", name)
		}
	}
	if _, _, err := tr.OpenFile("d"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a directory was opened as a file: %v", err)
	}
	if _, err := tr.ReadFile("missing", 10); err == nil {
		t.Error("a missing file was read")
	}
	if _, err := New(filepath.Join(dir, "no-such-mount")).ReadFile("f", 10); err == nil {
		t.Error("a mount point that is not there was read")
	}
}

// The tree is an fs.FS and an fs.ReadDirFS, which is how the admin's install reader uses it.
func TestTreeIsAFileSystem(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "node/1/manifest.json", "{}")
	write(t, dir, "node/2/manifest.json", "{}")
	var fsys fs.FS = New(dir)
	ents, err := fs.ReadDir(fsys, "node")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "1,2" {
		t.Fatalf("listed %v", names)
	}
	if b, err := fs.ReadFile(fsys, "node/1/manifest.json"); err != nil || string(b) != "{}" {
		t.Fatalf("read: %q, %v", b, err)
	}
	if _, err := fs.ReadDir(fsys, "../x"); err == nil {
		t.Error("a name above the tree was listed")
	}
}

// O2b-r2-1: ReadDir lists at most MaxEntries names. A directory at the limit is listed whole, one name over is an error.
//
// Fails if: ReadDir reads the directory with no bound.
func TestReadDirStopsAtTheEntryLimit(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < MaxEntries; i++ {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ents, err := New(dir).ReadDir(".")
	if err != nil || len(ents) != MaxEntries {
		t.Fatalf("a directory at the limit: %d entries, %v", len(ents), err)
	}
	if err := os.WriteFile(filepath.Join(dir, "over"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir).ReadDir("."); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("a directory over the limit: %v", err)
	}
}
