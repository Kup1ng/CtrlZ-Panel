package release

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The list of the release files, written out: what the install and root pages tell the owner to carry is this and
// panel-<version>.ctrlz. Mutations caught: the root program left out of the set or built for one system only, a program
// without its .sha256, and a file added to the set that no page knows of.
func TestSetFilesIsTheWrittenList(t *testing.T) {
	want := []string{"ctrlz-host", "ctrlz-host.sha256", "ctrlz-root", "ctrlz-root.exe", "ctrlz-root.exe.sha256", "ctrlz-root.sha256", "server.sh"}
	if got := SetFiles(); !slices.Equal(got, want) {
		t.Errorf("SetFiles() = %v, want %v", got, want)
	}
	builds := []SetBuild{
		{"ctrlz-host", "./cmd/ctrlz-host", "linux", "amd64"},
		{"ctrlz-root", "./cmd/ctrlz-root", "linux", "amd64"},
		{"ctrlz-root.exe", "./cmd/ctrlz-root", "windows", "amd64"},
	}
	if got := SetBuilds(); !slices.Equal(got, builds) {
		t.Errorf("SetBuilds() = %v", got)
	}
	// Every package and every copied file is in the tree: a renamed one would stop the release on the build machine.
	for _, b := range SetBuilds() {
		if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(b.Package), "main.go")); err != nil {
			t.Errorf("%s is built from %s: %v", b.Name, b.Package, err)
		}
	}
	for _, c := range SetCopies() {
		if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(c.From))); err != nil {
			t.Errorf("%s is copied from %s: %v", c.Name, c.From, err)
		}
	}
}

// filledSet is a directory as release-set.sh leaves it before the seal.
func filledSet(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, n := range SetFiles() {
		if !strings.HasSuffix(n, SumSuffix) {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("the bytes of "+n), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

// Mutations caught: a sum of other bytes, a sum that names a path (so that `sha256sum -c` fails on the machine the files
// were carried to), and a program that gets none.
func TestSealSetWritesTheSumOfEachProgram(t *testing.T) {
	dir := filledSet(t)
	if err := SealSet(dir); err != nil {
		t.Fatal(err)
	}
	var got []string
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		got = append(got, e.Name())
	}
	slices.Sort(got)
	if !slices.Equal(got, SetFiles()) {
		t.Errorf("a sealed set holds %v, want %v", got, SetFiles())
	}
	for _, b := range SetBuilds() {
		line, err := os.ReadFile(filepath.Join(dir, b.Name+SumSuffix))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte("the bytes of " + b.Name))
		if want := hex.EncodeToString(sum[:]) + "  " + b.Name + "\n"; string(line) != want {
			t.Errorf("%s%s holds %q, want %q", b.Name, SumSuffix, line, want)
		}
	}
	if err := SealSet(dir); err == nil {
		t.Error("a sealed set was sealed again")
	}
}

// Mutations caught: a set sealed with a program missing or empty, or with a file that is not of the list (a key, a stale
// build, a file in a folder), and sums written before the refusal.
func TestSealSetRefusesAnyOtherDirectory(t *testing.T) {
	for name, breakIt := range map[string]func(dir string) error{
		"a program is missing":  func(d string) error { return os.Remove(filepath.Join(d, "ctrlz-root")) },
		"the script is missing": func(d string) error { return os.Remove(filepath.Join(d, "server.sh")) },
		"a program is empty":    func(d string) error { return os.WriteFile(filepath.Join(d, "ctrlz-root.exe"), nil, 0o755) },
		"a root key lies there": func(d string) error { return os.WriteFile(filepath.Join(d, "root-1.key"), []byte("k"), 0o600) },
		"a folder with a file": func(d string) error {
			if err := os.Mkdir(filepath.Join(d, "old"), 0o755); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(d, "old", "ctrlz-root"), []byte("x"), 0o755)
		},
	} {
		dir := filledSet(t)
		if err := breakIt(dir); err != nil {
			t.Fatal(err)
		}
		if err := SealSet(dir); err == nil {
			t.Errorf("%s: the set was sealed", name)
		}
		if m, _ := filepath.Glob(filepath.Join(dir, "*"+SumSuffix)); len(m) != 0 {
			t.Errorf("%s: a refused seal wrote %v", name, m)
		}
	}
}
