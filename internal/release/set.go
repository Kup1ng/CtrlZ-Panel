package release

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// The release set is what the owner takes from the build machine beside panel-<version>.ctrlz (p6-ops 9.1): the programs
// that run before a panel exists. The offline root program cannot be inside the panel file, because that file is verified
// against the root this program makes. The set is a closed list: scripts/release-set.sh builds and copies exactly it, and
// SealSet refuses a directory that holds anything more or less. panel-<version>.ctrlz joins the set when Pack writes it,
// after the root exists.

// SumSuffix names the SHA-256 file beside a program of the set, in the form `sha256sum -c` reads.
const SumSuffix = ".sha256"

// SetBuild is a program of the release set and how it is built. Every one is static (CGO_ENABLED=0).
type SetBuild struct{ Name, Package, GOOS, GOARCH string }

// SetCopy is a file of the release set taken from the tree as it is.
type SetCopy struct{ Name, From string }

// SetBuilds are the programs of the set. ctrlz-root is built for Windows too, since the owner's offline machine may run it.
func SetBuilds() []SetBuild {
	return []SetBuild{
		{Name: "ctrlz-host", Package: "./cmd/ctrlz-host", GOOS: "linux", GOARCH: "amd64"},
		{Name: "ctrlz-root", Package: "./cmd/ctrlz-root", GOOS: "linux", GOARCH: "amd64"},
		{Name: "ctrlz-root.exe", Package: "./cmd/ctrlz-root", GOOS: "windows", GOARCH: "amd64"},
	}
}

// SetCopies are the files of the set that no compiler makes.
func SetCopies() []SetCopy {
	return []SetCopy{{Name: "server.sh", From: "scripts/install/server.sh"}}
}

// SetFiles is the file list of a sealed set, sorted: every program with its SHA-256 file, and every copy.
func SetFiles() []string {
	var out []string
	for _, b := range SetBuilds() {
		out = append(out, b.Name, b.Name+SumSuffix)
	}
	for _, c := range SetCopies() {
		out = append(out, c.Name)
	}
	slices.Sort(out)
	return out
}

// SealSet holds dir to the list and then writes the SHA-256 file of each program. Nothing is written when a file of the
// list is missing or empty, or when dir holds anything else: a stale program of an earlier build, or a key left in the
// directory, would be carried away with the release. A directory already sealed is refused for the same reason.
func SealSet(dir string) error {
	have, err := CollectDir(dir)
	if err != nil {
		return err
	}
	var want []string
	for _, b := range SetBuilds() {
		want = append(want, b.Name)
	}
	for _, c := range SetCopies() {
		want = append(want, c.Name)
	}
	sums := map[string]string{}
	for _, f := range have {
		if !slices.Contains(want, f.Path) {
			return fmt.Errorf("release: %s is not a file of the release set", f.Path)
		}
		size, sum, err := hashFile(f.Src)
		if err != nil {
			return err
		}
		if size == 0 {
			return fmt.Errorf("release: %s is empty", f.Path)
		}
		sums[f.Path] = sum
	}
	for _, n := range want {
		if sums[n] == "" {
			return fmt.Errorf("release: the release set lacks %s", n)
		}
	}
	for _, b := range SetBuilds() {
		if err := writeSum(filepath.Join(dir, b.Name+SumSuffix), sums[b.Name], b.Name); err != nil {
			return err
		}
	}
	return nil
}

// writeSum writes one line of `sha256sum`, with the bare name so that the check works wherever the two files are carried.
func writeSum(path, sum, name string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s  %s\n", sum, name)
	return errors.Join(err, f.Close())
}
