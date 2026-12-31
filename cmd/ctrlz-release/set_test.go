package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// TestMain lets the test of release-set.sh run this test binary as ctrlz-release, so the script gets the real plan and the
// real seal. The variable is read before the testing package parses a flag.
func TestMain(m *testing.M) {
	if os.Getenv("CTRLZ_AS_RELEASE") == "1" {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Time{}))
	}
	os.Exit(m.Run())
}

// standInGo stands for the compiler, the one stand-in of the test below: it logs the switches and the command line of each
// build and writes the output file. That the packages compile static for both systems is what the lab shows, which builds
// the set with this script and runs its ctrlz-root on a machine of its own.
const standInGo = `#!/usr/bin/env bash
set -eu
echo "CGO_ENABLED=$CGO_ENABLED GOOS=$GOOS GOARCH=$GOARCH GOAMD64=$GOAMD64 go $*" >>"$STANDIN_LOG"
[ -z "${STANDIN_FAIL:-}" ] || [ "$GOOS" != "$STANDIN_FAIL" ] || { echo "go: build failed" >&2; exit 1; }
out=
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
echo "a program for $GOOS" >"$out"
`

// releaseSet runs scripts/release-set.sh into out with the stand-in compiler first on the PATH.
func releaseSet(t *testing.T, out, log string, env ...string) (string, error) {
	t.Helper()
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is needed to run release-set.sh: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(standInGo), 0o755); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "release-set.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// The PATH is extended inside bash, where the folder has the form that shell reads on every system.
	cmd := exec.Command(sh, "-c", `PATH="$(cd "$1" && pwd):$PATH" exec sh "$2" "$3" "$4"`, "x",
		filepath.ToSlash(bin), filepath.ToSlash(script), filepath.ToSlash(self), filepath.ToSlash(out))
	cmd.Env = append(append(os.Environ(), "CTRLZ_AS_RELEASE=1", "STANDIN_LOG="+filepath.ToSlash(log)), env...)
	b, err := cmd.CombinedOutput()
	return string(b), err
}

// The script builds and copies exactly the files of the release set, each program static, for its own system and with no
// build tag, and each with the SHA-256 of what was built. Mutations caught: a line of the script that loses the plan's
// system (both ctrlz-root files for Linux), a build without -tags= (a developer's lab tag in the release), cgo left on,
// and a set with a file missing.
func TestReleaseSetScriptMakesExactlyTheSet(t *testing.T) {
	out := filepath.Join(t.TempDir(), "set")
	log := filepath.Join(t.TempDir(), "go.log")
	if msg, err := releaseSet(t, out, log); err != nil {
		t.Fatalf("release-set.sh: %v\n%s", err, msg)
	}
	es, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range es {
		got = append(got, e.Name())
	}
	slices.Sort(got)
	if !slices.Equal(got, release.SetFiles()) {
		t.Fatalf("the set holds %v, want %v", got, release.SetFiles())
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(calls), "\r", "")), "\n")
	if len(lines) != len(release.SetBuilds()) {
		t.Fatalf("go was called %d times: %q", len(lines), lines)
	}
	for i, b := range release.SetBuilds() {
		want := "CGO_ENABLED=0 GOOS=" + b.GOOS + " GOARCH=" + b.GOARCH + " GOAMD64=v1 go build -trimpath -tags= -o "
		if !strings.HasPrefix(lines[i], want) || !strings.HasSuffix(lines[i], "/"+b.Name+" "+b.Package) {
			t.Errorf("%s was built with %q", b.Name, lines[i])
		}
		program, err := os.ReadFile(filepath.Join(out, b.Name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(program)
		line, err := os.ReadFile(filepath.Join(out, b.Name+release.SumSuffix))
		if err != nil {
			t.Fatal(err)
		}
		if string(line) != hex.EncodeToString(sum[:])+"  "+b.Name+"\n" {
			t.Errorf("%s%s holds %q", b.Name, release.SumSuffix, line)
		}
	}
	for _, c := range release.SetCopies() {
		want, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(c.From)))
		if err != nil {
			t.Fatal(err)
		}
		if have, err := os.ReadFile(filepath.Join(out, c.Name)); err != nil || string(have) != string(want) {
			t.Errorf("%s is not the file of the tree (%v)", c.Name, err)
		}
	}
	// A second run into the same folder is refused: it would leave a mix of two builds under one set of sums.
	if msg, err := releaseSet(t, out, log); err == nil || !strings.Contains(msg, "is not empty") {
		t.Errorf("a second run: %v, %q", err, msg)
	}
}

// Mutation: a build whose failure the loop passes over, so that a set is sealed, or half a set left looking sealed.
func TestReleaseSetScriptStopsWhenABuildFails(t *testing.T) {
	out := filepath.Join(t.TempDir(), "set")
	msg, err := releaseSet(t, out, filepath.Join(t.TempDir(), "go.log"), "STANDIN_FAIL=windows")
	if err == nil {
		t.Fatalf("release-set.sh ended well although a build failed\n%s", msg)
	}
	if m, _ := filepath.Glob(filepath.Join(out, "*"+release.SumSuffix)); len(m) != 0 {
		t.Errorf("sums were written for a set with a failed build: %v", m)
	}
}
