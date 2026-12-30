package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/seccompgen"
)

// TestCommittedProfileIsWhatTheGeneratorWrites fails when deploy/compose/seccomp.json differs from the generator's output over moby's real
// DefaultProfile at the version go.mod pins: a hand edit, or a version bump with no `go generate ./deploy` after it (p6-ops 9.5). The
// profile is a Linux-only function, so this runs on GitHub's runners.
func TestCommittedProfileIsWhatTheGeneratorWrites(t *testing.T) {
	base, err := baseProfile()
	if err != nil {
		t.Fatal(err)
	}
	if err := seccompgen.Transform(base); err != nil {
		t.Fatal(err)
	}
	want, err := seccompgen.Render(base)
	if err != nil {
		t.Fatal(err)
	}
	have, err := os.ReadFile("../../deploy/compose/seccomp.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, want) {
		t.Fatal("deploy/compose/seccomp.json is not what tools/genseccomp writes: run go generate ./deploy on Linux")
	}
}
