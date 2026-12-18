// Command genseccomp writes deploy/compose/seccomp.json, the seccomp profile of every Compose service with a network namespace of its own
// (p6-ops 9.5), from moby's default profile.
//
//	go generate ./deploy          write the file
//	go run ./tools/genseccomp     write the file
//	go run ./tools/genseccomp -check    fail if the committed file is not what the command would write
//
// It runs on Linux: moby's DefaultProfile is a Linux-only function. CI runs it there and fails on a difference; a developer on another
// system has the committed file and the portable test of internal/lint, which judges its rules.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"github.com/Kup1ng/CtrlZ-Panel/internal/seccompgen"
)

func main() {
	check := flag.Bool("check", false, "verify instead of writing")
	out := flag.String("out", "deploy/compose/seccomp.json", "the profile")
	flag.Parse()
	base, err := baseProfile()
	if err != nil {
		fail(err)
	}
	if err := seccompgen.Transform(base); err != nil {
		fail(err)
	}
	want, err := seccompgen.Render(base)
	if err != nil {
		fail(err)
	}
	if *check {
		have, err := os.ReadFile(*out)
		if err != nil {
			fail(err)
		}
		if !bytes.Equal(have, want) {
			fail(fmt.Errorf("%s is not what genseccomp writes: run go generate ./deploy", *out))
		}
		return
	}
	if err := os.WriteFile(*out, want, 0o644); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
