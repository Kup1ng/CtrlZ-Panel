//go:build !linux

package main

import (
	"errors"

	"github.com/moby/profiles/seccomp"
)

// baseProfile cannot be had here: DefaultProfile is compiled for Linux only. The file is written on Linux (CI), and internal/lint judges
// the committed one on every system.
func baseProfile() (*seccomp.Seccomp, error) {
	return nil, errors.New("genseccomp: moby's default profile is built for Linux only; run it on Linux (or on GitHub Actions)")
}
