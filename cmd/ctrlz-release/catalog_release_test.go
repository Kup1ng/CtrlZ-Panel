//go:build !ctrlz_lab

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A release build of ctrlz-release writes no fixture catalogue: the command answers with an error and makes no directory, so a release
// that was signed from a directory this command wrote is not possible.
func TestReleaseBuildWritesNoFixtureCatalogue(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	err := cmdCatalog(context.Background(), []string{"fixture", "--class", "filters", "--out", out}, io.Discard, time.Now(), realDeps())
	if err == nil {
		t.Fatal("a release build wrote a fixture catalogue")
	}
	if _, serr := os.Stat(out); serr == nil {
		t.Fatal("the refused command left a directory")
	}
}
