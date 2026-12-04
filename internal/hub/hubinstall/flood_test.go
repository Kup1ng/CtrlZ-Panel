package hubinstall

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
)

func plantGarbage(t *testing.T, dir string, version uint64) {
	t.Helper()
	d := filepath.Join(dir, "node", strconv.FormatUint(version, 10))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "manifest.json"), []byte(`{"payloadType":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
}

// O2b-r2-1: the worker writes the bundles directory, so a flood of node/<n> directories with manifests that fail must cost the hub
// a bounded amount for each request. newest() tries at most maxCandidates directories, and a manifest that failed is remembered for
// cacheTTL and not read again.
//
// Fails if: newest() tries every directory (the valid version 1 is found below any number of garbage ones), or bundle() does not remember
// a failure (the second call reads the file again).
func TestAFloodOfFailingBundleDirectoriesIsBoundedAndRemembered(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})

	for v := uint64(2); v < 2+maxCandidates-1; v++ { // one fewer than the bound: version 1 is still reached
		plantGarbage(t, dir, v)
	}
	if v, _, err := h.newest(); err != nil || v != 1 {
		t.Fatalf("newest = %d, %v: with %d failing directories above it the valid version must still be served", v, err, maxCandidates-1)
	}
	if len(h.bad) != maxCandidates-1 {
		t.Fatalf("%d failures remembered, want %d", len(h.bad), maxCandidates-1)
	}

	// One more failing directory pushes version 1 past the bound: the hub gives up rather than verifying without end.
	plantGarbage(t, dir, 2+maxCandidates-1)
	if _, _, err := h.newest(); err == nil {
		t.Fatal("newest looked past maxCandidates failing directories")
	}
	for v := uint64(100); v < 100+5*maxCandidates; v++ {
		plantGarbage(t, dir, v)
	}
	h = New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	if _, _, err := h.newest(); err == nil {
		t.Fatal("a flood of failing directories served a bundle")
	}
	if len(h.bad) != maxCandidates {
		t.Fatalf("%d manifests were verified for one request, want %d", len(h.bad), maxCandidates)
	}

	// A failure is remembered: with the file gone, the answer is still the remembered one, until cacheTTL has passed.
	top := uint64(100 + 5*maxCandidates - 1)
	if err := os.Remove(filepath.Join(dir, "node", strconv.FormatUint(top, 10), "manifest.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := h.bundle(top); err == nil || !strings.Contains(err.Error(), "a moment ago") {
		t.Fatalf("the second request read the manifest again: %v", err)
	}
	now = now.Add(cacheTTL + time.Second)
	if _, err := h.bundle(top); err == nil || strings.Contains(err.Error(), "a moment ago") {
		t.Fatalf("a failure was remembered past cacheTTL: %v", err)
	}
}

// O2b-r2-1: a directory with more entries than any honest release tree is refused, not listed whole.
//
// Fails if: ReadDir reads every entry of the directory.
func TestTooManyVersionDirectoriesAreRefused(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	for v := 2; v <= bundleroot.MaxEntries+1; v++ {
		if err := os.Mkdir(filepath.Join(dir, "node", strconv.Itoa(v)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	if _, _, err := h.newest(); !errors.Is(err, bundleroot.ErrTooManyEntries) {
		t.Fatalf("a directory over the entry limit was listed: %v", err)
	}
}
