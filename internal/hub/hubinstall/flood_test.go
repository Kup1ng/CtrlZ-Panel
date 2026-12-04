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

	// A failure is remembered as the bytes that failed: the same bytes are not verified again until cacheTTL has passed, which shows
	// as the remembered answer; the file is still read, so a missing one is not remembered.
	top := uint64(100 + 5*maxCandidates - 1)
	if _, err := h.bundle(top); err == nil || !strings.Contains(err.Error(), "a moment ago") {
		t.Fatalf("the second request verified the same manifest again: %v", err)
	}
	now = now.Add(cacheTTL + time.Second)
	if _, err := h.bundle(top); err == nil || strings.Contains(err.Error(), "a moment ago") {
		t.Fatalf("a failure was remembered past cacheTTL: %v", err)
	}
}

// O2b-r3-2: the memory of a failed manifest is keyed on its bytes, so a copy that finishes within cacheTTL is served at once. The admin
// (nodeadmin.scriptHash) checks every time; a hub that kept skipping the version for cacheTTL would serve an older node.sh than the
// hash the admin showed, and the install command would fail its own hash check.
//
// Fails if: bad is keyed on the version alone (newest() still returns the older version, or none, after the manifest is replaced).
func TestAReplacedManifestIsCheckedAtOnce(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	path := filepath.Join(dir, "node", "1", "manifest.json")
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Version 1 is half copied: truncated, so it does not decode.
	if err := os.WriteFile(path, valid[:len(valid)/2], 0o644); err != nil {
		t.Fatal(err)
	}
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	if _, _, err := h.newest(); err == nil {
		t.Fatal("a half-written manifest was served")
	}
	if len(h.bad) != 1 {
		t.Fatalf("%d failures remembered, want 1", len(h.bad))
	}
	// The copy finishes within cacheTTL.
	if err := os.WriteFile(path, valid, 0o644); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if v, _, err := h.newest(); err != nil || v != 1 {
		t.Fatalf("newest = %d, %v: a manifest replaced by a valid one was not served at once", v, err)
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
