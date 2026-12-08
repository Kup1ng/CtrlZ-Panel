package hubinstall

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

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
	for v := 2; v <= bundleroot.MaxDirEntries+1; v++ {
		if err := os.Mkdir(filepath.Join(dir, "node", strconv.Itoa(v)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	if _, _, err := h.newest(); !errors.Is(err, bundleroot.ErrTooManyEntries) {
		t.Fatalf("a directory over the entry limit was listed: %v", err)
	}
}

// O2b-r4-2: a manifest that failed is remembered by the state of its file, so an unchanged one costs one open and one fstat and no read,
// however many requests come. The first version of this memory read and hashed every candidate on every request, which gave an
// outsider up to eight reads of maxEnvelope for each GET /install/node.sh.
//
// Fails if: bundle() reads the manifest before it asks the memory (the read count grows with the requests).
func TestAnUnchangedFailingManifestIsNotReadAgain(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	for v := uint64(2); v < 2+maxCandidates-1; v++ {
		plantGarbage(t, dir, v)
	}
	if v, _, err := h.newest(); err != nil || v != 1 {
		t.Fatalf("newest = %d, %v", v, err)
	}
	// The valid version is cached; the garbage ones were read once each.
	first := h.reads.Load()
	if first != uint64(maxCandidates) {
		t.Fatalf("%d manifests read for the first request, want %d", first, maxCandidates)
	}
	now = now.Add(cacheTTL + time.Second) // the good cache expires, the failures are remembered for cacheTTL from when they failed
	h.mu.Lock()
	for v, b := range h.bad {
		b.t = now // as if they had just failed again
		h.bad[v] = b
	}
	h.mu.Unlock()
	for i := 0; i < 20; i++ {
		if _, _, err := h.newest(); err != nil {
			t.Fatal(err)
		}
	}
	// Only the valid version was read again (once: it is cached after that).
	if got := h.reads.Load(); got != first+1 {
		t.Fatalf("%d manifests read after 20 more requests, want %d: the remembered failures were read again", got, first+1)
	}
}

// O2b-r4-2: manifests are read and verified at most maxChecks at a time, so a worker that rewrites files in a loop costs a bounded
// amount in parallel too. A request that finds every place taken is answered as unavailable and reads nothing.
//
// Fails if: bundle() reads without taking a place.
func TestManifestChecksShareAFewPlaces(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	var rels []func()
	for i := 0; i < maxChecks; i++ {
		rel, ok := h.checks.Try()
		if !ok {
			t.Fatalf("place %d is not free", i)
		}
		rels = append(rels, rel)
	}
	h.wait = 0
	if _, err := h.bundle(1); !errors.Is(err, ErrBusy) {
		t.Fatalf("a manifest was checked with every place taken, or the answer is not ErrBusy: %v", err)
	}
	if h.reads.Load() != 0 {
		t.Fatalf("%d manifests read with every place taken", h.reads.Load())
	}
	for _, r := range rels {
		r()
	}
	if _, err := h.bundle(1); err != nil {
		t.Fatalf("the manifest is not checked once the places are free: %v", err)
	}
}

// O2b-r3-2 and O2b-r4-1: a manifest dated ahead of the hub's clock by more than the slack (a signer's clock that is ahead) passes once the
// clock gets there, so it is never remembered as failed: it is checked again at once, and served when the time comes, and the
// install does not fall back to an older version for cacheTTL after that.
//
// Fails if: checkBundle returns remember = true for manifest.ErrFuture.
func TestAFutureDatedManifestIsNotRemembered(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundleDated(t, dir, now, now.Unix()+manifest.FutureSlack+60)
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	for i := 1; i <= 2; i++ {
		if _, err := h.bundle(1); err == nil || strings.Contains(err.Error(), "a moment ago") {
			t.Fatalf("request %d: a manifest dated ahead was served or answered from the memory: %v", i, err)
		}
		if len(h.bad) != 0 {
			t.Fatalf("a manifest dated ahead is remembered as failed")
		}
		if got := h.reads.Load(); got != uint64(i) {
			t.Fatalf("%d reads after %d requests: a manifest dated ahead is checked again each time", got, i)
		}
	}
	now = now.Add(2 * time.Minute) // the hub's clock is now within the slack of created_at
	if _, err := h.bundle(1); err != nil {
		t.Fatalf("the manifest is not served once its date is within the slack: %v", err)
	}
}

// O2b-r3-2: the root is part of the memory. A root that was replaced since a failure may accept the same bytes, and the failure must not
// outlive it. The root cache and the memory both last cacheTTL, but the memory can start later, so there is a window in which the
// cache has the new root and the memory the old failure.
//
// Fails if: the key leaves out the root.
func TestAFailureIsForgottenWhenTheRootChanges(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	rootA, err := os.ReadFile(filepath.Join(dir, "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	writeBundle(t, other, now) // another set of keys: its root does not accept the manifest of dir
	rootB, err := os.ReadFile(filepath.Join(other, "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	rp := filepath.Join(dir, "root.json")
	if err := os.WriteFile(rp, rootB, 0o644); err != nil {
		t.Fatal(err)
	}
	t0 := now
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	if _, _, err := h.loadRoot(); err != nil {
		t.Fatal(err)
	}
	now = t0.Add(20 * time.Second)
	if _, err := h.bundle(1); err == nil {
		t.Fatal("a manifest signed by another root verified")
	}
	if err := os.WriteFile(rp, rootA, 0o644); err != nil {
		t.Fatal(err)
	}
	now = t0.Add(cacheTTL + time.Second) // the root cache has expired, the failure (from t0+20s) has not
	if _, err := h.bundle(1); err != nil {
		t.Fatalf("a failure outlived the root it failed against: %v", err)
	}
}

// O2b-r1-2.1: no free place to check a manifest is not a verdict on it. newest() must not go on to an older bundle that is still in the
// cache (its node.sh has another hash than the one in the install command), OpenBundleFile must not say NotFound of a valid bundle, and the
// install door answers 503 with a short Retry-After.
//
// Fails if: bundle() returns an ordinary error when it finds no place (newest() then serves version 1).
func TestNoFreePlaceIsBusyNotAFailedManifest(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	h.wait = 0
	if _, err := h.bundle(1); err != nil { // version 1 is cached
		t.Fatal(err)
	}
	plantGarbage(t, dir, 2) // the newest version, which is not cached
	var rels []func()
	for i := 0; i < maxChecks; i++ {
		rel, ok := h.checks.Try()
		if !ok {
			t.Fatalf("place %d is not free", i)
		}
		rels = append(rels, rel)
	}
	if v, _, err := h.newest(); !errors.Is(err, ErrBusy) {
		t.Fatalf("newest = %d, %v: with no place free it must answer busy, not an older bundle", v, err)
	}
	w := httptest.NewRecorder()
	h.serveNewest(w, httptest.NewRequest(http.MethodGet, "/install/node.sh", nil), "node.sh")
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "5" {
		t.Fatalf("install door answered %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	if len(h.bad) != 0 {
		t.Fatal("a busy answer was remembered as a failed manifest")
	}
	now = now.Add(cacheTTL + time.Second) // version 1 expires from the cache
	if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "manifest.json"); !errors.Is(err, ErrBusy) || errors.Is(err, ErrNoFile) {
		t.Fatalf("OpenBundleFile of a valid bundle with no place free: %v, want ErrBusy", err)
	}
	for _, r := range rels {
		r()
	}
	if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 1, "manifest.json"); err != nil {
		t.Fatalf("not served once a place is free: %v", err)
	}
}

// O2b-r1-2.1: a request waits a short while for a place, so a burst at the end of a cache entry is a queue and not a set of errors.
//
// Fails if: bundle() gives up at the first look instead of waiting.
func TestACheckWaitsForAPlace(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	var rels []func()
	for i := 0; i < maxChecks; i++ {
		rel, _ := h.checks.Try()
		rels = append(rels, rel)
	}
	done := make(chan error, 1)
	go func() {
		_, err := h.bundle(1)
		done <- err
	}()
	// Release the places only once the request has looked and found them taken, so it is the wait that gets it a place.
	// It also watches done: a bundle() that fails before takeCheck (a broken fixture) must fail this test with its error at once, not
	// leave it spinning (O2b-r1-1.1, O2b-r1-2.2). The look is a condition (busyLooks), so the loop yields and re-reads it and measures
	// no time; a request that never looks ends through done, because its own wait is bounded by h.wait.
	for h.busyLooks.Load() == 0 {
		select {
		case err := <-done:
			t.Fatalf("bundle returned before it looked for a place: %v", err)
		default:
			runtime.Gosched()
		}
	}
	for _, r := range rels {
		r()
	}
	if err := <-done; err != nil {
		t.Fatalf("a request that could have waited for a place failed: %v", err)
	}
}
