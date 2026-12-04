//go:build linux

package hubinstall

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// O2b-r4-2: the worker writes the file, so it can put back the size and the modification time it had. The change time it cannot set, so a
// rewrite of the same size with the old mtime still misses the memory and is read and verified at once.
//
// Fails if: the key leaves out the change time or the identity (the rewrite is answered from the memory).
func TestARewriteThatRestoresSizeAndMtimeIsStillSeen(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeBundle(t, dir, now)
	path := filepath.Join(dir, "node", "1", "manifest.json")
	if err := os.WriteFile(path, []byte(`{"payloadType":"aaaaaaaa"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	h := New(Config{BundlesDir: dir, TrustDir: dir, Now: func() time.Time { return now }})
	if _, err := h.bundle(1); err == nil {
		t.Fatal("garbage verified")
	}
	if got := h.reads.Load(); got != 1 {
		t.Fatalf("%d reads, want 1", got)
	}
	if _, err := h.bundle(1); err == nil || h.reads.Load() != 1 {
		t.Fatalf("the unchanged file was read again (%d reads)", h.reads.Load())
	}
	// Past the granularity the kernel stamps a change time with, then the same size and the same mtime with other bytes.
	time.Sleep(30 * time.Millisecond)
	if err := os.WriteFile(path, []byte(`{"payloadType":"bbbbbbbb"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := h.bundle(1); err == nil {
		t.Fatal("garbage verified")
	}
	if got := h.reads.Load(); got != 2 {
		t.Fatalf("%d reads: a rewrite with the old size and mtime was answered from the memory", got)
	}
}
