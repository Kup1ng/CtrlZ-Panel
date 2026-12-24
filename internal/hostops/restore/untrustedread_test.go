package restore

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadUntrustedRefusesWhatAContainerCanPlant (C1R-SEC-r3-3): a plain file is read, a file over the bound, a directory and a link out of the directory are
// refused. Mutation: os.ReadFile instead of the root reads the file behind the link.
func TestReadUntrustedRefusesWhatAContainerCanPlant(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok"), []byte("abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadUntrusted(dir, "ok", 4); err != nil || string(b) != "abcd" {
		t.Fatalf("a plain file: %q %v", b, err)
	}
	if _, err := ReadUntrusted(dir, "ok", 3); err == nil {
		t.Error("a file over the bound was read")
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadUntrusted(dir, "d", 10); err == nil {
		t.Error("a directory was read as a file")
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("root-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "link")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if b, err := ReadUntrusted(dir, "link", 100); err == nil {
		t.Errorf("a link out of the directory was followed: %q", b)
	}
	if _, err := ReadUntrusted(dir, "../x", 100); err == nil {
		t.Error("a path out of the directory was read")
	}
}
