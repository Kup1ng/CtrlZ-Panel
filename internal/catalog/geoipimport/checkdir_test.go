package geoipimport

import (
	"os"
	"path/filepath"
	"testing"
)

// The start-up check leaves no file behind and refuses a directory that is missing or is not a directory.
func TestCheckDir(t *testing.T) {
	dir := t.TempDir()
	if err := CheckDir(dir); err != nil {
		t.Fatalf("a usable directory: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("the probe left %d files", len(left))
	}
	if err := CheckDir(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing directory was accepted")
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(file); err == nil {
		t.Error("a regular file was accepted")
	}
}
