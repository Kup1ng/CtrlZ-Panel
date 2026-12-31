package compiler

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestAStoredFileIsNeverWrittenInPlace: the lab's fixture loader writes the catalogue tables through this store, and the filter mode
// preview maps them, as the hub streams them. A file that shrinks or changes under a mapping is a fault or a wrong answer, so a
// repair puts a new file at the name and a removal only takes the name away. A hard link stands for a reader of the old file.
// Catches: a write into the file at the final name, and a removal that truncates first.
func TestAStoredFileIsNeverWrittenInPlace(t *testing.T) {
	dir := t.TempDir()
	d, err := NewDirArtifacts(dir)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("the bytes of one table")
	hash := sha256Sum(content)
	if err := d.Put(hash, content); err != nil {
		t.Fatal(err)
	}
	path, held := filepath.Join(dir, hexOf(hash)), filepath.Join(dir, "held")
	if err := os.Link(path, held); err != nil {
		t.Fatal(err)
	}
	damaged := []byte("x")
	if err := os.WriteFile(path, damaged, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.Ensure(hash, content); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("the name holds %q, %v", got, err)
	}
	if got, err := os.ReadFile(held); err != nil || !bytes.Equal(got, damaged) {
		t.Errorf("a repair wrote into the file that was there: %q, %v", got, err)
	}
	if err := os.Remove(held); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, held); err != nil {
		t.Fatal(err)
	}
	if err := d.Delete(hash); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(held); err != nil || !bytes.Equal(got, content) {
		t.Errorf("a removal changed the file: %q, %v", got, err)
	}
}
