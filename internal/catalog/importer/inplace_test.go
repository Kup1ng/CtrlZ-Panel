package importer

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// publish writes one table file into the tree the way a build does, and returns its path and hash.
func publish(t *testing.T, d *Disk, dir string, content []byte) (string, []byte) {
	t.Helper()
	w, err := d.Create()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	hash, _, err := w.Commit()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, tablesDir, hex.EncodeToString(hash)), hash
}

// TestAPublishedTableIsNeverWrittenInPlace: the filter mode preview maps the files of this tree (internal/worker/preview), as a node
// maps its own, and a file that shrinks or changes under a mapping is a fault or a wrong answer. So a publish puts a new file at the
// name and a removal only takes the name away: the bytes a reader holds stay as they were. A second name of the same file (a hard
// link) stands for that reader. Catches: a commit that writes into the file at the final name, and a removal that truncates first.
func TestAPublishedTableIsNeverWrittenInPlace(t *testing.T) {
	dir := t.TempDir()
	d, err := OpenDisk(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	content := []byte("the bytes of one table")
	path, hash := publish(t, d, dir, content)
	held := filepath.Join(dir, "held")
	if err := os.Link(path, held); err != nil {
		t.Fatal(err)
	}
	// Something else is at the name when the build publishes its file again (a damaged file, which the build writes over).
	other := []byte("x")
	if err := os.WriteFile(path, other, 0o644); err != nil {
		t.Fatal(err)
	}
	publish(t, d, dir, content)
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("the name holds %q, %v", got, err)
	}
	if got, err := os.ReadFile(held); err != nil || !bytes.Equal(got, other) {
		t.Errorf("a publish wrote into the file that was there: %q, %v", got, err)
	}
	// A removal leaves the file as it was to whoever holds it.
	if err := os.Remove(held); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, held); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveTable(hex.EncodeToString(hash)); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(held); err != nil || !bytes.Equal(got, content) {
		t.Errorf("a removal changed the file: %q, %v", got, err)
	}
}
