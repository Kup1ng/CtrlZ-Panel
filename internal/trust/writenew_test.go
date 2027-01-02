package trust

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A file system without hard links (FAT32 and exFAT on the owner's stick) still gets the file, and still never over one
// that exists. Mutations caught: the fallback dropped, so keygen fails on a stick; a fallback that opens with O_TRUNC
// instead of O_EXCL, which would replace a root key.
func TestWriteNewWithoutHardLinks(t *testing.T) {
	noLinks := func(string, string) error { return errors.New("link: operation not permitted") }
	dir := t.TempDir()
	path := filepath.Join(dir, "root-1.key")
	if err := writeNew(path, []byte("first"), 0o600, noLinks); err != nil {
		t.Fatalf("without links: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "first" {
		t.Fatalf("read back %q, %v", b, err)
	}
	if err := writeNew(path, []byte("second"), 0o600, noLinks); !errors.Is(err, os.ErrExist) {
		t.Errorf("a second write without links: %v, want the file to exist", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "first" {
		t.Errorf("the existing file was changed to %q", b)
	}
	// Where the link works, its answer for an existing target stays.
	if err := WriteNew(path, []byte("third"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Errorf("over an existing file: %v", err)
	}
	// Nothing is left of the temporary files.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("the folder holds %v, %v; want root-1.key alone", entries, err)
	}
}
