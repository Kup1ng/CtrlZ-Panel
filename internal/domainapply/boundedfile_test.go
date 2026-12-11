package domainapply

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// O6-r2-4: what Caddy can put in its own directory is read bounded, never through a link, and never to an end that does not come.
func TestReadBoundedRefusesWhatIsNotASmallRegularFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ok", []byte("data"))
	write("big", bytes.Repeat([]byte("x"), 100))
	if b, st, err := readBounded(dir, "ok", 10); err != nil || st != fileRegular || string(b) != "data" {
		t.Fatalf("a small file: %q %d %v", b, st, err)
	}
	if b, st, err := readBounded(dir, "big", 10); err != nil || st != fileForeign || b != nil {
		t.Fatalf("a file over the limit: %q %d %v", b, st, err)
	}
	if _, st, err := readBounded(dir, "absent", 10); err != nil || st != fileMissing {
		t.Fatalf("a missing file: %d %v", st, err)
	}
	if err := os.Symlink("ok", filepath.Join(dir, "link")); err == nil {
		if b, st, err := readBounded(dir, "link", 10); err != nil || st != fileForeign || b != nil {
			t.Fatalf("a link was followed: %q %d %v", b, st, err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, st, err := readBounded(dir, "sub", 10); err != nil || st != fileForeign {
		t.Fatalf("a directory: %d %v", st, err)
	}
}

// The three readers of the certs-only run take a foreign file for "not ours": same() is false, a snippet is no ACME install.
func TestCertsOnlyReadersTakeAForeignFileAsNotOurs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real"), []byte("pair"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !same(dir, "real", []byte("pair")) {
		t.Fatal("an identical file is not the same")
	}
	if err := os.Symlink("real", filepath.Join(dir, "panel.crt")); err != nil {
		t.Skip("no symlinks here")
	}
	if same(dir, "panel.crt", []byte("pair")) {
		t.Fatal("a link was followed and found the same")
	}
	if err := os.WriteFile(filepath.Join(dir, "huge.crt"), bytes.Repeat([]byte("x"), maxPairFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if same(dir, "huge.crt", []byte("x")) {
		t.Fatal("an over-large file was read")
	}
	host := "panel.example.ir"
	if err := os.Symlink("real", snippetPath(dir, host)); err != nil {
		t.Fatal(err)
	}
	if ok, err := acmeInstalled(dir, host); ok || err != nil {
		t.Fatalf("a linked snippet counts as the ACME script's: %v %v", ok, err)
	}
}

// A name the file system cannot look up is an I/O fault, never "missing" and never a foreign file.
func TestReadBoundedReportsAFaultAsAnError(t *testing.T) {
	if _, st, err := readBounded(t.TempDir(), snippetName(tooLongForASnippet()), 10); err == nil || st != fileMissing {
		t.Fatalf("a name past 255 bytes: state %d, error %v", st, err)
	}
}

// The clean-up reads the snippet as the apply does: a directory at its name is not ours and keeps nothing, and a name that
// cannot be looked up stops it.
func TestKeepNamedReadsTheSnippetBounded(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, snippetName("panel.example.ir")), 0o700); err != nil {
		t.Fatal(err)
	}
	keep := map[string]bool{}
	if err := keepNamed(dir, []string{"panel.example.ir"}, keep); err != nil || len(keep) != 0 {
		t.Fatalf("a directory at the snippet's name: keep %v, error %v", keep, err)
	}
	if err := keepNamed(dir, []string{tooLongForASnippet()}, keep); err == nil {
		t.Fatal("a snippet that cannot be looked up was taken for missing")
	}
}
