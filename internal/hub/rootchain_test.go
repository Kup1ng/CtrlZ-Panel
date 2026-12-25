package hub

import (
	"os"
	"path/filepath"
	"testing"
)

// A hub with no trust directory, or one whose root was never installed, sends no chain and starts; a trust directory it reads half of stops
// the start, because a chain that skips a version would leave a node below it stuck with no word of why.
func TestRootChainStartsWithoutARootAndRefusesAHalfReadDirectory(t *testing.T) {
	if c, err := rootChain(""); err != nil || c != nil {
		t.Fatalf("no directory: %v %v", c, err)
	}
	dir := t.TempDir()
	if c, err := rootChain(dir); err != nil || c != nil {
		t.Fatalf("no root.json yet: %v %v", c, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "root.json"), []byte("not a root"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := rootChain(dir); err == nil {
		t.Fatal("a root.json that does not decode was taken")
	}
}
