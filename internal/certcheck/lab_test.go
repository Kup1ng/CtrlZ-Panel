//go:build ctrlz_lab

package certcheck_test

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// In a lab build the root named by CTRLZ_LAB_ROOTS_FILE joins the embedded ones, which is how Pebble's chains pass Check.
func TestLabRootsJoinTheEmbeddedPool(t *testing.T) {
	c := newCA(t)
	path := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.root.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CTRLZ_LAB_ROOTS_FILE", path)
	chain, key := c.issue(t, leafSpec{names: []string{"panel.example.ir"}})
	if _, err := certcheck.Check([]byte(chain), certcheck.Panel, certcheck.Scope{Host: "panel.example.ir"}, now, optsEmbedded(key)); err != nil {
		t.Fatalf("a chain of the lab root against the embedded pool: %v", err)
	}
}
