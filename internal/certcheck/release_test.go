//go:build !ctrlz_lab

package certcheck_test

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// A release build ignores the lab variable: no environment makes it trust a private root.
func TestReleaseBuildIgnoresTheLabRootsFile(t *testing.T) {
	c := newCA(t)
	path := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.root.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CTRLZ_LAB_ROOTS_FILE", path)
	chain, key := c.issue(t, leafSpec{names: []string{"panel.example.ir"}})
	_, err := certcheck.Check([]byte(chain), certcheck.Panel, certcheck.Scope{Host: "panel.example.ir"}, now, optsEmbedded(key))
	if !errors.Is(err, certcheck.ErrNotPublic) {
		t.Fatalf("a release build trusted the lab root: %v", err)
	}
}
