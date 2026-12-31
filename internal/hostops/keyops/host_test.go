package keyops

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// A key write leaves only the key file, and CleanTemp removes what a killed write left and nothing else: a temporary file of
// another writer and the key files stay. Mutations caught: a temporary name that CleanTemp does not know, and a pattern so wide
// that it takes another file.
func TestHostCleanTemp(t *testing.T) {
	dir := t.TempDir()
	h := Host{SecretsDir: dir}
	text := secret.NewBytes([]byte("# ctrlz keyring domain=auth_mac\n"))
	defer text.Wipe()
	if err := h.WriteKeyFile(keyring.DomainAuthMAC, text); err != nil {
		t.Fatal(err)
	}
	keep := []string{"kek_auth_mac", ".tmp-123", "kek_auth_mac.tmp", ".policy_key.aa.tmp", "kek_root"}
	for _, name := range append([]string{".kek_auth_mac.0011223344556677.tmp", ".pub_invite_sign.8899aabbccddeeff.tmp"}, keep[1:]...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n, err := h.CleanTemp()
	if err != nil || n != 2 {
		t.Fatalf("removed %d: %v", n, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	slices.Sort(keep)
	if !slices.Equal(left, keep) {
		t.Errorf("left %v, want %v", left, keep)
	}
}
