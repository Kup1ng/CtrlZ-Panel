package backup

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// No key on the server is not another key, and a half done rotation counts by either half. Mutations: taking a missing sign.key for another key stops
// every restore on a rebuilt server; judging by sign.key alone stops one after a rotation that died between its key line and the rename.
func TestSignsOtherThan(t *testing.T) {
	conf := t.TempDir()
	e := &Env{Paths: Paths{Conf: conf}}
	a, err := catalog.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := catalog.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want := func(chain *catalog.Signer, other bool, what string) {
		t.Helper()
		got, err := e.SignsOtherThan(chain.Public())
		if err != nil || got != other {
			t.Errorf("%s: %v %v, want %v", what, got, err, other)
		}
	}
	want(a, false, "a server with no key")
	if err := os.WriteFile(filepath.Join(conf, "sign.key"), a.Text(), 0o600); err != nil {
		t.Fatal(err)
	}
	want(a, false, "the chain's key")
	want(b, true, "another key")
	if err := os.WriteFile(filepath.Join(conf, "sign.key.next"), b.Text(), 0o600); err != nil {
		t.Fatal(err)
	}
	want(b, false, "the next key of a rotation")
}
