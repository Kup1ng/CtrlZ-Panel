package restore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// rootChain makes a root of version 1 and the envelope that takes it to version 2, signed by two of its three root keys.
func rootChain(t *testing.T) (v1, v2 *signv1.Root, env *signv1.Envelope) {
	t.Helper()
	var signers []ed25519.PrivateKey
	var rootPubs []ed25519.PublicKey
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signers, rootPubs = append(signers, priv), append(rootPubs, pub)
	}
	pp, _, _ := ed25519.GenerateKey(rand.Reader)
	cp, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	v1, err := trust.NewRoot(trust.InitInput{Now: now, RootPubs: rootPubs, PolicyPubs: []ed25519.PublicKey{pp}, CatalogPubs: []ed25519.PublicKey{cp}})
	if err != nil {
		t.Fatal(err)
	}
	rot, err := trust.Rotate(trust.RotateInput{Old: v1, Signers: signers[:2], Now: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return v1, rot.Root, rot.Envelope
}

// TestPlaceRootPlacesAChainThatTheInstalledRootProves (R3-3 d): the installed root is version 1, the object holds version 2 and the envelope that the root of
// version 1 signed. The file is placed with its envelope. A chain made by another root set is refused with the installed root unchanged. Mutation: a placeRoot
// that always refuses fails the first half; one that skips VerifyRoot places the foreign root.
func TestPlaceRootPlacesAChainThatTheInstalledRootProves(t *testing.T) {
	v1, v2, env := rootChain(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, trust.RootsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	b1, _ := trust.EncodeRoot(v1)
	wf(t, filepath.Join(dir, trust.RootFile), string(b1), 0o644)
	b2, _ := trust.EncodeRoot(v2)
	eb, err := trust.EncodeEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	set := &SecretsSet{Entries: entriesOf(map[string][]byte{"trust/root.json": b2, "trust/roots/2.json": eb})}
	placed, note, err := placeRoot(dir, set)
	if err != nil || !placed || !strings.Contains(note, "version 2") {
		t.Fatalf("a proved chain: %v %q %v", placed, note, err)
	}
	got, err := trust.ReadRootFile(filepath.Join(dir, trust.RootFile))
	if err != nil || got.Version != 2 {
		t.Fatalf("the installed root after the placing: %v %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, trust.RootsDir, "2.json")); err != nil {
		t.Fatalf("the envelope was not placed: %v", err)
	}

	// a chain from a root set that this server never had
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, trust.RootsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	wf(t, filepath.Join(dir2, trust.RootFile), string(b1), 0o644)
	_, fv2, fenv := rootChain(t)
	fb2, _ := trust.EncodeRoot(fv2)
	feb, _ := trust.EncodeEnvelope(fenv)
	placed, note, err = placeRoot(dir2, &SecretsSet{Entries: entriesOf(map[string][]byte{"trust/root.json": fb2, "trust/roots/2.json": feb})})
	if err != nil || placed || !strings.Contains(note, "refused") {
		t.Fatalf("a foreign chain: %v %q %v", placed, note, err)
	}
	if cur, _ := os.ReadFile(filepath.Join(dir2, trust.RootFile)); !bytes.Equal(cur, b1) {
		t.Fatal("the installed root changed")
	}
}
