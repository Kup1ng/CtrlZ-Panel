package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

var now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

// lab is a root of the shape `ctrlz root init` makes, as far as roles go: two root keys that sign the bundle role (2 of 2 is
// enough to show a threshold), one catalog key. Key files are written the way `ctrlz root keygen` writes them.
type lab struct {
	root        string
	r1, r2, cat string
}

func newLab(t *testing.T) lab {
	t.Helper()
	dir := t.TempDir()
	var pubs []*signv1.PublicKey
	var files []string
	for i, name := range []string{"r1.key", "r2.key", "cat.key"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pem, err := trust.MarshalPrivate(priv)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
		pubs = append(pubs, &signv1.PublicKey{KeyId: manifest.KeyID(pub), Ed25519: pub})
		_ = i
	}
	far := now.Add(365 * 24 * time.Hour).Unix()
	root := &signv1.Root{Version: 1, ExpiresAt: far, Keys: pubs, Threshold: 2,
		RootKeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId},
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId}, Threshold: 2, ExpiresAt: far},
			{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{pubs[2].KeyId}, Threshold: 1, ExpiresAt: far},
		}}
	raw, err := trust.EncodeRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	rp := filepath.Join(dir, "root.json")
	if err := os.WriteFile(rp, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return lab{root: rp, r1: files[0], r2: files[1], cat: files[2]}
}

// readBack opens the file with the reader a panel uses and returns the kind its signed manifest names.
func readBack(t *testing.T, l lab, file string) signv1.Kind {
	t.Helper()
	root, err := trust.ReadRootFile(l.root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.ReadArchive(bytes.NewReader(b), root, signv1.Kind_KIND_UNSPECIFIED, now.Unix(),
		func(signv1.Kind) uint64 { return 0 },
		func(string, uint64) (io.WriteCloser, error) { return discard{}, nil })
	if err != nil {
		t.Fatalf("the reader refuses the file: %v", err)
	}
	return m.Kind
}

// Each reserved kind is made by the role that owns it, and the file passes the reader: that is what makes the import's refusal
// the kind rule (kind_refused) and not a bad signature.
func TestMakeWritesAFileTheReaderAcceptsForEachReservedKind(t *testing.T) {
	l := newLab(t)
	cases := []struct {
		kind string
		keys []string
		want signv1.Kind
	}{
		{"certs", []string{l.cat}, signv1.Kind_KIND_CERTS},
		{"images", []string{l.r1, l.r2}, signv1.Kind_KIND_IMAGES},
	}
	for _, c := range cases {
		out := filepath.Join(t.TempDir(), c.kind+".ctrlz")
		if err := Make(c.kind, l.root, c.keys, out, now); err != nil {
			t.Fatalf("%s: %v", c.kind, err)
		}
		if got := readBack(t, l, out); got != c.want {
			t.Errorf("%s: the manifest names %v", c.kind, got)
		}
	}
}

// The role split is the one 9.1 and shared/manifest.RoleFor give: certs is a catalog kind, images a bundle kind. A file signed
// by the wrong role must not be written, or the lab would show a signature refusal where it claims a kind refusal.
func TestMakeRefusesTheWrongRoleAndWritesNothing(t *testing.T) {
	l := newLab(t)
	for _, c := range []struct {
		kind string
		keys []string
	}{
		{"certs", []string{l.r1, l.r2}},
		{"images", []string{l.cat}},
		{"images", []string{l.r1}}, // one of two
	} {
		out := filepath.Join(t.TempDir(), "x.ctrlz")
		if err := Make(c.kind, l.root, c.keys, out, now); err == nil {
			t.Errorf("%s signed with %d key(s) of the wrong role was made", c.kind, len(c.keys))
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a file was written although the signature does not verify", c.kind)
		}
	}
}

// Any other kind is the product builder's, and an existing output is never replaced.
func TestMakeRefusesAProductKindAndAnExistingFile(t *testing.T) {
	l := newLab(t)
	out := filepath.Join(t.TempDir(), "x.ctrlz")
	for _, k := range []string{"node", "filters", "panel", "", "CERTS"} {
		if err := Make(k, l.root, []string{l.r1, l.r2}, out, now); err == nil {
			t.Errorf("kind %q was made", k)
		}
	}
	if err := Make("images", l.root, []string{l.r1, l.r2}, out, now); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(out)
	if err := Make("images", l.root, []string{l.r1, l.r2}, out, now); err == nil {
		t.Error("an existing file was replaced")
	}
	after, _ := os.ReadFile(out)
	if !bytes.Equal(before, after) {
		t.Error("the existing file changed")
	}
}

// The command line keeps its contract with lab-release.sh: exit 2 for a wrong use, 1 for a refusal, 0 for a file.
func TestRunExitCodes(t *testing.T) {
	l := newLab(t)
	var e bytes.Buffer
	if rc := run(nil, &e, now); rc != 2 || !strings.Contains(e.String(), "usage") {
		t.Fatalf("no arguments: %d %q", rc, e.String())
	}
	out := filepath.Join(t.TempDir(), "r.ctrlz")
	if rc := run([]string{"--kind", "node", "--root", l.root, "--key", l.r1, "--out", out}, &e, now); rc != 1 {
		t.Fatalf("a product kind: %d", rc)
	}
	if rc := run([]string{"--kind", "images", "--root", l.root, "--key", l.r1, "--key", l.r2, "--out", out}, &e, now); rc != 0 {
		t.Fatalf("images: %d %q", rc, e.String())
	}
}
