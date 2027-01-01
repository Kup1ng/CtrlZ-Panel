package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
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

// builtDir is a bundle directory as `build dir` leaves it: the files and the unsigned manifest beside them.
func builtDir(t *testing.T, kind signv1.Kind) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bundle")
	p := release.Params{Kind: kind, Version: manifest.VersionNumber(now.Unix()) + 3, CreatedAt: now.Unix(), ExpiresAt: release.ExpiryFor(kind, now.Unix())}
	p.MinVersion = p.Version
	if _, err := release.BuildDir(dir, p, []release.Input{{Path: "base/services.json", Data: []byte("[]")}, {Path: "sources.json", Data: []byte("{}")}}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// An expired file is the built bundle, whole, with a good signature and a date that has run out: a panel that refuses it can have
// refused it for nothing else.
//
// Mutations that fail it: the dates left as they were built; the version moved; a file of the directory left out; the signature
// made before the dates were changed.
func TestExpireSignsTheBuiltBundleWithDatesInThePast(t *testing.T) {
	l := newLab(t)
	dir := builtDir(t, signv1.Kind_KIND_SERVICES)
	out := filepath.Join(t.TempDir(), "expired.ctrlz")
	var e bytes.Buffer
	if rc := run([]string{"--expire", dir, "--root", l.root, "--key", l.cat, "--out", out}, &e, now); rc != 0 {
		t.Fatalf("exit %d: %s", rc, e.String())
	}
	root, err := trust.ReadRootFile(l.root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readArchive(b, root, signv1.Kind_KIND_SERVICES, now); !errors.Is(err, manifest.ErrManifestExpired) {
		t.Fatalf("today: %v", err)
	}
	m, err := readArchive(b, root, signv1.Kind_KIND_SERVICES, now.Add(-2*time.Hour))
	if err != nil {
		t.Fatalf("before it ran out: %v", err)
	}
	if len(m.Files) != 2 || m.Version != manifest.VersionNumber(now.Unix())+3 || m.ExpiresAt >= now.Unix() {
		t.Errorf("files %d, version %d, expires %d", len(m.Files), m.Version, m.ExpiresAt)
	}
}

// Mutations that fail it: a kind other than services dated in the past; a file changed after the build taken; a key of another
// role taken; a file written after a refusal.
func TestExpireRefusesAndWritesNothing(t *testing.T) {
	l := newLab(t)
	changed := builtDir(t, signv1.Kind_KIND_SERVICES)
	if err := os.WriteFile(filepath.Join(changed, "sources.json"), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		dir  string
		keys []string
	}{
		"another kind":   {builtDir(t, signv1.Kind_KIND_FILTERS), []string{l.cat}},
		"a changed file": {changed, []string{l.cat}},
		"the wrong role": {builtDir(t, signv1.Kind_KIND_SERVICES), []string{l.r1, l.r2}},
		"no directory":   {filepath.Join(t.TempDir(), "none"), []string{l.cat}},
	} {
		out := filepath.Join(t.TempDir(), "x.ctrlz")
		if err := Expire(c.dir, l.root, c.keys, out, now); err == nil {
			t.Errorf("%s: made", name)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a file was written", name)
		}
	}
	var e bytes.Buffer
	if rc := run([]string{"--expire", "d", "--kind", "certs", "--root", l.root, "--key", l.cat, "--out", "x"}, &e, now); rc != 2 {
		t.Errorf("--expire with --kind: exit %d", rc)
	}
}

// The command line keeps its contract with lab-release.sh: exit 2 for a wrong use, 1 for a refusal, 0 for a file.
// The key id is the one the panel names a signer by, read from the public file alone.
//
// Mutations caught: another digest or length than trust.KeyIDHex, and a private key file taken.
func TestKeyIDWritesTheIDOfAPublicKeyFileOnly(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pubPEM, err := trust.MarshalPublic(pub)
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := trust.MarshalPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"k.pub": pubPEM, "k": privPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var e bytes.Buffer
	out := filepath.Join(dir, "id")
	if rc := run([]string{"--keyid", filepath.Join(dir, "k.pub"), "--out", out}, &e, now); rc != 0 {
		t.Fatalf("a public key: %d %q", rc, e.String())
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != trust.KeyIDHex(pub)+"\n" {
		t.Errorf("wrote %q (%v), want %s", got, err, trust.KeyIDHex(pub))
	}
	private := filepath.Join(dir, "of-private")
	if rc := run([]string{"--keyid", filepath.Join(dir, "k"), "--out", private}, &e, now); rc != 1 {
		t.Errorf("a private key file: %d, want it refused", rc)
	}
	if _, err := os.Stat(private); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file was written for a private key (%v)", err)
	}
	if rc := run([]string{"--keyid", filepath.Join(dir, "k.pub"), "--kind", "certs", "--out", private}, &e, now); rc != 2 {
		t.Errorf("--keyid beside --kind: %d, want the usage", rc)
	}
}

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
