package hubinstall

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// kindWorld is a trust directory and a bundles tree that share one directory, with a root that grants both the offline bundle role and the
// online catalog role, and the keys of both so a test signs as either.
type kindWorld struct {
	t       *testing.T
	dir     string
	now     time.Time
	bundle  []ed25519.PrivateKey
	catalog []ed25519.PrivateKey
	bids    [][]byte
	cids    [][]byte
}

func newKindWorld(t *testing.T) *kindWorld {
	t.Helper()
	w := &kindWorld{t: t, dir: t.TempDir(), now: time.Now()}
	var keys []*signv1.PublicKey
	gen := func(n int) (priv []ed25519.PrivateKey, ids [][]byte) {
		for i := 0; i < n; i++ {
			pub, pk, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			id := manifest.KeyID(pub)
			keys, priv, ids = append(keys, &signv1.PublicKey{KeyId: id, Ed25519: pub}), append(priv, pk), append(ids, id)
		}
		return priv, ids
	}
	w.bundle, w.bids = gen(3)
	w.catalog, w.cids = gen(1)
	exp := w.now.Add(365 * 24 * time.Hour).Unix()
	root := &signv1.Root{Version: 1, ExpiresAt: exp, Keys: keys, Threshold: 2, RootKeyIds: w.bids,
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: w.bids, Threshold: 2, ExpiresAt: exp},
			{Role: signv1.Role_ROLE_CATALOG, KeyIds: w.cids, Threshold: 1, ExpiresAt: exp},
		}}
	rj, err := protojson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	w.write("root.json", rj)
	return w
}

func (w *kindWorld) write(rel string, b []byte) {
	full := filepath.Join(w.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(full, b, 0o644); err != nil {
		w.t.Fatal(err)
	}
}

// bundle1 writes <dirKind>/<version>/ with the files and a manifest of kind, signed by the keys of the role the kind calls for, or by the
// other role's keys when wrongRole is set.
func (w *kindWorld) bundle1(dirKind string, kind signv1.Kind, version uint64, files map[string][]byte, wrongRole bool) {
	w.t.Helper()
	exp := w.now.Add(90 * 24 * time.Hour).Unix()
	m := &signv1.Manifest{Kind: kind, Version: version, CreatedAt: w.now.Unix(), ExpiresAt: exp, MinVersion: 1}
	for name, b := range files {
		sum := sha256.Sum256(b)
		m.Files = append(m.Files, &signv1.FileEntry{Path: name, Sha256: sum[:], Size: uint64(len(b))})
	}
	payload, err := proto.Marshal(m)
	if err != nil {
		w.t.Fatal(err)
	}
	typ := manifest.ManifestPayloadType(kind)
	role, _ := manifest.RoleFor(typ)
	signers, ids := w.bundle, w.bids
	if (role == signv1.Role_ROLE_CATALOG) != wrongRole {
		signers, ids = w.catalog, w.cids
	}
	env := &signv1.Envelope{PayloadType: typ, Payload: payload}
	for i := range signers {
		if i == 2 {
			break
		}
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: ids[i], Sig: ed25519.Sign(signers[i], manifest.SigningInput(typ, payload))})
	}
	sj, err := protojson.Marshal(env)
	if err != nil {
		w.t.Fatal(err)
	}
	base := dirKind + "/" + strconv.FormatUint(version, 10) + "/"
	w.write(base+"manifest.json", sj)
	for name, b := range files {
		w.write(base+name, b)
	}
}

func (w *kindWorld) handler() *Handler {
	return New(Config{BundlesDir: w.dir, TrustDir: w.dir, Now: func() time.Time { return w.now }})
}

// Each fetchable kind is served from its own directory, from a manifest that verifies for that kind with the role the kind calls for.
func TestOpenBundleFileServesEveryFetchableKindFromItsOwnDirectory(t *testing.T) {
	w := newKindWorld(t)
	cases := []struct {
		dir  string
		kind signv1.Kind
		file string
	}{
		{"geoip", signv1.Kind_KIND_GEOIP, "country.mmdb"},
		{"dnsroot", signv1.Kind_KIND_DNSROOT, "root.zone"},
		{"node", signv1.Kind_KIND_NODE, "bin/x"},
		{"xray", signv1.Kind_KIND_XRAY, "bin/xray"},
		{"unbound", signv1.Kind_KIND_UNBOUND, "debs/a.deb"},
		{"os_debs", signv1.Kind_KIND_OS_DEBS, "debs/b.deb"},
	}
	for _, c := range cases {
		w.bundle1(c.dir, c.kind, 7, map[string][]byte{c.file: []byte("payload of " + c.dir)}, false)
	}
	h := w.handler()
	for _, c := range cases {
		f, size, err := h.OpenBundleFile(c.kind, 7, c.file)
		if err != nil {
			t.Fatalf("%s: %v", c.dir, err)
		}
		if got := string(readAll(t, f, size)); got != "payload of "+c.dir {
			t.Fatalf("%s: served %q", c.dir, got)
		}
		mf, msize, err := h.OpenBundleFile(c.kind, 7, "manifest.json")
		if err != nil {
			t.Fatalf("%s manifest: %v", c.dir, err)
		}
		readAll(t, mf, msize)
		// Another version of the same kind is not there.
		if _, _, err := h.OpenBundleFile(c.kind, 8, c.file); !errors.Is(err, ErrNoFile) {
			t.Fatalf("%s version 8: %v", c.dir, err)
		}
		// A file of another kind's bundle is not this kind's.
		for _, other := range cases {
			if other.kind != c.kind && other.file != c.file {
				if _, _, err := h.OpenBundleFile(c.kind, 7, other.file); !errors.Is(err, ErrNoFile) {
					t.Fatalf("%s served %s: %v", c.dir, other.file, err)
				}
			}
		}
	}
}

// The kinds that a node never fetches have no directory to serve from, whatever the tree holds: a services bundle carries the never-proxied
// list in plain text (D42), and a filters bundle is the catalogue's own.
func TestOpenBundleFileServesNoServicesOrFiltersBundle(t *testing.T) {
	w := newKindWorld(t)
	w.bundle1("services", signv1.Kind_KIND_SERVICES, 5, map[string][]byte{"list.txt": []byte("never proxied")}, false)
	w.bundle1("filters", signv1.Kind_KIND_FILTERS, 5, map[string][]byte{"f.txt": []byte("filter")}, false)
	h := w.handler()
	for _, k := range []signv1.Kind{signv1.Kind_KIND_SERVICES, signv1.Kind_KIND_FILTERS, signv1.Kind_KIND_CERTS, signv1.Kind_KIND_IMAGES, signv1.Kind_KIND_PANEL, signv1.Kind_KIND_UNSPECIFIED} {
		for _, rel := range []string{"manifest.json", "list.txt", "f.txt"} {
			if _, _, err := h.OpenBundleFile(k, 5, rel); !errors.Is(err, ErrNoFile) {
				t.Fatalf("kind %v %s: %v", k, rel, err)
			}
		}
	}
}

// A manifest is read for the kind it sits under: a validly signed services manifest copied into geoip/5 is not a geoip bundle, and a dnsroot
// manifest that lists a file outside its closed list gives no byte of that file (the signature is good, so only the list can refuse it).
func TestOpenBundleFileHoldsAKindToItsOwnManifestAndItsClosedList(t *testing.T) {
	w := newKindWorld(t)
	w.bundle1("geoip", signv1.Kind_KIND_SERVICES, 5, map[string][]byte{"country.mmdb": []byte("x")}, false)
	w.bundle1("dnsroot", signv1.Kind_KIND_DNSROOT, 5, map[string][]byte{"root.zone": []byte("z"), "extra.txt": []byte("secret")}, false)
	h := w.handler()
	if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_GEOIP, 5, "country.mmdb"); !errors.Is(err, ErrNoFile) {
		t.Fatalf("a services manifest under geoip: %v", err)
	}
	for _, rel := range []string{"root.zone", "extra.txt", "manifest.json"} {
		if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_DNSROOT, 5, rel); !errors.Is(err, ErrNoFile) {
			t.Fatalf("dnsroot with another file listed, %s: %v", rel, err)
		}
	}
}

// The role is the kind's: a geoip manifest signed with the offline bundle keys, and a node manifest signed with the catalog key, do not verify.
func TestOpenBundleFileRefusesAManifestSignedByTheOtherRole(t *testing.T) {
	w := newKindWorld(t)
	w.bundle1("geoip", signv1.Kind_KIND_GEOIP, 5, map[string][]byte{"country.mmdb": []byte("x")}, true)
	w.bundle1("node", signv1.Kind_KIND_NODE, 5, map[string][]byte{"bin/x": []byte("x")}, true)
	h := w.handler()
	if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_GEOIP, 5, "manifest.json"); !errors.Is(err, ErrNoFile) {
		t.Fatalf("geoip signed by the bundle role: %v", err)
	}
	if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_NODE, 5, "manifest.json"); !errors.Is(err, ErrNoFile) {
		t.Fatalf("node signed by the catalog role: %v", err)
	}
}

// A link planted at the file level gives no byte of another file (p6-ops 11.1): the tree is read through one os.Root.
func TestOpenBundleFileFollowsNoLinkInTheTree(t *testing.T) {
	w := newKindWorld(t)
	w.bundle1("geoip", signv1.Kind_KIND_GEOIP, 5, map[string][]byte{"country.mmdb": []byte("good")}, false)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "country.mmdb"), []byte("good"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := w.handler()
	full := filepath.Join(w.dir, "geoip", "5", "country.mmdb")
	if err := os.Remove(full); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "country.mmdb"), full); err != nil {
		t.Skipf("no symlinks on this host: %v", err)
	}
	if _, _, err := h.OpenBundleFile(signv1.Kind_KIND_GEOIP, 5, "country.mmdb"); !errors.Is(err, ErrNoFile) {
		t.Fatalf("a link at the file level: %v", err)
	}
}
