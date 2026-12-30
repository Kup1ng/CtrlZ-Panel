package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

var testNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// keyset is every key a test root uses. The keys are made here, never read from a file.
type keyset struct {
	root    []ed25519.PrivateKey
	policy  ed25519.PrivateKey
	catalog ed25519.PrivateKey
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func newKeyset(t *testing.T) keyset {
	t.Helper()
	return keyset{root: []ed25519.PrivateKey{newKey(t), newKey(t), newKey(t)}, policy: newKey(t), catalog: newKey(t)}
}

func pubs(ks ...ed25519.PrivateKey) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, k := range ks {
		out = append(out, PublicOf(k))
	}
	return out
}

func firstRoot(t *testing.T, ks keyset) *signv1.Root {
	t.Helper()
	r, err := NewRoot(InitInput{Now: testNow, RootPubs: pubs(ks.root...), PolicyPubs: pubs(ks.policy), CatalogPubs: pubs(ks.catalog)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func grantOf(r *signv1.Root, role signv1.Role) *signv1.RoleGrant {
	for _, g := range r.Roles {
		if g.Role == role {
			return g
		}
	}
	return nil
}

func idHex(k ed25519.PrivateKey) string { return KeyIDHex(PublicOf(k)) }

func hexIDs(g *signv1.RoleGrant) []string {
	var out []string
	for _, id := range g.KeyIds {
		out = append(out, hex.EncodeToString(id))
	}
	sort.Strings(out)
	return out
}

func TestNewRootHasTheShapeEveryNodeExpects(t *testing.T) {
	ks := newKeyset(t)
	r := firstRoot(t, ks)
	if r.Version != 1 || r.Threshold != 2 || len(r.RootKeyIds) != 3 {
		t.Fatalf("version %d threshold %d root keys %d", r.Version, r.Threshold, len(r.RootKeyIds))
	}
	if want := testNow.AddDate(3, 0, 0).Unix(); r.ExpiresAt != want {
		t.Errorf("root expiry %d, want three years: %d", r.ExpiresAt, want)
	}
	bundle := grantOf(r, signv1.Role_ROLE_BUNDLE)
	if bundle == nil || bundle.Threshold != 2 || len(bundle.KeyIds) != 3 {
		t.Fatalf("bundle grant %+v", bundle)
	}
	// SC 13: a bundle grant holds root keys only.
	for _, id := range bundle.KeyIds {
		found := false
		for _, rid := range r.RootKeyIds {
			found = found || string(id) == string(rid)
		}
		if !found {
			t.Errorf("bundle grant holds a key that is not a root key")
		}
	}
	if g := grantOf(r, signv1.Role_ROLE_POLICY); g == nil || g.ExpiresAt != testNow.AddDate(1, 0, 0).Unix() || hexIDs(g)[0] != idHex(ks.policy) {
		t.Errorf("policy grant %+v", g)
	}
	if g := grantOf(r, signv1.Role_ROLE_CATALOG); g == nil || g.ExpiresAt != testNow.AddDate(1, 0, 0).Unix() || hexIDs(g)[0] != idHex(ks.catalog) {
		t.Errorf("catalog grant %+v", g)
	}
	// The result is a root the verifier takes: two root keys sign a node bundle, the policy key alone does not.
	nodeType := manifest.ManifestPayloadType(signv1.Kind_KIND_NODE)
	payload := []byte("x")
	signed := func(keys ...ed25519.PrivateKey) *signv1.Envelope {
		e := &signv1.Envelope{PayloadType: nodeType, Payload: payload}
		if err := sign(e, keys, nil); err != nil {
			t.Fatal(err)
		}
		return e
	}
	now := testNow.Unix()
	if _, err := manifest.Verify(signed(ks.root[0], ks.root[2]), r, signv1.Role_ROLE_BUNDLE, nodeType, now); err != nil {
		t.Errorf("two root keys: %v", err)
	}
	if _, err := manifest.Verify(signed(ks.root[0]), r, signv1.Role_ROLE_BUNDLE, nodeType, now); err == nil {
		t.Errorf("one root key signed a node bundle")
	}
	if _, err := manifest.Verify(signed(ks.policy, ks.catalog), r, signv1.Role_ROLE_BUNDLE, nodeType, now); err == nil {
		t.Errorf("the online keys signed a node bundle")
	}
}

func TestNewRootRefuses(t *testing.T) {
	ks := newKeyset(t)
	base := func() InitInput {
		return InitInput{Now: testNow, RootPubs: pubs(ks.root...), PolicyPubs: pubs(ks.policy), CatalogPubs: pubs(ks.catalog)}
	}
	cases := map[string]func(*InitInput){
		"two root keys":             func(in *InitInput) { in.RootPubs = in.RootPubs[:2] },
		"no policy key":             func(in *InitInput) { in.PolicyPubs = nil },
		"policy key is a root key":  func(in *InitInput) { in.PolicyPubs = pubs(ks.root[0]) },
		"catalog key is policy key": func(in *InitInput) { in.CatalogPubs = pubs(ks.policy) },
		"catalog key is a root key": func(in *InitInput) { in.CatalogPubs = pubs(ks.root[1]) },
		"a short public key":        func(in *InitInput) { in.CatalogPubs = []ed25519.PublicKey{{1, 2, 3}} },
	}
	for name, mut := range cases {
		in := base()
		mut(&in)
		if _, err := NewRoot(in); err == nil {
			t.Errorf("%s: NewRoot accepted it", name)
		}
	}
	// No catalog key is a root with no catalog grant (the P4 form), not an error.
	in := base()
	in.CatalogPubs = nil
	r, err := NewRoot(in)
	if err != nil || grantOf(r, signv1.Role_ROLE_CATALOG) != nil {
		t.Errorf("no catalog key: %v, grant %v", err, grantOf(r, signv1.Role_ROLE_CATALOG))
	}
}

func TestLabKeyIsRefusedUnlessALabBuild(t *testing.T) {
	ks := newKeyset(t)
	r := firstRoot(t, ks)
	id, _ := hex.DecodeString(LabKeyIDs()[0])
	r.Keys = append(r.Keys, &signv1.PublicKey{KeyId: id, Ed25519: make([]byte, 32)})
	if err := CheckNotLab(r, false); !errors.Is(err, ErrLabKey) {
		t.Errorf("a lab key id in the root: %v", err)
	}
	if err := CheckNotLab(r, true); err != nil {
		t.Errorf("a lab build must accept it: %v", err)
	}
	if err := CheckNotLab(firstRoot(t, ks), false); err != nil {
		t.Errorf("control: %v", err)
	}
}

func rotateWith(t *testing.T, old *signv1.Root, in RotateInput) (*Rotation, error) {
	t.Helper()
	in.Old = old
	if in.Now.IsZero() {
		in.Now = testNow.Add(24 * time.Hour)
	}
	return Rotate(in)
}

func TestRotateKeepsKeysAndStartsEveryLifeAgain(t *testing.T) {
	ks := newKeyset(t)
	old := firstRoot(t, ks)
	later := testNow.AddDate(0, 8, 0)
	rot, err := rotateWith(t, old, RotateInput{Signers: []ed25519.PrivateKey{ks.root[0], ks.root[1]}, Now: later})
	if err != nil {
		t.Fatal(err)
	}
	if rot.Root.Version != 2 {
		t.Errorf("version %d", rot.Root.Version)
	}
	if rot.Root.ExpiresAt != later.AddDate(3, 0, 0).Unix() {
		t.Errorf("the root's life did not start again")
	}
	for _, role := range []signv1.Role{signv1.Role_ROLE_POLICY, signv1.Role_ROLE_CATALOG} {
		if g := grantOf(rot.Root, role); g == nil || g.ExpiresAt != later.AddDate(1, 0, 0).Unix() {
			t.Errorf("role %v: life did not start again: %+v", role, g)
		}
	}
	// A role without an option keeps its keys, and nothing comes or goes.
	for _, d := range rot.Diff {
		if len(d.Added)+len(d.Removed) != 0 {
			t.Errorf("grant %s changed: %+v", d.Role, d)
		}
	}
	// The envelope is one a node takes from the old root.
	if _, err := manifest.VerifyRoot(rot.Envelope, old); err != nil {
		t.Errorf("VerifyRoot: %v", err)
	}
}

func TestRotateThresholds(t *testing.T) {
	ks := newKeyset(t)
	old := firstRoot(t, ks)
	if _, err := rotateWith(t, old, RotateInput{Signers: []ed25519.PrivateKey{ks.root[0]}}); !errors.Is(err, manifest.ErrThreshold) {
		t.Errorf("one root key signed a rotation: %v", err)
	}
	// The same key file twice is one signer, not two.
	if _, err := rotateWith(t, old, RotateInput{Signers: []ed25519.PrivateKey{ks.root[0], ks.root[0]}}); !errors.Is(err, manifest.ErrThreshold) {
		t.Errorf("one key given twice counted as two: %v", err)
	}
	// The online keys cannot sign a root, and the refusal names the wrong file.
	if _, err := rotateWith(t, old, RotateInput{Signers: []ed25519.PrivateKey{ks.root[0], ks.policy}}); !errors.Is(err, ErrEnvelopeKey) {
		t.Errorf("a policy key among the signers: %v", err)
	}
	if _, err := rotateWith(t, old, RotateInput{Signers: []ed25519.PrivateKey{ks.root[0], newKey(t)}}); !errors.Is(err, ErrEnvelopeKey) {
		t.Errorf("a stranger's key among the signers: %v", err)
	}
}

func TestRotateReplacesARootKeyOnlyWhenTheNewKeyCoSigns(t *testing.T) {
	ks := newKeyset(t)
	old := firstRoot(t, ks)
	fresh := newKey(t)
	rep := []Replacement{{OldID: idHex(ks.root[2]), New: PublicOf(fresh)}}

	// One key replaced and the two kept keys sign: the new root {0, 1, fresh} meets its threshold of 2 with the kept keys, so
	// the replaced key's successor need not sign. Two keys replaced is the case that needs it (below).
	rot, err := rotateWith(t, old, RotateInput{Signers: []ed25519.PrivateKey{ks.root[0], ks.root[1]}, Replace: rep})
	if err != nil {
		t.Fatalf("replace one key, signed by the two kept keys: %v", err)
	}
	var added, removed []string
	for _, d := range rot.Diff {
		if d.Role == "root" {
			added, removed = d.Added, d.Removed
		}
	}
	if len(added) != 1 || added[0] != KeyIDHex(PublicOf(fresh)) || len(removed) != 1 || removed[0] != idHex(ks.root[2]) {
		t.Errorf("diff of the root keys: +%v -%v", added, removed)
	}
	if g := grantOf(rot.Root, signv1.Role_ROLE_BUNDLE); len(g.KeyIds) != 3 || !contains(hexIDs(g), KeyIDHex(PublicOf(fresh))) || contains(hexIDs(g), idHex(ks.root[2])) {
		t.Errorf("the bundle grant did not follow the root keys: %v", hexIDs(g))
	}

	// Two keys replaced, signed by the one kept key and the old ones that are gone: the old threshold is met, the new
	// root's is not, and the tool says which side lacks.
	a, b := newKey(t), newKey(t)
	rep2 := []Replacement{{OldID: idHex(ks.root[1]), New: PublicOf(a)}, {OldID: idHex(ks.root[2]), New: PublicOf(b)}}
	if _, err := rotateWith(t, old, RotateInput{Signers: []ed25519.PrivateKey{ks.root[0], ks.root[1]}, Replace: rep2}); !errors.Is(err, manifest.ErrRootNotCoSigned) {
		t.Errorf("a new root that its own keys did not sign: %v", err)
	}
	if _, err := rotateWith(t, old, RotateInput{Signers: []ed25519.PrivateKey{ks.root[0], ks.root[1], a}, Replace: rep2}); err != nil {
		t.Errorf("the replaced keys' successors signed: %v", err)
	}
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}

func TestRotateReplacementRefusals(t *testing.T) {
	ks := newKeyset(t)
	old := firstRoot(t, ks)
	signers := []ed25519.PrivateKey{ks.root[0], ks.root[1]}
	fresh := PublicOf(newKey(t))
	cases := map[string][]Replacement{
		"an id that is no root key":     {{OldID: idHex(ks.policy), New: fresh}},
		"an id that is not hex":         {{OldID: "zz", New: fresh}},
		"the same key twice":            {{OldID: idHex(ks.root[2]), New: fresh}, {OldID: idHex(ks.root[2]), New: PublicOf(newKey(t))}},
		"a new key the root holds":      {{OldID: idHex(ks.root[2]), New: PublicOf(ks.policy)}},
		"a new key that is an old root": {{OldID: idHex(ks.root[2]), New: PublicOf(ks.root[0])}},
		"a new key of the wrong length": {{OldID: idHex(ks.root[2]), New: ed25519.PublicKey{1}}},
	}
	for name, rep := range cases {
		if _, err := rotateWith(t, old, RotateInput{Signers: signers, Replace: rep}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRotateOnlineGrants(t *testing.T) {
	ks := newKeyset(t)
	old := firstRoot(t, ks)
	signers := []ed25519.PrivateKey{ks.root[0], ks.root[1]}
	p2, c2 := newKey(t), newKey(t)

	// The options of a role are its whole new list.
	rot, err := rotateWith(t, old, RotateInput{Signers: signers, PolicyPubs: pubs(ks.policy, p2), CatalogPubs: pubs(c2)})
	if err != nil {
		t.Fatal(err)
	}
	if got := hexIDs(grantOf(rot.Root, signv1.Role_ROLE_POLICY)); len(got) != 2 || !contains(got, idHex(p2)) || !contains(got, idHex(ks.policy)) {
		t.Errorf("policy grant %v", got)
	}
	if got := hexIDs(grantOf(rot.Root, signv1.Role_ROLE_CATALOG)); len(got) != 1 || got[0] != idHex(c2) {
		t.Errorf("catalog grant %v: the old key must be gone", got)
	}
	var cat GrantDiff
	for _, d := range rot.Diff {
		if d.Role == "catalog" {
			cat = d
		}
	}
	if len(cat.Added) != 1 || cat.Added[0] != idHex(c2) || len(cat.Removed) != 1 || cat.Removed[0] != idHex(ks.catalog) {
		t.Errorf("catalog diff %+v", cat)
	}

	// An online key that is also a root key, or the policy key as a catalog key, is no valid root.
	if _, err := rotateWith(t, old, RotateInput{Signers: signers, PolicyPubs: pubs(ks.root[2])}); err == nil {
		t.Errorf("a root key as a policy key")
	}
	if _, err := rotateWith(t, old, RotateInput{Signers: signers, CatalogPubs: pubs(ks.policy)}); err == nil {
		t.Errorf("the policy key as a catalog key")
	}
	// A first root with no catalog grant gains one by a rotation.
	noCat := firstRoot(t, ks)
	noCat.Roles = []*signv1.RoleGrant{grantOf(noCat, signv1.Role_ROLE_POLICY), grantOf(noCat, signv1.Role_ROLE_BUNDLE)}
	noCat.Keys = noCat.Keys[:4]
	rot, err = rotateWith(t, noCat, RotateInput{Signers: signers, CatalogPubs: pubs(ks.catalog)})
	if err != nil || grantOf(rot.Root, signv1.Role_ROLE_CATALOG) == nil {
		t.Errorf("adding a catalog grant: %v", err)
	}
}

// labKey derives a key of the lab test root the way the Node's generator does (internal/labroot/gen): the seeds of the lab
// root are public on purpose, so a test can have the real keys whose ids the deny list holds.
func labKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ctrlz-lab-root-v1/" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func TestLabKeyIDsAreTheLabRootsAndEveryEntryPointRefusesThem(t *testing.T) {
	names := []string{"root-1", "root-2", "root-3", "policy", "catalog"}
	want := map[string]bool{}
	for _, id := range LabKeyIDs() {
		want[id] = true
	}
	for _, n := range names {
		id := KeyIDHex(PublicOf(labKey(n)))
		if !want[id] {
			t.Errorf("lab key %s (%s) is not on the deny list: the list drifted from the Node's lab root", n, id)
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Errorf("deny list entries that are no lab key: %v", want)
	}

	ks := newKeyset(t)
	lab := labKey("policy")
	if _, err := NewRoot(InitInput{Now: testNow, RootPubs: pubs(ks.root...), PolicyPubs: pubs(lab)}); !errors.Is(err, ErrLabKey) {
		t.Errorf("NewRoot with a lab policy key: %v", err)
	}
	if _, err := NewRoot(InitInput{Now: testNow, RootPubs: pubs(ks.root...), PolicyPubs: pubs(lab), AllowLab: true}); err != nil {
		t.Errorf("a lab build makes a lab root: %v", err)
	}
	old := firstRoot(t, ks)
	signers := []ed25519.PrivateKey{ks.root[0], ks.root[1]}
	if _, err := rotateWith(t, old, RotateInput{Signers: signers, CatalogPubs: pubs(labKey("catalog"))}); !errors.Is(err, ErrLabKey) {
		t.Errorf("Rotate with a lab catalog key: %v", err)
	}

	// An install refuses a rotation that holds a lab key, unless the build is a lab build.
	h := newHost(t)
	file := h.rotation(RotateInput{AllowLab: true, PolicyPubs: pubs(h.ks.policy, lab)})
	if _, err := h.plan(file); !errors.Is(err, ErrLabKey) {
		t.Errorf("install of a root with a lab key: %v", err)
	}
	if _, err := h.plan(file, func(in *InstallInput) { in.AllowLab = true }); err != nil {
		t.Errorf("a lab build installs it: %v", err)
	}
}

func TestKeyFilesRoundTripAndRefuseWhatIsNotOneKey(t *testing.T) {
	k := newKey(t)
	priv, err := MarshalPrivate(k)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := MarshalPublic(PublicOf(k))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParsePrivate(priv); err != nil || !got.Equal(k) {
		t.Errorf("private round trip: %v", err)
	}
	if got, err := ParsePublic(pub); err != nil || !got.Equal(PublicOf(k)) {
		t.Errorf("public round trip: %v", err)
	}
	if !strings.HasPrefix(string(priv), "-----BEGIN PRIVATE KEY-----") || !strings.HasPrefix(string(pub), "-----BEGIN PUBLIC KEY-----") {
		t.Errorf("not the form openssl writes")
	}
	other, _ := MarshalPublic(PublicOf(newKey(t)))
	for name, f := range map[string]func() error{
		"two public keys":      func() error { _, e := ParsePublic(append(append([]byte{}, pub...), other...)); return e },
		"private as public":    func() error { _, e := ParsePublic(priv); return e },
		"public as private":    func() error { _, e := ParsePrivate(pub); return e },
		"garbage":              func() error { _, e := ParsePrivate([]byte("no")); return e },
		"text after the block": func() error { _, e := ParsePublic(append(append([]byte{}, pub...), "x"...)); return e },
	} {
		if f() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSignManifestChecksAgainstTheRoot(t *testing.T) {
	ks := newKeyset(t)
	root := firstRoot(t, ks)
	mk := func(kind signv1.Kind) *signv1.Envelope {
		m := &signv1.Manifest{Kind: kind, Version: 5, CreatedAt: testNow.Unix(), ExpiresAt: testNow.Add(24 * time.Hour).Unix()}
		payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(kind), Payload: payload}
	}
	if err := SignManifest(mk(signv1.Kind_KIND_NODE), []ed25519.PrivateKey{ks.root[0], ks.root[1]}, root, testNow); err != nil {
		t.Errorf("a node manifest by two root keys: %v", err)
	}
	e := mk(signv1.Kind_KIND_NODE)
	if err := SignManifest(e, []ed25519.PrivateKey{ks.root[0]}, root, testNow); err == nil || len(e.Signatures) != 0 {
		t.Errorf("one root key signed a node manifest, or the failed signatures stayed on the envelope: %v", err)
	}
	if err := SignManifest(mk(signv1.Kind_KIND_NODE), []ed25519.PrivateKey{ks.catalog, ks.policy}, root, testNow); err == nil {
		t.Errorf("the online keys signed a node manifest")
	}
	// A data kind is the catalog role's: the catalog key alone signs it, and root keys do not.
	if err := SignManifest(mk(signv1.Kind_KIND_GEOIP), []ed25519.PrivateKey{ks.catalog}, root, testNow); err != nil {
		t.Errorf("geoip by the catalog key: %v", err)
	}
	if err := SignManifest(mk(signv1.Kind_KIND_GEOIP), []ed25519.PrivateKey{ks.root[0], ks.root[1]}, root, testNow); err == nil {
		t.Errorf("geoip by root keys: the catalog role did not sign it")
	}
	if err := SignManifest(&signv1.Envelope{PayloadType: manifest.TypeRoot, Payload: []byte("x")}, []ed25519.PrivateKey{ks.root[0], ks.root[1]}, root, testNow); err == nil {
		t.Errorf("a root envelope was signed as a manifest")
	}
	signed := mk(signv1.Kind_KIND_NODE)
	_ = SignManifest(signed, []ed25519.PrivateKey{ks.root[0], ks.root[1]}, root, testNow)
	if err := SignManifest(signed, []ed25519.PrivateKey{ks.root[0], ks.root[1]}, root, testNow); err == nil {
		t.Errorf("a manifest signed twice")
	}
}

// ---- install ----------------------------------------------------------------------

type host struct {
	t   *testing.T
	dir string
	ks  keyset
	cur *signv1.Root
	// history[v] is the root of version v, so a test can start a node at any version it likes.
	history map[uint64]*signv1.Root
}

func newHost(t *testing.T) *host {
	t.Helper()
	h := &host{t: t, dir: t.TempDir(), ks: newKeyset(t)}
	h.cur = firstRoot(t, h.ks)
	h.history = map[uint64]*signv1.Root{1: h.cur}
	b, err := EncodeRoot(h.cur)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, RootFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *host) rotation(in RotateInput) []byte {
	h.t.Helper()
	if in.Signers == nil {
		in.Signers = []ed25519.PrivateKey{h.ks.root[0], h.ks.root[1]}
	}
	rot, err := rotateWith(h.t, h.cur, in)
	if err != nil {
		h.t.Fatal(err)
	}
	b, err := EncodeEnvelope(rot.Envelope)
	if err != nil {
		h.t.Fatal(err)
	}
	return b
}

func (h *host) plan(file []byte, mut ...func(*InstallInput)) (*InstallPlan, error) {
	in := InstallInput{Dir: h.dir, File: file, Now: testNow.Add(48 * time.Hour), PolicyPub: PublicOf(h.ks.policy), CatalogPub: PublicOf(h.ks.catalog)}
	for _, m := range mut {
		m(&in)
	}
	return PlanInstall(in)
}

func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(dir, p)
			out[rel] = string(b)
		}
		return nil
	})
	return out
}

func TestInstallWritesTheChainTheCatalogListAndTheRoot(t *testing.T) {
	h := newHost(t)
	p, err := h.plan(h.rotation(RotateInput{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	cur, err := ReadRootFile(filepath.Join(h.dir, RootFile))
	if err != nil || cur.Version != 2 {
		t.Fatalf("root.json after install: %v %v", cur, err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, RootsDir, "2.json")); err != nil {
		t.Errorf("roots/2.json: %v", err)
	}
	ck, err := ReadCatalogKeys(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	// The catalog key of this host is the panel's; nothing of the grant is offline.
	if len(ck.Panel) != 1 || ck.Panel[0] != idHex(h.ks.catalog) || len(ck.Offline) != 0 {
		t.Errorf("catalog-keys %+v", ck)
	}
	chain, err := LoadChain(h.dir)
	if err != nil || len(chain) != 1 {
		t.Fatalf("LoadChain: %d items, %v", len(chain), err)
	}
}

func TestInstallRefusesAndWritesNothing(t *testing.T) {
	cases := map[string]struct {
		file func(h *host) []byte
		mut  []func(*InstallInput)
	}{
		"signed by one root key": {file: func(h *host) []byte {
			// A rotation signed by one key cannot be made by Rotate, so make it by hand.
			rot, _ := rotateWith(h.t, h.cur, RotateInput{Signers: []ed25519.PrivateKey{h.ks.root[0], h.ks.root[1]}})
			rot.Envelope.Signatures = rot.Envelope.Signatures[:1]
			b, _ := EncodeEnvelope(rot.Envelope)
			return b
		}},
		"policy key of another host":     {file: func(h *host) []byte { return h.rotation(RotateInput{}) }, mut: []func(*InstallInput){func(in *InstallInput) { in.PolicyPub = PublicOf(newKey(t)) }}},
		"catalog key of another host":    {file: func(h *host) []byte { return h.rotation(RotateInput{}) }, mut: []func(*InstallInput){func(in *InstallInput) { in.CatalogPub = PublicOf(newKey(t)) }}},
		"a root that is expired already": {file: func(h *host) []byte { return h.rotation(RotateInput{Now: testNow.AddDate(-5, 0, 0)}) }},
		"version two steps ahead": {file: func(h *host) []byte {
			rot, err := rotateWith(h.t, h.cur, RotateInput{Signers: []ed25519.PrivateKey{h.ks.root[0], h.ks.root[1]}})
			if err != nil {
				h.t.Fatal(err)
			}
			rot2, err := rotateWith(h.t, rot.Root, RotateInput{Signers: []ed25519.PrivateKey{h.ks.root[0], h.ks.root[1]}})
			if err != nil {
				h.t.Fatal(err)
			}
			b, _ := EncodeEnvelope(rot2.Envelope)
			return b
		}},
		"not an envelope": {file: func(h *host) []byte { return []byte("{}garbage") }},
		"an envelope of a bundle": {file: func(h *host) []byte {
			b, _ := EncodeEnvelope(&signv1.Envelope{PayloadType: manifest.ManifestPayloadType(signv1.Kind_KIND_NODE), Payload: []byte("x")})
			return b
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			before := snapshot(t, h.dir)
			p, err := h.plan(c.file(h), c.mut...)
			if err == nil {
				t.Fatalf("accepted; plan %+v", p.Diff)
			}
			if after := snapshot(t, h.dir); len(after) != len(before) || after[RootFile] != before[RootFile] {
				t.Errorf("a refused plan changed the directory")
			}
		})
	}
}

func TestInstallIsIdempotentAfterAStopBeforeTheRename(t *testing.T) {
	h := newHost(t)
	file := h.rotation(RotateInput{})
	// The run stopped after roots/2.json and catalog-keys.json: root.json is still the old one, and the same file plans again.
	if err := os.MkdirAll(filepath.Join(h.dir, RootsDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, RootsDir, "2.json"), file, 0o644); err != nil {
		t.Fatal(err)
	}
	p2, err := h.plan(file)
	if err != nil {
		t.Fatalf("the same file after a stopped run: %v", err)
	}
	if err := p2.Commit(); err != nil {
		t.Fatal(err)
	}
	// And once more after the rename: the root is the file's root, which is a repair and not an error.
	p3, err := h.plan(file)
	if err != nil {
		t.Fatalf("the same file after a finished run: %v", err)
	}
	if !p3.Installed {
		t.Errorf("a finished install was not seen as installed")
	}
	if err := p3.Commit(); err != nil {
		t.Fatal(err)
	}
	if cur, _ := ReadRootFile(filepath.Join(h.dir, RootFile)); cur.Version != 2 {
		t.Errorf("root version %d", cur.Version)
	}
	// Another file for the same version is not a repair.
	other := h.rotation(RotateInput{Now: testNow.Add(72 * time.Hour)})
	if _, err := h.plan(other); err == nil {
		t.Errorf("a different root of the installed version was accepted")
	}
}

func TestCatalogKeysKeepEveryPanelKeyAndSplitTheGrant(t *testing.T) {
	h := newHost(t)
	newCat := newKey(t)
	offline := newKey(t)
	// Rotation: catalog grant = the host's current key (new) and an offline key; the old key leaves the grant.
	file := h.rotation(RotateInput{CatalogPubs: pubs(newCat, offline)})
	if err := os.WriteFile(filepath.Join(h.dir, CatalogKeysFile), []byte(`{"panel":["`+idHex(h.ks.catalog)+`"],"offline":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := h.plan(file, func(in *InstallInput) { in.CatalogPub = PublicOf(newCat) })
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	ck, err := ReadCatalogKeys(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	// The old key stays the panel's, the new one joins it, and only the key that no panel ever had is offline.
	if len(ck.Panel) != 2 || !contains(ck.Panel, idHex(h.ks.catalog)) || !contains(ck.Panel, idHex(newCat)) {
		t.Errorf("panel list %v", ck.Panel)
	}
	if len(ck.Offline) != 1 || ck.Offline[0] != idHex(offline) {
		t.Errorf("offline list %v", ck.Offline)
	}
	// A file that does not parse is an error, never an empty list.
	if err := os.WriteFile(filepath.Join(h.dir, CatalogKeysFile), []byte(`{"panel":["XYZ"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCatalogKeys(h.dir); err == nil {
		t.Errorf("a bad id was accepted")
	}
	if err := os.WriteFile(filepath.Join(h.dir, CatalogKeysFile), []byte(`{"panel":[],"other":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCatalogKeys(h.dir); err == nil {
		t.Errorf("an unknown field was accepted")
	}
}

// ---- chain ------------------------------------------------------------------------

// rotateN installs n rotations in sequence on a host and returns it.
func (h *host) rotateN(n int) {
	h.t.Helper()
	for i := 0; i < n; i++ {
		p, err := h.plan(h.rotation(RotateInput{}))
		if err != nil {
			h.t.Fatal(err)
		}
		if err := p.Commit(); err != nil {
			h.t.Fatal(err)
		}
		h.cur = p.Next
		h.history[p.Next.Version] = p.Next
	}
}

func chainVersions(t *testing.T, chain [][]byte) []uint64 {
	t.Helper()
	var out []uint64
	for _, raw := range chain {
		e := &signv1.Envelope{}
		if err := proto.Unmarshal(raw, e); err != nil {
			t.Fatal(err)
		}
		r, err := rootOf(e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r.Version)
	}
	return out
}

func TestLoadChainFailsOnAFileThatIsNotWhatItsNameSays(t *testing.T) {
	cases := map[string]func(t *testing.T, h *host){
		"garbage": func(t *testing.T, h *host) { writeRoots(t, h, "2.json", []byte("garbage")) },
		"a bundle envelope": func(t *testing.T, h *host) {
			b, _ := EncodeEnvelope(&signv1.Envelope{PayloadType: manifest.ManifestPayloadType(signv1.Kind_KIND_NODE), Payload: []byte("x")})
			writeRoots(t, h, "2.json", b)
		},
		"the envelope of another version": func(t *testing.T, h *host) {
			b, err := os.ReadFile(filepath.Join(h.dir, RootsDir, "3.json"))
			if err != nil {
				t.Fatal(err)
			}
			writeRoots(t, h, "2.json", b)
		},
		"over the size a node takes": func(t *testing.T, h *host) {
			big := &signv1.Root{Version: 2}
			for i := 0; i < 400; i++ {
				big.Keys = append(big.Keys, &signv1.PublicKey{KeyId: make([]byte, 16), Ed25519: make([]byte, 32)})
			}
			payload, _ := proto.Marshal(big)
			b, _ := EncodeEnvelope(&signv1.Envelope{PayloadType: manifest.TypeRoot, Payload: payload})
			writeRoots(t, h, "2.json", b)
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.rotateN(2) // root version 3; the file under test replaces roots/2.json
			mut(t, h)
			if _, err := LoadChain(h.dir); err == nil {
				t.Errorf("LoadChain accepted it")
			}
		})
	}
}

func writeRoots(t *testing.T, h *host, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.dir, RootsDir, name), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadChainGapAndDisagreement(t *testing.T) {
	h := newHost(t)
	h.rotateN(4) // versions 2 to 5
	if err := os.Remove(filepath.Join(h.dir, RootsDir, "3.json")); err != nil {
		t.Fatal(err)
	}
	chain, err := LoadChain(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	// Only the run that ends at the installed root and has no gap: 4 and 5.
	if vs := chainVersions(t, chain); len(vs) != 2 || vs[0] != 4 || vs[1] != 5 {
		t.Errorf("a chain with a gap: %v", vs)
	}
	// root.json that is not the newest envelope's root.
	h2 := newHost(t)
	h2.rotateN(2)
	other, err := rotateWith(t, h2.history[2], RotateInput{Signers: []ed25519.PrivateKey{h2.ks.root[0], h2.ks.root[1]}, Now: testNow.Add(500 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := EncodeRoot(other.Root) // a different root of the newest envelope's version
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h2.dir, RootFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadChain(h2.dir); !errors.Is(err, ErrChainDisagrees) {
		t.Errorf("root.json and roots/ disagree: %v", err)
	}
	// No envelope at all is an empty chain.
	h3 := newHost(t)
	if chain, err := LoadChain(h3.dir); err != nil || len(chain) != 0 {
		t.Errorf("empty directory: %d, %v", len(chain), err)
	}
}

func TestLoadChainIsTheNewestSixteenAndANodeCanWalkIt(t *testing.T) {
	h := newHost(t)
	h.rotateN(19) // root version 20
	chain, err := LoadChain(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	vs := chainVersions(t, chain)
	if len(vs) != 16 || vs[0] != 5 || vs[15] != 20 {
		t.Fatalf("versions %v: want 5 to 20, oldest first", vs)
	}
	// What a node does: from the root it holds, apply each envelope above its own version with VerifyRoot.
	walk := func(have uint64) (uint64, error) {
		cur := h.history[have]
		for _, raw := range chain {
			e := &signv1.Envelope{}
			if err := proto.Unmarshal(raw, e); err != nil {
				return cur.Version, err
			}
			if peek, _ := rootOf(e); peek != nil && peek.Version <= cur.Version {
				continue
			}
			next, err := manifest.VerifyRoot(e, cur)
			if err != nil {
				return cur.Version, err
			}
			cur = next
		}
		return cur.Version, nil
	}
	if v, err := walk(4); err != nil || v != 20 {
		t.Errorf("a node at version 4 ends at %d: %v", v, err)
	}
	if v, err := walk(19); err != nil || v != 20 {
		t.Errorf("a node at version 19 ends at %d: %v", v, err)
	}
	// A node below the window cannot walk it: it is enrolled again (p6-ops 4.2 step 3).
	if v, err := walk(3); err == nil || v != 3 {
		t.Errorf("a node at version 3 got to %d, err %v", v, err)
	}
}

func TestLoadChainIgnoresAnEnvelopeOfAnInstallThatStoppedBeforeRootJSON(t *testing.T) {
	h := newHost(t)
	h.rotateN(2) // root version 3
	pending := h.rotation(RotateInput{})
	// Version 4's envelope is in roots/ and root.json is still version 3: Commit wrote roots/4.json and stopped.
	if err := os.WriteFile(filepath.Join(h.dir, RootsDir, "4.json"), pending, 0o644); err != nil {
		t.Fatal(err)
	}
	chain, err := LoadChain(h.dir)
	if err != nil {
		t.Fatalf("a hub must start on the root it has: %v", err)
	}
	if vs := chainVersions(t, chain); len(vs) != 2 || vs[1] != 3 {
		t.Errorf("chain %v: want versions 2 and 3", vs)
	}
}

// stripSignatures is the same payload with no signature on it: what a hand-edited or stale rotation file looks like.
func stripSignatures(t *testing.T, file []byte) []byte {
	t.Helper()
	ev, err := DecodeEnvelope(file)
	if err != nil {
		t.Fatal(err)
	}
	ev.Signatures = nil
	b, err := EncodeEnvelope(ev)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInstallRepairNeverWritesAFileItCannotProve(t *testing.T) {
	h := newHost(t)
	file := h.rotation(RotateInput{})
	p, err := h.plan(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, h.dir)
	// The installed root's own payload with no signatures: the repair path must not take it on equality alone.
	if _, err := h.plan(stripSignatures(t, file)); err == nil {
		t.Fatalf("an unsigned envelope of the installed root was planned")
	}
	after := snapshot(t, h.dir)
	if len(before) != len(after) {
		t.Fatalf("the directory changed: %d files before, %d after", len(before), len(after))
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s changed", k)
		}
	}
}

func TestInstallRepairProvesTheFileAgainstThePreviousRoot(t *testing.T) {
	h := newHost(t)
	h.rotateN(2)
	three := filepath.Join(h.dir, RootsDir, "3.json")
	good, err := os.ReadFile(three)
	if err != nil {
		t.Fatal(err)
	}
	// A damaged envelope of the installed version is replaced only by a file that verifies against roots/2.json.
	if err := os.WriteFile(three, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.plan(stripSignatures(t, good)); err == nil {
		t.Fatalf("an unsigned file repaired roots/3.json")
	}
	if got, _ := os.ReadFile(three); string(got) != "{}" {
		t.Errorf("a refused file changed roots/3.json")
	}
	p, err := h.plan(good)
	if err != nil {
		t.Fatalf("the proven file: %v", err)
	}
	if !p.Installed {
		t.Errorf("not seen as installed")
	}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(three); string(got) != string(good) {
		t.Errorf("roots/3.json is not the proven file")
	}
}

func TestFirstInstallWritesTheDirectoryAndKeepsAHigherRoot(t *testing.T) {
	ks := newKeyset(t)
	r := firstRoot(t, ks)
	raw, err := EncodeRoot(r)
	if err != nil {
		t.Fatal(err)
	}
	if !GrantHas(r, signv1.Role_ROLE_POLICY, PublicOf(ks.policy)) || GrantHas(r, signv1.Role_ROLE_POLICY, PublicOf(ks.catalog)) {
		t.Fatal("GrantHas does not tell this host's key from another")
	}
	dir := t.TempDir()
	if err := FirstInstall(dir, raw, PublicOf(ks.catalog), Versions{Panel: "1.0.0", Node: 5}, false, false); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRootFile(filepath.Join(dir, RootFile))
	if err != nil || got.Version != r.Version {
		t.Fatalf("root %v %v", got, err)
	}
	keys, err := ReadCatalogKeys(dir)
	if err != nil || len(keys.Panel) != 1 || keys.Panel[0] != KeyIDHex(PublicOf(ks.catalog)) || len(keys.Offline) != 0 {
		t.Fatalf("%+v %v", keys, err)
	}
	// An older release installed again lowers neither the node version nor the root.
	if err := FirstInstall(dir, raw, PublicOf(ks.catalog), Versions{Panel: "0.9.0", Node: 3}, false, false); err != nil {
		t.Fatal(err)
	}
	v, err := ReadVersions(dir)
	if err != nil || v.Node != 5 || v.Panel != "0.9.0" {
		t.Fatalf("%+v %v", v, err)
	}
	// An installed root of a higher version stays.
	higher := proto.Clone(r).(*signv1.Root)
	higher.Version = r.Version + 1
	hb, _ := EncodeRoot(higher)
	if err := writeAtomic(dir, RootFile, hb, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := FirstInstall(dir, raw, PublicOf(ks.catalog), Versions{Panel: "1.0.0", Node: 5}, false, false); err != nil {
		t.Fatal(err)
	}
	if after, _ := ReadRootFile(filepath.Join(dir, RootFile)); after.Version != higher.Version {
		t.Fatal("a rotation was undone by installing the release again")
	}
	if err := FirstInstall(t.TempDir(), []byte("{}"), PublicOf(ks.catalog), Versions{}, false, false); err == nil {
		t.Fatal("a root that is not a root was installed")
	}
}

func TestFirstInstallRestoreWritesNoCatalogKeys(t *testing.T) {
	ks := newKeyset(t)
	raw, _ := EncodeRoot(firstRoot(t, ks))
	dir := t.TempDir()
	if err := FirstInstall(dir, raw, PublicOf(ks.catalog), Versions{Panel: "1"}, true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, CatalogKeysFile)); !os.IsNotExist(err) {
		t.Fatal("a restore install wrote catalog-keys.json")
	}
}

// A rotation that drops an offline catalog key is named in the plan, so `root install` warns before it asks. Mutations
// caught: DroppedOffline left empty; the panel's own key, or an offline key the new root keeps, reported as dropped.
func TestInstallPlanNamesTheOfflineCatalogKeyARotationDrops(t *testing.T) {
	h := newHost(t)
	offline := newKey(t)
	r, err := NewRoot(InitInput{Now: testNow, RootPubs: pubs(h.ks.root...), PolicyPubs: pubs(h.ks.policy), CatalogPubs: pubs(h.ks.catalog, offline)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := EncodeRoot(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, RootFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
	h.cur = r

	kept, err := h.plan(h.rotation(RotateInput{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.DroppedOffline) != 0 {
		t.Errorf("a rotation that keeps the list drops %v", kept.DroppedOffline)
	}
	dropped, err := h.plan(h.rotation(RotateInput{CatalogPubs: pubs(h.ks.catalog)}))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{idHex(offline)}; !slices.Equal(dropped.DroppedOffline, want) {
		t.Errorf("DroppedOffline = %v, want %v", dropped.DroppedOffline, want)
	}
}
