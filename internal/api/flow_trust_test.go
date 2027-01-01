package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The Apple profile is built in the mode the zone is served in (P3 7.3, package PT): with the zone CA as a root while no wildcard covers the
// zone, with nothing embedded while one does, and a root reissue marks only the profiles of a zone that is private. These tests run the whole
// path, from the certificate rows to the bytes of the file, with the trust left at nil, which is production (the rig fixes it public).

// trustCA is a self-signed CA of the test: the zone CA, or the stand-in for the public root a wildcard chains to.
type trustCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

func newTrustCA(t *testing.T, cn string, from, to time.Time) trustCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: from, NotAfter: to,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return trustCA{cert: c, key: key, der: der}
}

func (c trustCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der}))
}

// leaf is a wildcard leaf for the three names of a zone, signed by c, as a chain of one certificate.
func (c trustCA) leaf(t *testing.T, zone string, from, to time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: zone}, NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{zone, "*." + zone, "*.verify." + zone}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// keyBase64 is the PKCS #8 of the CA's private key as base64, the form it would take inside a plist, so a file that carried it is caught.
func (c trustCA) keyBase64(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// trustRig is a link rig with the production trust and a public root of its own.
type trustRig struct {
	*linkRig
	root trustCA // what a wildcard chains to
}

func newTrustRig(t *testing.T) *trustRig {
	r := newLinkRig(t)
	now := r.f.ck.now()
	root := newTrustCA(t, "test public root", now.Add(-24*time.Hour), now.Add(3650*24*time.Hour))
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	r.f.st.WithAppleRoots(pool)
	r.f.srv.ep.Trust = nil
	return &trustRig{linkRig: r, root: root}
}

// zoneCA retires the active zone CA row and inserts a new one created at created, as the hub does when it reissues.
func (r *trustRig) zoneCA(t *testing.T, ca trustCA, created time.Time) {
	t.Helper()
	r.zoneCANames(t, ca, created, linkZone)
}

// zoneCANames is zoneCA for a row that names the zones given, as the hub writes the live zones the CA is constrained to.
func (r *trustRig) zoneCANames(t *testing.T, ca trustCA, created time.Time, names ...string) {
	t.Helper()
	r.f.env.Exec(t, `UPDATE ctrlz.certificates SET state = 'retired' WHERE kind = 'zone_ca'`)
	r.f.env.Exec(t, `INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, names, source, created_at)
		VALUES ('zone_ca', $1, $2, $3, 'active', $4::text[], 'issued', $5)`,
		ca.pem(), ca.cert.NotBefore, ca.cert.NotAfter, names, created)
}

// wildcard inserts an uploaded wildcard row with the chain given and returns nothing; retireWildcards ends them all.
func (r *trustRig) wildcard(t *testing.T, chain string, names []string, from, to time.Time) {
	t.Helper()
	r.f.env.Exec(t, `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, names, source)
		VALUES ('wildcard', $1, '\x01', $2, $3, 'active', $4::text[], 'uploaded')`, chain, from, to, names)
}

// zoneCAText is a zone CA row with any text, as a broken hub or a hand edit could leave one.
func (r *trustRig) zoneCAText(t *testing.T, text string, created time.Time) {
	t.Helper()
	r.f.env.Exec(t, `UPDATE ctrlz.certificates SET state = 'retired' WHERE kind = 'zone_ca'`)
	r.f.env.Exec(t, `INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, names, source, created_at)
		VALUES ('zone_ca', $1, $2, $3, 'active', ARRAY[$4]::text[], 'issued', $5)`,
		text, created.Add(-time.Hour), created.Add(24*time.Hour), linkZone, created)
}

func (r *trustRig) retireWildcards(t *testing.T) {
	t.Helper()
	r.f.env.Exec(t, `UPDATE ctrlz.certificates SET state = 'retired' WHERE kind = 'wildcard'`)
}

// download makes a fresh download link of the rig's Endpoint and returns the response of its GET.
func (r *trustRig) fetch(t *testing.T) *resp {
	t.Helper()
	var link pLinkURL
	r.apple(map[string]any{"protocol": "doh"}).want(201, "").json(&link)
	r.f.ck.add(2 * time.Second)
	return r.download(valueOf(t, link.URL))
}

// squash drops the whitespace a plist puts around a value, so base64 text can be looked for in the file.
func squash(b []byte) string {
	return strings.Join(strings.Fields(string(b)), "")
}

const rootPayloadType = "com.apple.security.root"

func TestAppleProfileTrustFollowsTheZone(t *testing.T) {
	r := newTrustRig(t)
	now := r.f.ck.now()
	zoneCA := newTrustCA(t, "zone CA", now.Add(-time.Hour), now.Add(3650*24*time.Hour))

	// No zone CA yet and no wildcard: the zone is private and has no root to give, so the builder refuses and nothing is spent.
	r.fetch(t).want(409, "setup_unavailable")

	// Private: the root of the profile is the active zone CA certificate, byte for byte, and no key of it is anywhere in the file.
	r.zoneCA(t, zoneCA, now)
	body := r.fetch(t).want(200, "").Body
	if !bytes.Contains(body, []byte(rootPayloadType)) {
		t.Fatal("a private zone's profile holds no root payload")
	}
	if !strings.Contains(squash(body), base64.StdEncoding.EncodeToString(zoneCA.der)) {
		t.Error("the root in the profile is not the active zone CA certificate")
	}
	if bytes.Contains(body, []byte("PRIVATE KEY")) || strings.Contains(squash(body), zoneCA.keyBase64(t)) {
		t.Error("the profile carries a private key")
	}

	// A wildcard for another zone, or one that ended, or one that is retired, changes nothing: the zone stays private.
	other := r.root.leaf(t, "dns.other.example.test", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	r.wildcard(t, other, []string{"dns.other.example.test", "*.dns.other.example.test", "*.verify.dns.other.example.test"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	ended := r.root.leaf(t, linkZone, now.Add(-48*time.Hour), now.Add(-time.Hour))
	r.wildcard(t, ended, []string{linkZone, "*." + linkZone, "*.verify." + linkZone}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	if !bytes.Contains(r.fetch(t).want(200, "").Body, []byte(rootPayloadType)) {
		t.Error("a wildcard of another zone, or one that ended, made the zone public")
	}
	r.retireWildcards(t)

	// Public: a wildcard that verifies to the roots and covers the three names of the zone. The profile embeds nothing.
	good := r.root.leaf(t, linkZone, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	r.wildcard(t, good, []string{linkZone, "*." + linkZone, "*.verify." + linkZone}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	pub := r.fetch(t).want(200, "").Body
	if bytes.Contains(pub, []byte(rootPayloadType)) || strings.Contains(squash(pub), base64.StdEncoding.EncodeToString(zoneCA.der)) {
		t.Error("a public zone's profile embeds the private root")
	}

	// A wildcard that does not chain to a root the program trusts is no wildcard: the zone is private again.
	r.retireWildcards(t)
	stranger := newTrustCA(t, "not a public root", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.wildcard(t, stranger.leaf(t, linkZone, now.Add(-time.Hour), now.Add(30*24*time.Hour)), []string{linkZone, "*." + linkZone, "*.verify." + linkZone},
		now.Add(-time.Hour), now.Add(30*24*time.Hour))
	if !bytes.Contains(r.fetch(t).want(200, "").Body, []byte(rootPayloadType)) {
		t.Error("a wildcard that chains to no trusted root made the zone public")
	}
}

// A root reissue marks the profiles of a private zone, and only those; each tenant's flag is its own (P3 7.3, T-248).
func TestAppleProfileStaleAfterReissueOnlyWhereTheZoneIsPrivate(t *testing.T) {
	r := newTrustRig(t)
	f := r.f
	now := f.ck.now()
	ca1 := newTrustCA(t, "zone CA 1", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca1, now.Add(-30*time.Minute))

	// Tenant B has an Endpoint of its own and never downloads a profile.
	b := f.makeSession(f.env.B.Tenant, f.env.B.User)
	var created struct {
		Endpoints []pEndpoint `json:"endpoints"`
	}
	b.do("POST", "/endpoints", map[string]any{"type": f.endpointType(), "names": []string{"other tenant"}, "profile_id": f.env.B.Profile.String()},
		idem("trust-ep-b")).want(201, "").json(&created)
	epB := created.Endpoints[0]

	stale := func(s *client, id string) bool {
		t.Helper()
		var e struct {
			Stale bool `json:"apple_profile_stale"`
		}
		s.get("/endpoints/"+id).want(200, "").json(&e)
		return e.Stale
	}
	aID, bID := r.ep.ID.String(), epB.ID.String()

	r.fetch(t).want(200, "") // a profile built with ca1 in it
	if stale(r.a, aID) || stale(b, bID) {
		t.Fatal("a profile is stale at the moment it is made")
	}

	// The hub reissues the zone CA: A's profile holds a root that is replaced, B has no profile at all.
	ca2 := newTrustCA(t, "zone CA 2", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca2, f.ck.now().Add(time.Hour))
	if !stale(r.a, aID) {
		t.Error("a profile with the old root is not stale after the reissue")
	}
	if stale(b, bID) {
		t.Error("a reissue marked an Endpoint of another tenant that never downloaded a profile")
	}
	// The listing says the same as the single read. A has other Endpoints from the fixture, which never downloaded a profile, so the row is
	// found by its id and the rest must be unmarked.
	var page struct {
		Items []struct {
			ID    string `json:"id"`
			Stale bool   `json:"apple_profile_stale"`
		} `json:"items"`
	}
	r.a.get("/endpoints").want(200, "").json(&page)
	seen := false
	for _, it := range page.Items {
		switch {
		case it.ID == bID:
			t.Error("the list of A shows an Endpoint of B")
		case it.ID == aID:
			seen = true
			if !it.Stale {
				t.Errorf("the list of A does not mark the profile with the old root: %+v", page.Items)
			}
		case it.Stale:
			t.Errorf("the list of A marks %s, which never downloaded a profile", it.ID)
		}
	}
	if !seen {
		t.Errorf("the list of A has no row for its Endpoint: %+v", page.Items)
	}

	// A profile made after the reissue holds ca2 and is not stale. The api clock moves past the new row first, and the sessions are made again
	// because a jump of hours ends them.
	f.ck.add(2 * time.Hour)
	r.a = f.makeSession(f.env.A.Tenant, f.env.A.User)
	b = f.makeSession(f.env.B.Tenant, f.env.B.User)
	r.fetch(t).want(200, "")
	if stale(r.a, aID) {
		t.Error("a profile made after the reissue is stale")
	}

	// The zone moves to a public wildcard: no root is needed, so the next reissue marks nothing, and nobody is told to reinstall for nothing.
	good := r.root.leaf(t, linkZone, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	r.wildcard(t, good, []string{linkZone, "*." + linkZone, "*.verify." + linkZone}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	r.fetch(t).want(200, "") // built public, no root in it
	ca3 := newTrustCA(t, "zone CA 3", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca3, f.ck.now().Add(time.Hour))
	if stale(r.a, aID) {
		t.Error("a reissue marked the profile of a zone served by a public wildcard")
	}

	// The wildcard goes away and the zone is private again: the profile built public lacks the root the zone now needs, and is marked while the
	// root is newer than the profile (the reissue above). The case with no reissue after the download is marked by the record of what the
	// profile embeds (D106), and has its own test: TestAppleProfileMadeUnderWildcardIsStaleWhenTheWildcardEnds.
	r.retireWildcards(t)
	if !stale(r.a, aID) {
		t.Error("a profile without a root is not stale once its zone is private and the root is newer")
	}
}

// A zone CA row that is no usable root turns the builder off: 409 setup_unavailable on the public route, never a 500 and never a profile that
// carries the text of the row (PT-r1-3, PT-r1-6). The cases are a text that is no chain, a key block after a certificate, a certificate that is
// not a CA, a root that has ended, and a CA that another CA signed.
func TestAppleProfileZoneCARowThatIsNoRootRefuses(t *testing.T) {
	r := newTrustRig(t)
	now := r.f.ck.now()
	good := newTrustCA(t, "zone CA", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	keyDER, err := x509.MarshalPKCS8PrivateKey(good.key)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	ended := newTrustCA(t, "ended zone CA", now.Add(-72*time.Hour), now.Add(-time.Hour))
	other := newTrustCA(t, "other CA", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	issued := other.leaf(t, linkZone, now.Add(-time.Hour), now.Add(24*time.Hour)) // a leaf: no CA, and not self-signed

	for name, text := range map[string]string{
		"not a chain":            "x",
		"key block after a cert": good.pem() + keyBlock,
		"key block alone":        keyBlock,
		"not a CA":               issued,
		"ended root":             ended.pem(),
	} {
		r.zoneCAText(t, text, now)
		body := r.fetch(t).want(409, "setup_unavailable").Body
		if bytes.Contains(body, []byte("PRIVATE KEY")) || strings.Contains(string(body), keyBlock) {
			t.Errorf("%s: the refusal carries key text", name)
		}
	}
	// With a good row again the same Endpoint downloads, so none of the refusals spent or locked anything for good.
	r.zoneCA(t, good, now)
	r.fetch(t).want(200, "")
}

// The newest active zone CA is the root of the zone only while its names list the zone (PT-r2-1, PT-r2-3). After a domain change the hub reissues
// on its next pass, and for a zone it refuses (domain_invalid) never; until then the row is the CA of another zone, and a profile that embedded it
// would install and fail every lookup. The download is refused with the 409 the owner can act on, and a profile that holds an older root is
// marked stale, as for a row that is no certificate.
func TestAppleProfileZoneCAOfAnotherZoneIsNoRoot(t *testing.T) {
	r := newTrustRig(t)
	f := r.f
	now := f.ck.now()
	old := newTrustCA(t, "zone CA of the old zone", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	both := newTrustCA(t, "zone CA of both zones", now.Add(-time.Hour), now.Add(3650*24*time.Hour))

	// The domain changed to linkZone and the hub has not reissued: the active row names the old zone alone.
	r.zoneCANames(t, old, now.Add(-30*time.Minute), "dns.old.example.test")
	r.fetch(t).want(409, "setup_unavailable")

	// The hub reissues for both zones (the live one and the previous one): the same Endpoint downloads, nothing was spent by the refusal.
	r.zoneCANames(t, both, now.Add(-20*time.Minute), "dns.old.example.test", linkZone)
	body := r.fetch(t).want(200, "").Body
	if !strings.Contains(squash(body), base64.StdEncoding.EncodeToString(both.der)) {
		t.Error("the profile does not carry the CA that names the zone")
	}
	stale := func() bool {
		t.Helper()
		var e struct {
			Stale bool `json:"apple_profile_stale"`
		}
		r.a.get("/endpoints/"+r.ep.ID.String()).want(200, "").json(&e)
		return e.Stale
	}
	if stale() {
		t.Fatal("a profile is stale at the moment it is made")
	}

	// A later row that no longer lists the zone (the hub left it out): the root of the profile is replaced by none that works, so it is stale.
	r.zoneCANames(t, old, f.ck.now().Add(time.Hour), "dns.old.example.test")
	if !stale() {
		t.Error("a profile is not stale when the newest root names another zone")
	}
	r.fetch(t).want(409, "setup_unavailable")
}

// Two tenants download in a private zone: both get the one root of the zone, each file names its own Endpoint, and the other tenant's Endpoint is no one's.
func TestAppleProfileTrustTwoTenants(t *testing.T) {
	r := newTrustRig(t)
	f := r.f
	now := f.ck.now()
	ca := newTrustCA(t, "zone CA", now.Add(-time.Hour), now.Add(3650*24*time.Hour))
	r.zoneCA(t, ca, now)

	b := f.makeSession(f.env.B.Tenant, f.env.B.User)
	var created struct {
		Endpoints []pEndpoint `json:"endpoints"`
	}
	b.do("POST", "/endpoints", map[string]any{"type": f.endpointType(), "names": []string{"other tenant"}, "profile_id": f.env.B.Profile.String()},
		idem("trust-ep-b2")).want(201, "").json(&created)
	epB := created.Endpoints[0]

	var linkB pLinkURL
	b.post("/endpoints/"+epB.ID.String()+"/apple-profile", map[string]any{"protocol": "doh"}).want(201, "").json(&linkB)
	f.ck.add(2 * time.Second)
	fileB := f.client().get("/public/apple-profile/"+valueOf(t, linkB.URL)).want(200, "").Body
	fileA := r.fetch(t).want(200, "").Body

	want := base64.StdEncoding.EncodeToString(ca.der)
	for name, file := range map[string][]byte{"A": fileA, "B": fileB} {
		if !strings.Contains(squash(file), want) {
			t.Errorf("tenant %s's profile does not carry the zone CA", name)
		}
	}
	idA, idB := strings.ToLower(r.ep.ID.String()), strings.ToLower(epB.ID.String())
	if !bytes.Contains(fileA, []byte(idA)) || bytes.Contains(fileA, []byte(idB)) {
		t.Error("A's profile does not name exactly A's Endpoint")
	}
	if !bytes.Contains(fileB, []byte(idB)) || bytes.Contains(fileB, []byte(idA)) {
		t.Error("B's profile does not name exactly B's Endpoint")
	}
	// A reissue reaches the tenant that downloaded and says nothing about the other's Endpoint to A.
	r.a.get("/endpoints/"+epB.ID.String()).want(404, "not_found")
}

// The view says whether a profile made now would install a root certificate, to the owner and to the visitor of a share link, so a person is told
// before the file exists (P3 7.3, T-402). It follows the rows the download follows. Catches: the flag left out of either route, set where no profile
// can be built, or still set once a public wildcard covers the zone.
func TestResolverViewSaysWhenTheProfileInstallsARoot(t *testing.T) {
	r := newTrustRig(t)
	now := r.f.ck.now()
	shared := valueOf(t, r.share(map[string]any{}).URL)
	check := func(when string, want bool) {
		t.Helper()
		var owner struct {
			PrivateRoot bool `json:"private_root"`
		}
		r.a.get("/endpoints/"+r.ep.ID.String()+"/resolvers").want(200, "").json(&owner)
		var visitor struct {
			Resolvers struct {
				PrivateRoot bool `json:"private_root"`
			} `json:"resolvers"`
		}
		r.f.ck.add(2 * time.Second)
		r.open(shared).want(200, "").json(&visitor)
		if owner.PrivateRoot != want || visitor.Resolvers.PrivateRoot != want {
			t.Errorf("%s: private_root owner %v, visitor %v, want %v", when, owner.PrivateRoot, visitor.Resolvers.PrivateRoot, want)
		}
	}
	check("no zone CA yet, so no profile installs anything", false)
	r.zoneCA(t, newTrustCA(t, "zone CA", now.Add(-time.Hour), now.Add(3650*24*time.Hour)), now)
	check("the zone is served under the private CA", true)
	r.publicWildcard(t)
	check("a public wildcard covers the zone", false)
}
