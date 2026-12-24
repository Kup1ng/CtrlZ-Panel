package api

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
)

// The isolation fixtures of the branded block page (docs/specs/p4b-proxy.md 13.2, rule isolation-success-coverage): the page of
// a profile, the logo upload and read, the root certificate of the account and the inbox of unblock requests. They are in a file
// of their own, as the Endpoint and link routes' are.
//
// The seed gives each tenant one asset, one block page row, one block root without a certificate and one request. Arrange makes
// what a case reads different for the two tenants (the marker in the image, the title, the certificate, the qname), so that
// B's answer carries something only B holds; Reset puts the three tables back after the case (isolation.contentTables).

// blockState is what the Arrange of one tenant made.
type blockState struct {
	asset    uuid.UUID
	marker   string // inside the bytes of the asset
	request  uuid.UUID
	qname    string
	finger   string // hex SHA-256 of the root
	pemStart string // the start of the PEM of the root
}

func (e *isoEnv) blockPageFixtures() map[string]isolation.Fixture {
	f := e.f
	var st [2]blockState
	seed := func(w isolation.Who) (tenant, profile, endpoint uuid.UUID) {
		if w == isolation.A {
			return f.env.A.Tenant, f.env.A.Profile, f.env.A.Endpoint
		}
		return f.env.B.Tenant, f.env.B.Profile, f.env.B.Endpoint
	}
	b := func() *tn { return e.n[isolation.B] }
	sess := func() *client { return b().sess }

	// base opens a session and gives the seeded asset and page of the tenant a content of its own.
	base := func(w isolation.Who) {
		tenant, profile, _ := seed(w)
		n := e.n[w]
		n.sess = e.session(n, false)
		f.env.Scan(f.t, `SELECT id FROM ctrlz.tenant_assets WHERE tenant_id = $1`, []any{tenant}, &st[w].asset)
		st[w].marker = "marker-of-tenant-" + w.String()
		f.env.Exec(f.t, `UPDATE ctrlz.tenant_assets SET bytes = '\x89504e47'::bytea || convert_to($2::text, 'UTF8'), size = 4 + octet_length(convert_to($2::text, 'UTF8')) WHERE tenant_id = $1`, tenant, st[w].marker)
		f.env.Exec(f.t, `UPDATE ctrlz.block_pages SET title = $3 WHERE tenant_id = $1 AND profile_id = $2`, tenant, profile, "only for tenant "+w.String())
		n.note(st[w].asset.String())
		n.note(st[w].marker)
	}
	// request adds a request of the tenant, named for the tenant.
	request := func(w isolation.Who, status string) {
		tenant, profile, endpoint := seed(w)
		st[w].qname = "iso-" + strings.ToLower(w.String()) + ".example"
		f.env.Scan(f.t, `INSERT INTO ctrlz.unblock_requests (tenant_id, profile_id, endpoint_id, qname, message, status) VALUES ($1, $2, $3, $4, 'please', $5) RETURNING id`,
			[]any{tenant, profile, endpoint, st[w].qname, status}, &st[w].request)
		e.n[w].note(st[w].request.String())
		e.n[w].note(st[w].qname)
	}
	// root gives the account's block root a certificate, as the hub does.
	root := func(w isolation.Who) {
		tenant, _, _ := seed(w)
		der := testRoot(f.t)
		sum := sha256.Sum256(der)
		f.env.Exec(f.t, `UPDATE ctrlz.block_roots SET cert_der = $2, spki_sha256 = $3, not_before = now() - interval '1 hour', not_after = now() + interval '1 year' WHERE tenant_id = $1`, tenant, der, sum[:])
		st[w].finger = hex.EncodeToString(sum[:])
		st[w].pemStart = pemMarker(f.t, der)
		e.n[w].note(st[w].finger)
		e.n[w].note(st[w].pemStart)
	}
	page := func(w isolation.Who) string {
		_, profile, _ := seed(w)
		return "/profiles/" + profile.String() + "/block-page"
	}
	pageBody := func(logo uuid.UUID) map[string]any {
		return map[string]any{"title": "written by B", "unblock_mode": "default", "logo_asset_id": logo.String()}
	}

	return map[string]isolation.Fixture{
		"getAsset": {Effect: isolation.Shows, Status: 200, Arrange: base,
			Sees:        func() []string { return []string{st[isolation.B].marker} },
			Call:        func() isolation.Result { return result(sess().get("/assets/" + st[isolation.B].asset.String())) },
			CrossStatus: 404,
			Cross:       func() isolation.Result { return result(sess().get("/assets/" + st[isolation.A].asset.String())) }},
		"uploadAsset": {Effect: isolation.Changes, Status: 201, Arrange: base,
			Call: func() isolation.Result {
				return result(sess().do("POST", "/assets", map[string]any{"data": base64.StdEncoding.EncodeToString(logoBytes(f.t, "png", 8))}))
			}},
		"getBlockPage": {Effect: isolation.Shows, Status: 200, Arrange: base,
			Sees:        func() []string { return []string{"only for tenant B"} },
			Call:        func() isolation.Result { return result(sess().get(page(isolation.B))) },
			CrossStatus: 404,
			Cross:       func() isolation.Result { return result(sess().get(page(isolation.A))) }},
		// The two places a page write takes a row id: the logo in the body (a logo of A is a refused field, 422, as a missing one is)
		// and the profile in the path (404). The places are sorted, so the body comes first.
		"putBlockPage": {Effect: isolation.Changes, Status: 200, Arrange: base,
			Call: func() isolation.Result {
				return result(sess().do("PUT", page(isolation.B), pageBody(st[isolation.B].asset)))
			},
			CrossStatus: 422,
			Cross: func() isolation.Result {
				return result(sess().do("PUT", page(isolation.B), pageBody(st[isolation.A].asset)))
			},
			CrossAt: map[string]func() isolation.Result{
				"path:id": func() isolation.Result {
					return result(sess().do("PUT", page(isolation.A), pageBody(st[isolation.B].asset)))
				},
			},
			CrossAtStatus: map[string]int{"path:id": 404}},
		"getBlockCertificate": {Effect: isolation.Shows, Status: 200, Arrange: func(w isolation.Who) { base(w); root(w) },
			Sees: func() []string { return []string{st[isolation.B].finger} },
			Call: func() isolation.Result { return result(sess().get("/block-page/certificate")) }},
		// The seed gave each tenant its empty root, so it is taken away for the call to have something to write: B's call makes B's
		// row and leaves A without one.
		"ensureBlockCertificate": {Effect: isolation.Changes, Status: 204, Arrange: func(w isolation.Who) {
			base(w)
			tenant, _, _ := seed(w)
			f.env.Exec(f.t, `DELETE FROM ctrlz.block_roots WHERE tenant_id = $1`, tenant)
		}, Call: func() isolation.Result { return result(sess().do("POST", "/block-page/certificate", nil)) }},
		"downloadBlockCertificate": {Effect: isolation.Shows, Status: 200, Arrange: func(w isolation.Who) { base(w); root(w) },
			Sees: func() []string { return []string{st[isolation.B].pemStart} },
			Call: func() isolation.Result { return result(sess().get("/block-page/certificate/pem")) }},
		"listUnblockRequests": {Effect: isolation.Shows, Status: 200, Arrange: func(w isolation.Who) { base(w); request(w, "new") },
			Sees: func() []string { return []string{st[isolation.B].qname} },
			Call: func() isolation.Result { return result(sess().get("/unblock-requests")) },
			// The one place the list takes an id is its cursor, which is bound to the tenant that got it.
			CrossStatus: 400,
			Cross: func() isolation.Result {
				return result(sess().get("/unblock-requests?cursor=" + encodeCursor(f.env.A.Tenant, time.Now(), uuid.New())))
			}},
		"patchUnblockRequest": {Effect: isolation.Changes, Status: 200, Arrange: func(w isolation.Who) { base(w); request(w, "new") },
			Call: func() isolation.Result {
				return result(sess().do("PATCH", "/unblock-requests/"+st[isolation.B].request.String(), map[string]any{"status": "read"}))
			},
			CrossStatus: 404,
			Cross: func() isolation.Result {
				return result(sess().do("PATCH", "/unblock-requests/"+st[isolation.A].request.String(), map[string]any{"status": "read"}))
			}},
		"allowUnblockRequest": {Effect: isolation.Changes, Status: 200, Arrange: func(w isolation.Who) { base(w); request(w, "new") },
			Call: func() isolation.Result {
				return result(sess().post("/unblock-requests/"+st[isolation.B].request.String()+":allow", map[string]any{}))
			},
			CrossStatus: 404,
			Cross: func() isolation.Result {
				return result(sess().post("/unblock-requests/"+st[isolation.A].request.String()+":allow", map[string]any{}))
			}},
	}
}

// pemMarker is a piece of the PEM of a certificate that only this certificate holds: 24 base64 characters from inside the public
// key, inside one 64-character line, so that it is a substring of the PEM whatever the line breaks. The first characters of a
// certificate are not such a piece: two roots made by one template share them but for the length byte, which depends on how long
// the random signature came out (70, 71 or 72 bytes), so the marker of A was in B's own PEM about a third of the time and the
// leak check reported a leak on a correct build.
func pemMarker(t testing.TB, der []byte) string {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	at := bytes.Index(der, cert.RawSubjectPublicKeyInfo)
	if at < 0 {
		t.Fatal("the public key is not in the certificate")
	}
	// The SPKI ends with the 65-byte point (04, X, Y): start 64 bytes before its end, at the X coordinate.
	start := (at + len(cert.RawSubjectPublicKeyInfo) - 64) / 3 * 4
	const width = 24
	if start%64+width > 64 {
		start += 64 - start%64
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	if start+width > len(b64) {
		t.Fatal("the certificate is too short for a marker")
	}
	marker := b64[start : start+width]
	if !bytes.Contains(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), []byte(marker)) {
		t.Fatal("the marker is not a piece of the PEM")
	}
	return marker
}
