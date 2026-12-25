package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The routes of the branded block page (docs/specs/p4b-proxy.md 13.2) and the export document of version 2 (10.5). Every route
// that reads or writes tenant data has a case where tenant B is given an id of tenant A.

// logoBytes is a small image of the format: PNG or JPEG.
func logoBytes(t *testing.T, format string, side int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, side, side))
	for x := 0; x < side; x++ {
		for y := 0; y < side; y++ {
			img.Set(x, y, color.RGBA{R: uint8(x * 7), G: uint8(y * 5), B: 90, A: 255})
		}
	}
	var b bytes.Buffer
	var err error
	switch format {
	case "png":
		err = png.Encode(&b, img)
	case "jpeg":
		err = jpeg.Encode(&b, img, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

type assetBody struct {
	ID   uuid.UUID `json:"id"`
	Size int       `json:"size"`
}

// uploadLogo uploads an image as the session and returns the asset.
func uploadLogo(t *testing.T, c *client, raw []byte) assetBody {
	t.Helper()
	var out assetBody
	c.do("POST", "/assets", map[string]any{"data": base64.StdEncoding.EncodeToString(raw)}).want(201, "").json(&out)
	return out
}

type pageBody struct {
	Title       string    `json:"title"`
	Message     string    `json:"message"`
	LogoAssetID uuid.UUID `json:"logo_asset_id"`
	UnblockMode string    `json:"unblock_mode"`
	UnblockURL  string    `json:"unblock_url"`
	UpdatedAt   string    `json:"updated_at"`
}

func TestBlockPageRoutesAndTheTwoTenants(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(B.Tenant, B.User)
	// The seed gives each tenant a block root row; the test is about the row a page write makes, so it starts with none.
	f.env.Exec(t, `DELETE FROM ctrlz.block_roots`)
	pa := a.mustProfile("Page A", "custom")
	pb := b.mustProfile("Page B", "custom")
	path := "/profiles/" + pa.ID.String() + "/block-page"

	// A profile with no row shows the default page.
	var got pageBody
	a.get(path).want(200, "").json(&got)
	if got.UnblockMode != "none" || got.Title != "" || got.UpdatedAt != "" {
		t.Fatalf("the default page: %+v", got)
	}
	// Another tenant's profile is not found, for a read and a write alike, and the body is not looked at first.
	b.get(path).want(404, "not_found")
	b.do("PUT", path, map[string]any{"unblock_mode": "none"}).want(404, "not_found")
	b.do("PUT", path, map[string]any{"unblock_mode": "weird"}).want(400, "")

	logo := uploadLogo(t, a, logoBytes(t, "png", 16))
	// The logo of A cannot be named by B, on B's own profile.
	b.do("PUT", "/profiles/"+pb.ID.String()+"/block-page", map[string]any{"unblock_mode": "none", "logo_asset_id": logo.ID.String()}).want(422, "validation_failed")
	b.get("/assets/"+logo.ID.String()).want(404, "not_found")

	body := map[string]any{"title": "Blocked here", "message": "Ask your admin.\nThanks.", "logo_asset_id": logo.ID.String(), "unblock_mode": "custom", "unblock_url": "https://help.example.net/unblock"}
	got = pageBody{}
	a.do("PUT", path, body).want(200, "").json(&got)
	if got.Title != "Blocked here" || got.UnblockMode != "custom" || got.LogoAssetID != logo.ID || got.UpdatedAt == "" {
		t.Fatalf("the stored page: %+v", got)
	}
	// The write also made the account's empty block root, and marked the profile.
	var roots int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.block_roots WHERE tenant_id = $1`, []any{A.Tenant}, &roots)
	if roots != 1 {
		t.Fatalf("block_roots rows of A = %d, want 1", roots)
	}
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.block_roots WHERE tenant_id = $1`, []any{B.Tenant}, &roots)
	if roots != 0 {
		t.Fatalf("B has a block root it never asked for")
	}
	got = pageBody{}
	a.get(path).want(200, "").json(&got)
	if got.Message != "Ask your admin.\nThanks." {
		t.Fatalf("the message came back as %q", got.Message)
	}
	// PUT replaces the whole row: an absent member clears it.
	// The wire drops an empty member (omitempty), and json.Unmarshal leaves a field the body lacks as it was: decode into a fresh
	// value, or the answer of the earlier write is read as the answer of this one.
	got = pageBody{}
	a.do("PUT", path, map[string]any{"unblock_mode": "default"}).want(200, "").json(&got)
	if got.Title != "" || got.LogoAssetID != uuid.Nil || got.UnblockURL != "" || got.UnblockMode != "default" {
		t.Fatalf("a page written without members kept some: %+v", got)
	}
	// The row itself, read back through the store, is what the answer claims.
	var kept int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.block_pages WHERE tenant_id = $1 AND profile_id = $2
		AND (title IS NOT NULL OR message IS NOT NULL OR logo_asset_id IS NOT NULL OR unblock_url IS NOT NULL)`, []any{A.Tenant, pa.ID}, &kept)
	if kept != 0 {
		t.Fatalf("the row of A's page kept %d members the write left out", kept)
	}

	// The specific refusals, each at its field.
	for _, c := range []struct {
		name  string
		body  map[string]any
		field string
	}{
		{"a control in the title", map[string]any{"unblock_mode": "none", "title": "a\u0001b"}, ""},
		{"a link that is not https", map[string]any{"unblock_mode": "custom", "unblock_url": "http://help.example.net/"}, ""},
		{"custom with no link", map[string]any{"unblock_mode": "custom"}, "/unblock_url"},
		{"a link on the default mode", map[string]any{"unblock_mode": "default", "unblock_url": "https://help.example.net/"}, "/unblock_url"},
		{"an asset that does not exist", map[string]any{"unblock_mode": "none", "logo_asset_id": uuid.NewString()}, "/logo_asset_id"},
	} {
		r := a.do("PUT", path, c.body)
		if c.field == "" {
			// The schema's own patterns (a control character, a link that is not https) refuse before the handler runs.
			r.want(400, "")
			continue
		}
		var fl fieldList
		r.want(422, "validation_failed").json(&fl)
		if !fl.has(c.field, "invalid") && !fl.has(c.field, "required") {
			t.Errorf("%s: fields %+v, want %q", c.name, fl.Fields, c.field)
		}
	}

	// A locked profile refuses the write and still reads.
	f.env.Exec(t, `UPDATE ctrlz.profiles SET lock_state = 'locked', lock_password_hash = 'x' WHERE tenant_id = $1 AND id = $2`, A.Tenant, pa.ID)
	a.do("PUT", path, map[string]any{"unblock_mode": "none"}).want(423, "profile_locked")
	a.get(path).want(200, "")
}

func TestChoosingBrandedMakesTheDefaultPageOnce(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	a := f.makeSession(A.Tenant, A.User)
	f.env.Exec(t, `DELETE FROM ctrlz.block_roots`) // the seed made one; this test is about the row Branded makes
	p := a.mustProfile("Branded", "custom")
	opts := "/profiles/" + p.ID.String() + "/options"
	a.do("PATCH", opts, map[string]any{"block_response": map[string]any{"mode": "branded"}}).want(200, "")
	var n int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.block_pages WHERE tenant_id = $1 AND profile_id = $2`, []any{A.Tenant, p.ID}, &n)
	if n != 1 {
		t.Fatalf("block_pages rows = %d, want the default one", n)
	}
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.block_roots WHERE tenant_id = $1`, []any{A.Tenant}, &n)
	if n != 1 {
		t.Fatalf("block_roots rows = %d, want 1", n)
	}
	// A page written since is not wiped by choosing Branded again.
	page := "/profiles/" + p.ID.String() + "/block-page"
	a.do("PUT", page, map[string]any{"unblock_mode": "none", "title": "Kept"}).want(200, "")
	a.do("PATCH", opts, map[string]any{"block_response": map[string]any{"mode": "zero"}}).want(200, "")
	a.do("PATCH", opts, map[string]any{"block_response": map[string]any{"mode": "branded"}}).want(200, "")
	var got pageBody
	a.get(page).want(200, "").json(&got)
	if got.Title != "Kept" {
		t.Fatalf("choosing Branded again wiped the page: %+v", got)
	}
}

func TestAssetUploadNormalizesAndBounds(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(B.Tenant, B.User)

	// A JPEG comes back as a PNG, and its size is the stored one.
	up := uploadLogo(t, a, logoBytes(t, "jpeg", 24))
	r := a.get("/assets/"+up.ID.String()).want(200, "")
	if !bytes.HasPrefix(r.Body, []byte("\x89PNG\r\n\x1a\n")) || len(r.Body) != up.Size {
		t.Fatalf("the stored logo is not the PNG that was reported: %d bytes, size %d", len(r.Body), up.Size)
	}
	if r.H.Get("Content-Type") != "image/png" || r.H.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers of an asset: %v", r.H)
	}
	b.get("/assets/"+up.ID.String()).want(404, "not_found")
	b.get("/assets/"+uuid.NewString()).want(404, "not_found")

	// Not an image, a canvas above 1,024 by 1,024, and base64 that is not.
	for i, raw := range [][]byte{[]byte("not an image"), logoBytes(t, "png", 1025)} {
		a.do("POST", "/assets", map[string]any{"data": base64.StdEncoding.EncodeToString(raw)}).want(422, "asset_invalid")
		if i == 0 {
			f.ck.add(time.Minute)
		}
	}
	a.do("POST", "/assets", map[string]any{"data": "!!!"}).want(400, "")

	// A tenant holds at most 20.
	f.ck.add(time.Minute)
	// The seed gives each tenant one asset, and the JPEG above is another: fill up to the limit from what the tenant holds.
	var have int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.tenant_assets WHERE tenant_id = $1`, []any{A.Tenant}, &have)
	for i := 0; i < 20-have; i++ {
		f.env.Exec(t, `INSERT INTO ctrlz.tenant_assets (tenant_id, kind, sha256, mime, size, bytes) VALUES ($1, 'logo', $2, 'image/png', 1, '\x00')`, A.Tenant, bytes.Repeat([]byte{byte(i)}, 32))
	}
	a.do("POST", "/assets", map[string]any{"data": base64.StdEncoding.EncodeToString(logoBytes(t, "png", 8))}).want(409, "asset_limit")
	// B's count is its own.
	uploadLogo(t, b, logoBytes(t, "png", 8))
}

// testRoot makes a CA certificate like the one the hub issues, for the tests of the download.
func testRoot(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Ctrl Z Block Page 01020304"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestBlockRootDownloadsAreTheAccountsOwn(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(B.Tenant, B.User)
	// No row, then a row the hub has not filled: not ready.
	f.env.Exec(t, `DELETE FROM ctrlz.block_roots`) // the seed made an empty row for each tenant
	a.get("/block-page/certificate").want(409, "not_ready")
	a.get("/block-page/certificate/crt").want(409, "not_ready")
	f.env.Exec(t, `INSERT INTO ctrlz.block_roots (tenant_id) VALUES ($1)`, A.Tenant)
	a.get("/block-page/certificate").want(409, "not_ready")

	der := testRoot(t)
	sum := sha256.Sum256(der)
	f.env.Exec(t, `UPDATE ctrlz.block_roots SET cert_der = $2, spki_sha256 = $3, not_before = now() - interval '1 hour', not_after = now() + interval '1 year' WHERE tenant_id = $1`, A.Tenant, der, sum[:])
	var info struct {
		Fingerprint string `json:"fingerprint"`
	}
	a.get("/block-page/certificate").want(200, "").json(&info)
	if info.Fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint %q", info.Fingerprint)
	}
	if r := a.get("/block-page/certificate/crt").want(200, ""); !bytes.Equal(r.Body, der) {
		t.Fatalf("the .crt is not the DER of the root")
	}
	if r := a.get("/block-page/certificate/pem").want(200, ""); !strings.HasPrefix(string(r.Body), "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("the .pem is not PEM: %.40s", r.Body)
	}
	r := a.get("/block-page/certificate/mobileconfig").want(200, "")
	if !strings.Contains(string(r.Body), "com.apple.security.root") || !strings.Contains(string(r.Body), "com.ctrlz.block.") {
		t.Fatalf("the Apple profile has no root payload")
	}
	if cd := r.H.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Fatalf("Content-Disposition %q", cd)
	}
	// B never sees the root of A.
	b.get("/block-page/certificate").want(409, "not_ready")
	b.get("/block-page/certificate/pem").want(409, "not_ready")
	a.get("/block-page/certificate/exe").want(400, "")
}

// seedUnblock adds a request of the tenant for a profile and an Endpoint, and returns its id.
func seedUnblock(t *testing.T, f *frig, a *client, tenant, profile uuid.UUID, qname, status string) uuid.UUID {
	t.Helper()
	var created struct {
		Endpoints []pEndpoint `json:"endpoints"`
	}
	a.do("POST", "/endpoints", map[string]any{"type": f.endpointType(), "names": []string{"ep-" + uuid.NewString()[:8]}, "profile_id": profile.String()}, idem(uuid.NewString())).want(201, "").json(&created)
	id := uuid.New()
	f.env.Exec(t, `INSERT INTO ctrlz.unblock_requests (tenant_id, id, profile_id, endpoint_id, qname, message, status) VALUES ($1, $2, $3, $4, $5, 'please', $6)`,
		tenant, id, profile, created.Endpoints[0].ID, qname, status)
	return id
}

type unblockPage struct {
	Items []struct {
		ID     uuid.UUID `json:"id"`
		Qname  string    `json:"qname"`
		Status string    `json:"status"`
	} `json:"items"`
	NewCount   int    `json:"new_count"`
	NextCursor string `json:"next_cursor"`
}

func TestUnblockRequestsInboxAndAllow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(B.Tenant, B.User)
	pa := a.mustProfile("Inbox A", "custom")
	pb := b.mustProfile("Inbox B", "custom")
	// The seed gives each tenant one new request (example.test); the inbox is judged on the ones this test makes.
	f.env.Exec(t, `DELETE FROM ctrlz.unblock_requests`)
	r1 := seedUnblock(t, f, a, A.Tenant, pa.ID, "one.example", "new")
	r2 := seedUnblock(t, f, a, A.Tenant, pa.ID, "two.example", "read")
	r3 := seedUnblock(t, f, a, A.Tenant, pa.ID, "three.example", "dismissed")
	rb := seedUnblock(t, f, b, B.Tenant, pb.ID, "other.example", "new")

	// The inbox lists the open ones, newest first, and counts the new ones of the account.
	var page unblockPage
	a.get("/unblock-requests").want(200, "").json(&page)
	if len(page.Items) != 2 || page.NewCount != 1 || page.Items[0].ID != r2 || page.Items[1].ID != r1 {
		t.Fatalf("the inbox of A: %+v", page)
	}
	a.get("/unblock-requests?status=dismissed").want(200, "").json(&page)
	if len(page.Items) != 1 || page.Items[0].ID != r3 {
		t.Fatalf("the dismissed list: %+v", page)
	}
	a.get("/unblock-requests?limit=1").want(200, "").json(&page)
	if len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("a page of one: %+v", page)
	}
	// A cursor is for the tenant that got it.
	b.get("/unblock-requests?cursor="+page.NextCursor).want(400, "bad_request")
	b.get("/unblock-requests").want(200, "").json(&page)
	if len(page.Items) != 1 || page.Items[0].ID != rb {
		t.Fatalf("the inbox of B: %+v", page)
	}

	// B cannot touch the requests of A.
	b.do("PATCH", "/unblock-requests/"+r1.String(), map[string]any{"status": "read"}).want(404, "not_found")
	b.do("POST", "/unblock-requests/"+r1.String()+":allow", map[string]any{}).want(404, "not_found")

	// Read, then dismiss; a dismissed request cannot be read again.
	a.do("PATCH", "/unblock-requests/"+r1.String(), map[string]any{"status": "read"}).want(200, "")
	a.do("PATCH", "/unblock-requests/"+r1.String(), map[string]any{"status": "read"}).want(200, "")
	a.do("PATCH", "/unblock-requests/"+r1.String(), map[string]any{"status": "dismissed"}).want(200, "")
	a.do("PATCH", "/unblock-requests/"+r1.String(), map[string]any{"status": "read"}).want(409, "unblock_state")
	a.do("POST", "/unblock-requests/"+r1.String()+":allow", map[string]any{}).want(409, "unblock_state")

	// Allow writes a Bypass rule for the name and sets handled; once.
	var rule struct {
		Pattern string `json:"pattern"`
		Action  string `json:"action"`
		Enabled bool   `json:"enabled"`
	}
	a.do("POST", "/unblock-requests/"+r2.String()+":allow", map[string]any{"expires_in": "1d"}).want(200, "").json(&rule)
	if rule.Pattern != "two.example" || rule.Action != "bypass" || !rule.Enabled {
		t.Fatalf("the rule Allow wrote: %+v", rule)
	}
	var status string
	f.env.Scan(t, `SELECT status FROM ctrlz.unblock_requests WHERE tenant_id = $1 AND id = $2`, []any{A.Tenant, r2}, &status)
	if status != "handled" {
		t.Fatalf("status after Allow = %q", status)
	}
	a.do("POST", "/unblock-requests/"+r2.String()+":allow", map[string]any{}).want(409, "unblock_state")
	a.do("PATCH", "/unblock-requests/"+r2.String(), map[string]any{"status": "dismissed"}).want(409, "unblock_state")

	// A rule of that key that exists becomes Bypass and enabled.
	a.do("POST", "/profiles/"+pa.ID.String()+"/rules", map[string]any{"patterns": []string{"again.example"}, "action": "block"}).want(201, "")
	r4 := seedUnblock(t, f, a, A.Tenant, pa.ID, "again.example", "new")
	a.do("POST", "/unblock-requests/"+r4.String()+":allow", map[string]any{}).want(200, "").json(&rule)
	if rule.Pattern != "again.example" || rule.Action != "bypass" {
		t.Fatalf("the existing rule after Allow: %+v", rule)
	}
	var n int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.rules WHERE tenant_id = $1 AND profile_id = $2 AND rule_key = 'again.example'`, []any{A.Tenant, pa.ID}, &n)
	if n != 1 {
		t.Fatalf("rules for the key = %d, want one", n)
	}

	// A locked profile refuses Allow, and the request stays as it was.
	r5 := seedUnblock(t, f, a, A.Tenant, pa.ID, "locked.example", "new")
	f.env.Exec(t, `UPDATE ctrlz.profiles SET lock_state = 'locked', lock_password_hash = 'x' WHERE tenant_id = $1 AND id = $2`, A.Tenant, pa.ID)
	a.do("POST", "/unblock-requests/"+r5.String()+":allow", map[string]any{}).want(423, "profile_locked")
	f.env.Scan(t, `SELECT status FROM ctrlz.unblock_requests WHERE tenant_id = $1 AND id = $2`, []any{A.Tenant, r5}, &status)
	if status != "new" {
		t.Fatalf("a refused Allow moved the request to %q", status)
	}
}

func TestExportVersionTwoCarriesTheBlockPageAndRoundTrips(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(B.Tenant, B.User)
	p := a.mustProfile("Export page", "custom")
	logo := uploadLogo(t, a, logoBytes(t, "png", 16))
	a.do("PUT", "/profiles/"+p.ID.String()+"/block-page", map[string]any{"title": "No", "message": "Because.", "logo_asset_id": logo.ID.String(), "unblock_mode": "default"}).want(200, "")

	exp := a.get("/profiles/"+p.ID.String()+"/export").want(200, "")
	if !strings.Contains(string(exp.Body), `"version":2`) || !strings.Contains(string(exp.Body), `"block_page":{"title":"No","message":"Because.","unblock_mode":"default","logo":"`) {
		t.Fatalf("the export: %.300s", exp.Body)
	}
	// A profile with no page row exports no block_page.
	plain := a.mustProfile("No page", "custom")
	if r := a.get("/profiles/"+plain.ID.String()+"/export").want(200, ""); strings.Contains(string(r.Body), "block_page") {
		t.Fatalf("a profile with no page exports one: %.200s", r.Body)
	}

	// Import makes a new asset from the logo, and exporting again gives the same bytes under the new name.
	var made struct {
		Profile pProfile `json:"profile"`
	}
	b2 := base64.StdEncoding.EncodeToString(exp.Body)
	a.do("POST", "/profiles:import", map[string]any{"document": b2}, idem("page-import")).want(201, "").json(&made)
	again := a.get("/profiles/"+made.Profile.ID.String()+"/export").want(200, "")
	want := strings.Replace(string(exp.Body), `"name":"Export page"`, `"name":"`+made.Profile.Name+`"`, 1)
	if string(again.Body) != want {
		t.Fatalf("import then export changed the document:\n%.300s\n%.300s", want, again.Body)
	}
	var assets int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.tenant_assets WHERE tenant_id = $1`, []any{A.Tenant}, &assets)
	// The seed gives each tenant one asset (the logo of its seeded page).
	if assets != 3 {
		t.Fatalf("assets of A after import = %d, want the seed, the upload and the imported logo", assets)
	}

	// Duplicate keeps the asset id of its source.
	a.do("POST", "/profiles/"+p.ID.String()+":duplicate", map[string]any{"name": "Copy of page"}, idem("page-dup")).want(201, "").json(&made)
	var same int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.block_pages WHERE tenant_id = $1 AND logo_asset_id = $2`, []any{A.Tenant, logo.ID}, &same)
	if same != 2 {
		t.Fatalf("pages that name the uploaded logo = %d, want the source and the copy", same)
	}
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.tenant_assets WHERE tenant_id = $1`, []any{A.Tenant}, &assets)
	if assets != 3 {
		t.Fatalf("a Duplicate made an asset: %d", assets)
	}

	// B imports the same file: the logo becomes B's own asset, and A's rows are untouched.
	b.do("POST", "/profiles:import", map[string]any{"document": b2}, idem("page-import-b")).want(201, "")
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.tenant_assets WHERE tenant_id = $1`, []any{B.Tenant}, &assets)
	if assets != 2 {
		t.Fatalf("assets of B = %d, want its seeded one and its own import", assets)
	}

	// A bad logo fails the import whole, at its field; a version-1 file imports as before.
	bad := strings.Replace(string(exp.Body), `"logo":"`, `"logo":"AAAA`, 1)
	var fl fieldList
	a.do("POST", "/profiles:import", map[string]any{"document": base64.StdEncoding.EncodeToString([]byte(bad))}, idem("page-bad")).want(422, "validation_failed").json(&fl)
	if !fl.has("/block_page/logo", "invalid") {
		t.Fatalf("a bad logo: %+v", fl.Fields)
	}
	a.do("POST", "/profiles:import", map[string]any{"document": b64(`{"format":"ctrlz-profile","version":1,"kind":"custom","name":"Old file"}`)}, idem("page-v1")).want(201, "")
}
