package api

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// City and ISP of an address (p6-catalog 10.3, P3 5). They come from the GeoIP files at the moment of the answer, by the prefix of a
// row the caller's own tenant owns, and from nowhere else.

// recGeo answers from a table and remembers every prefix it was asked about. The prefixes are kept as values and never printed: a
// failure says how many were asked, not which.
type recGeo struct {
	mu    sync.Mutex
	table map[netip.Prefix]geoip.Info
	asked []netip.Prefix
}

func (g *recGeo) Lookup(p netip.Prefix) geoip.Info {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, p)
	return g.table[p]
}

func (g *recGeo) askedOnly(allowed ...netip.Prefix) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	ok := map[netip.Prefix]bool{}
	for _, p := range allowed {
		ok[p] = true
	}
	for _, p := range g.asked {
		if !ok[p] {
			return false
		}
	}
	return true
}

// askedExactly reports whether the set of prefixes asked about is the given set, no more and no fewer.
func (g *recGeo) askedExactly(want map[netip.Prefix]bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	got := map[netip.Prefix]bool{}
	for _, p := range g.asked {
		got[p] = true
	}
	if len(got) != len(want) {
		return false
	}
	for p := range want {
		if !got[p] {
			return false
		}
	}
	return true
}

func (g *recGeo) reset() { g.mu.Lock(); g.asked = nil; g.mu.Unlock() }

func TestPlaceOfIsEmptyWithoutFilesAndPartialWithPartialFiles(t *testing.T) {
	p := netip.MustParsePrefix("203.0.113.0/24")
	s := &Server{}
	if c, i := s.placeOf(p); c != nil || i != nil {
		t.Fatal("a server with no GeoIP gave a place")
	}
	s = &Server{d: Deps{Geo: &recGeo{table: map[netip.Prefix]geoip.Info{p: {Org: "Only Org"}}}}}
	c, i := s.placeOf(p)
	if c != nil || i == nil || *i != "Only Org" {
		t.Errorf("an ASN-only record gave city %v and ISP %v", c, i)
	}
}

func TestPlaceAuthorizedReplacesWhatTheRowHeld(t *testing.T) {
	p := netip.MustParsePrefix("203.0.113.0/24")
	stored := "stored-city"
	s := &Server{d: Deps{Geo: &recGeo{table: map[netip.Prefix]geoip.Info{p: {City: "Tehran", Org: "Alpha Net"}}}}}
	rows := s.placeAuthorized([]store.AuthorizedRow{{CIDR: p, City: &stored, ISP: &stored}})
	if rows[0].City == nil || *rows[0].City != "Tehran" || rows[0].ISP == nil || *rows[0].ISP != "Alpha Net" {
		t.Errorf("the file's place did not replace the column's: %v %v", rows[0].City, rows[0].ISP)
	}
	// With no file the column is dropped too: a value left in the table must not outlive the files it came from.
	rows = (&Server{}).placeAuthorized([]store.AuthorizedRow{{CIDR: p, City: &stored, ISP: &stored}})
	if rows[0].City != nil || rows[0].ISP != nil {
		t.Errorf("a stored place was shown with no GeoIP: %v %v", rows[0].City, rows[0].ISP)
	}
}

type pPlaced struct {
	ID   uuid.UUID `json:"id"`
	Cidr string    `json:"cidr"`
	City *string   `json:"city"`
	Isp  *string   `json:"isp"`
}

// The two-tenant case: each tenant's list carries the place of its own prefixes and the files are asked only about them.
func TestCityAndISPOfAccessRowsAreLookedUpForTheCallersOwnRowsOnly(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	pa, pb := netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("203.0.114.0/24")
	geo := &recGeo{table: map[netip.Prefix]geoip.Info{
		pa: {City: "Tehran", Org: "Alpha Net"},
		pb: {City: "Shiraz", Org: "Beta Net"},
	}}
	f.deps.Geo = geo
	f.setLimiter(f.deps.Limiter)
	a, b := f.makeSession(A.Tenant, A.User), f.makeSession(B.Tenant, B.User)
	// B's own seeded Endpoint: newEndpoint would create it under A's profile, which B's session cannot see (a 404).
	epA, epB := f.newEndpoint(a, "place-a"), B.Endpoint.String()
	f.env.Exec(t, `UPDATE ctrlz.endpoints SET legacy_dns = true WHERE id = ANY($1::uuid[])`, []uuid.UUID{uuid.MustParse(epA), uuid.MustParse(epB)})
	f.env.Exec(t, `UPDATE ctrlz.plans SET max_ip_claims = 100`)
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 100`)
	// A's row also holds a place in the table's own columns; it must not be shown.
	f.env.Exec(t, `INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr, city, isp) VALUES ($1, $2, '203.0.113.0/24'::cidr, 'column-city', 'column-isp')`, A.Tenant, uuid.MustParse(epA))
	f.env.Exec(t, `INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr) VALUES ($1, $2, '203.0.114.0/24'::cidr)`, B.Tenant, uuid.MustParse(epB))
	f.env.Exec(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at) VALUES ($1, $2, '203.0.113.7/32'::cidr, 'active', 'link', 'link', now())`, A.Tenant, uuid.MustParse(epA))
	f.env.Exec(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at) VALUES ($1, $2, '203.0.114.7/32'::cidr, 'active', 'link', 'link', now())`, B.Tenant, uuid.MustParse(epB))
	// The /32 of each claim sits inside its tenant's /24; the table knows the /24 only, so a claim's lookup must come back empty (a
	// record covers the whole prefix or says nothing), and that is what the table does for a prefix it does not hold.

	var la struct {
		Items []pPlaced `json:"items"`
	}
	a.get("/endpoints/"+epA+"/authorized-ips").want(200, "").json(&la)
	if len(la.Items) != 1 || la.Items[0].City == nil || *la.Items[0].City != "Tehran" || la.Items[0].Isp == nil || *la.Items[0].Isp != "Alpha Net" {
		t.Fatalf("A's list: %+v", la.Items)
	}
	var lb struct {
		Items []pPlaced `json:"items"`
	}
	b.get("/endpoints/"+epB+"/authorized-ips").want(200, "").json(&lb)
	// B's Endpoint is the seeded one and holds a row of the fixture besides the one made here; the files know only B's own prefix.
	foundB := false
	for _, it := range lb.Items {
		if it.Cidr != pb.String() {
			if it.City != nil || it.Isp != nil {
				t.Errorf("a row the files do not know took a place: %s", it.Cidr)
			}
			continue
		}
		foundB = true
		if it.City == nil || *it.City != "Shiraz" || it.Isp == nil || *it.Isp != "Beta Net" {
			t.Errorf("B's own row: %+v", it)
		}
	}
	if !foundB {
		t.Fatalf("B's list holds %d rows and not B's own", len(lb.Items))
	}
	// A's calls asked about A's prefixes, and B's about B's.
	geo.reset()
	a.get("/endpoints/"+epA+"/authorized-ips").want(200, "")
	if !geo.askedOnly(pa) || len(geo.asked) != 1 {
		t.Errorf("A's list asked the files %d times, some for a prefix that is not A's", len(geo.asked))
	}
	geo.reset()
	b.get("/endpoints/"+epB+"/authorized-ips").want(200, "")
	// The files were asked once per row of B's list and about exactly those prefixes: a prefix of another tenant would pass a count alone.
	wantB := map[netip.Prefix]bool{}
	for _, it := range lb.Items {
		wantB[netip.MustParsePrefix(it.Cidr)] = true
	}
	if !wantB[pb] || wantB[pa] || !geo.askedExactly(wantB) || len(geo.asked) != len(lb.Items) {
		t.Errorf("B's list of %d rows asked the files %d times, not for exactly its own prefixes", len(lb.Items), len(geo.asked))
	}
	// A's session on B's Endpoint is a 404 and asks the files nothing.
	geo.reset()
	a.get("/endpoints/"+epB+"/authorized-ips").want(404, "not_found")
	a.get("/endpoints/"+epB+"/ip-claims").want(404, "not_found")
	if len(geo.asked) != 0 {
		t.Errorf("a refused request asked the files %d times", len(geo.asked))
	}

	// The claims carry the same fields, from the same call, for the claim's own prefix.
	geo.table[netip.MustParsePrefix("203.0.113.7/32")] = geoip.Info{City: "Isfahan", Org: "Gamma Net"}
	var ca struct {
		Claims []pPlaced `json:"claims"`
	}
	a.get("/endpoints/"+epA+"/ip-claims").want(200, "").json(&ca)
	if len(ca.Claims) != 1 || ca.Claims[0].City == nil || *ca.Claims[0].City != "Isfahan" || ca.Claims[0].Isp == nil || *ca.Claims[0].Isp != "Gamma Net" {
		t.Fatalf("A's claims: %+v", ca.Claims)
	}
	var cb struct {
		Claims []pPlaced `json:"claims"`
	}
	geo.reset()
	b.get("/endpoints/"+epB+"/ip-claims").want(200, "").json(&cb)
	// B's Endpoint may hold rows of the fixture too; none of them is in the table, and none may carry A's place. B's own claim must be
	// on the list, or the loop would pass on an empty one, and the files were asked about the prefixes of B's claims and no others.
	foundClaim := false
	wantC := map[netip.Prefix]bool{}
	for _, c := range cb.Claims {
		wantC[netip.MustParsePrefix(c.Cidr)] = true
		if c.Cidr == "203.0.114.7/32" {
			foundClaim = true
		}
		if c.City != nil || c.Isp != nil {
			t.Errorf("B's claim %s took a place that is not its own", c.Cidr)
		}
	}
	if !foundClaim {
		t.Fatalf("B's claims hold %d rows and not B's own", len(cb.Claims))
	}
	if !geo.askedExactly(wantC) || len(geo.asked) != len(cb.Claims) {
		t.Errorf("B's %d claims asked the files %d times, not for exactly its own prefixes", len(cb.Claims), len(geo.asked))
	}

	// A new file acts at once: nothing was stored, so the next answer follows the table.
	geo.table[pa] = geoip.Info{City: "Karaj", Org: "Alpha Net 2"}
	la.Items = nil // a fresh slice: see the note on the Clients test about decoding into a reused one
	a.get("/endpoints/"+epA+"/authorized-ips").want(200, "").json(&la)
	if len(la.Items) != 1 || la.Items[0].City == nil || *la.Items[0].City != "Karaj" {
		t.Errorf("the answer did not follow the new file: %+v", la.Items[0])
	}
}

type pPlacedClient struct {
	ID   uuid.UUID `json:"id"`
	IP   *string   `json:"ip"`
	City *string   `json:"city"`
	Isp  *string   `json:"isp"`
}

// The Clients list carries the place of each client's own address (spec 10.3, 16.2), for the caller's Endpoint only, and a client with
// no address or with an address the files do not cover has none.
func TestCityAndISPOfClientsAreLookedUpForTheCallersOwnClientsOnly(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	ipA, ipB := netip.MustParsePrefix("203.0.113.9/32"), netip.MustParsePrefix("203.0.114.9/32")
	geo := &recGeo{table: map[netip.Prefix]geoip.Info{
		ipA: {City: "Tehran", Org: "Alpha Net"},
		ipB: {City: "Shiraz", Org: "Beta Net"},
	}}
	f.deps.Geo = geo
	f.setLimiter(f.deps.Limiter)
	a, b := f.makeSession(A.Tenant, A.User), f.makeSession(B.Tenant, B.User)
	epA, epB := f.newEndpoint(a, "place-clients-a"), B.Endpoint.String()
	f.env.Exec(t, `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, source, is_custom, ip) VALUES ($1, $2, 'kid-a', 'auto', false, '203.0.113.9')`, A.Tenant, uuid.MustParse(epA))
	f.env.Exec(t, `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, source, is_custom) VALUES ($1, $2, 'noip-a', 'manual', true)`, A.Tenant, uuid.MustParse(epA))
	f.env.Exec(t, `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, source, is_custom, ip) VALUES ($1, $2, 'kid-b', 'auto', false, '203.0.114.9')`, B.Tenant, uuid.MustParse(epB))

	var la struct {
		Items []pPlacedClient `json:"items"`
	}
	geo.reset()
	a.get("/endpoints/"+epA+"/clients").want(200, "").json(&la)
	placed := 0
	for _, c := range la.Items {
		if c.IP == nil {
			if c.City != nil || c.Isp != nil {
				t.Errorf("a client with no address took a place: %+v", c)
			}
			continue
		}
		if c.City == nil || *c.City != "Tehran" || c.Isp == nil || *c.Isp != "Alpha Net" {
			t.Errorf("A's client: %+v", c)
		}
		placed++
	}
	if placed != 1 {
		t.Fatalf("A's list holds %d clients with an address, want 1", placed)
	}
	if !geo.askedOnly(ipA) {
		t.Error("A's clients list asked the files about an address that is not A's")
	}
	var lb struct {
		Items []pPlacedClient `json:"items"`
	}
	geo.reset()
	b.get("/endpoints/"+epB+"/clients").want(200, "").json(&lb)
	// B's Endpoint is the seeded one: its fixture holds a client with no address besides the one made here.
	foundBC := false
	for _, c := range lb.Items {
		if c.IP == nil {
			if c.City != nil || c.Isp != nil {
				t.Errorf("a client with no address took a place: %+v", c)
			}
			continue
		}
		if *c.IP != "203.0.114.9" || c.City == nil || *c.City != "Shiraz" || c.Isp == nil || *c.Isp != "Beta Net" {
			t.Errorf("B's client: %+v", c)
			continue
		}
		foundBC = true
	}
	if !foundBC {
		t.Fatalf("B's clients hold %d rows and not B's own", len(lb.Items))
	}
	if !geo.askedOnly(ipB) {
		t.Error("B's clients list asked the files about an address that is not B's")
	}
	// A's session on B's Endpoint is a 404 and asks the files nothing.
	geo.reset()
	a.get("/endpoints/"+epB+"/clients").want(404, "not_found")
	if len(geo.asked) != 0 {
		t.Errorf("a refused request asked the files %d times", len(geo.asked))
	}
	// With no files mounted the fields are absent, not empty.
	f.deps.Geo = nil
	f.setLimiter(f.deps.Limiter)
	// A fresh target: json.Unmarshal into a slice reuses its elements without zeroing them, so the city and ISP of the answer above
	// would survive in a field the new answer leaves out (nil fields are omitted) and the test would fail on its own leftovers.
	var none struct {
		Items []pPlacedClient `json:"items"`
	}
	a.get("/endpoints/"+epA+"/clients").want(200, "").json(&none)
	if len(none.Items) != len(la.Items) {
		t.Fatalf("the list changed size with no GeoIP: %d, was %d", len(none.Items), len(la.Items))
	}
	for _, c := range none.Items {
		if c.City != nil || c.Isp != nil {
			t.Errorf("a client was placed with no GeoIP: %+v", c)
		}
	}
}

// The add, patch and auto-delete routes answer with the same place as the lists: a later edit that drops the lookup from one of them
// would otherwise send the row out with the column's value or none.
func TestPlaceIsSetOnTheAddPatchAndAutoDeleteAnswers(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	wide := netip.MustParsePrefix("198.18.0.0/16")
	// A live claim is a /32 (ip_claims_active_proven); the files know it as a record of its own.
	host := netip.MustParsePrefix("198.18.0.5/32")
	geo := &recGeo{table: map[netip.Prefix]geoip.Info{wide: {City: "Tehran", Org: "Alpha Net"}, host: {City: "Tehran", Org: "Alpha Net"}}}
	f.deps.Geo = geo
	f.setLimiter(f.deps.Limiter)
	a := f.makeSession(A.Tenant, A.User)
	ep := f.newEndpoint(a, "place-routes")
	f.env.Exec(t, `UPDATE ctrlz.endpoints SET legacy_dns = true WHERE id = $1`, uuid.MustParse(ep))
	f.env.Exec(t, `UPDATE ctrlz.plans SET max_ip_claims = 100`)
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 100`)
	// The claim the auto-delete toggle is pressed on.
	f.env.Exec(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at) VALUES ($1, $2, '198.18.0.5/32'::cidr, 'active', 'link', 'link', now())`, A.Tenant, uuid.MustParse(ep))

	base := "/endpoints/" + ep + "/authorized-ips"
	var added struct {
		Items []pPlaced `json:"items"`
	}
	a.post(base, map[string]any{"cidrs": []string{wide.String()}}).want(201, "").json(&added)
	if len(added.Items) != 1 || added.Items[0].City == nil || *added.Items[0].City != "Tehran" || added.Items[0].Isp == nil || *added.Items[0].Isp != "Alpha Net" {
		t.Fatalf("the add answer: %+v", added.Items)
	}
	// The column of the added row holds another place; the patch answer must not show it.
	f.env.Exec(t, `UPDATE ctrlz.authorized_ips SET city = 'column-city', isp = 'column-isp'`)
	var patched pPlaced
	a.do("PATCH", base+"/"+added.Items[0].ID.String(), map[string]any{"cleanup_opt_in": true}).want(200, "").json(&patched)
	if patched.City == nil || *patched.City != "Tehran" || patched.Isp == nil || *patched.Isp != "Alpha Net" {
		t.Errorf("the patch answer: %+v", patched)
	}
	var claims struct {
		Claims []pPlaced `json:"claims"`
	}
	a.get("/endpoints/"+ep+"/ip-claims").want(200, "").json(&claims)
	if len(claims.Claims) != 1 {
		t.Fatalf("%d claims", len(claims.Claims))
	}
	var toggled pPlaced
	a.do("PATCH", "/endpoints/"+ep+"/ip-claims/"+claims.Claims[0].ID.String(), map[string]any{"auto_delete": true}).want(200, "").json(&toggled)
	if toggled.City == nil || *toggled.City != "Tehran" || toggled.Isp == nil || *toggled.Isp != "Alpha Net" {
		t.Errorf("the auto-delete answer: %+v", toggled)
	}
}
