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
	epA, epB := f.newEndpoint(a, "place-a"), f.newEndpoint(b, "place-b")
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
	if len(lb.Items) != 1 || lb.Items[0].City == nil || *lb.Items[0].City != "Shiraz" || lb.Items[0].Isp == nil || *lb.Items[0].Isp != "Beta Net" {
		t.Fatalf("B's list: %+v", lb.Items)
	}
	// A's calls asked about A's prefixes, and B's about B's.
	geo.reset()
	a.get("/endpoints/"+epA+"/authorized-ips").want(200, "")
	if !geo.askedOnly(pa) || len(geo.asked) != 1 {
		t.Errorf("A's list asked the files %d times, some for a prefix that is not A's", len(geo.asked))
	}
	geo.reset()
	b.get("/endpoints/"+epB+"/authorized-ips").want(200, "")
	if !geo.askedOnly(pb) || len(geo.asked) != 1 {
		t.Errorf("B's list asked the files %d times, some for a prefix that is not B's", len(geo.asked))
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
	b.get("/endpoints/"+epB+"/ip-claims").want(200, "").json(&cb)
	if len(cb.Claims) != 1 || cb.Claims[0].City != nil || cb.Claims[0].Isp != nil {
		t.Fatalf("B's claim took a place that is not its own: %+v", cb.Claims)
	}

	// A new file acts at once: nothing was stored, so the next answer follows the table.
	geo.table[pa] = geoip.Info{City: "Karaj", Org: "Alpha Net 2"}
	a.get("/endpoints/"+epA+"/authorized-ips").want(200, "").json(&la)
	if la.Items[0].City == nil || *la.Items[0].City != "Karaj" {
		t.Errorf("the answer did not follow the new file: %+v", la.Items[0])
	}
}
