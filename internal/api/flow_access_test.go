package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The access routes end to end (docs/specs/p3-endpoints.md 4, 5, 9.2): Authorized IPs with their three rules, Dynamic DNS
// hosts, Plain DNS claims with the proof dialog's calls, and the tenant budget of the claim routes.

type pAuthorized struct {
	ID        uuid.UUID `json:"id"`
	Cidr      string    `json:"cidr"`
	Source    string    `json:"source"`
	IsCurrent bool      `json:"is_current"`
	OptIn     bool      `json:"cleanup_opt_in"`
}

type pAuthorizedPage struct {
	Items      []pAuthorized `json:"items"`
	NextCursor string        `json:"next_cursor"`
}

type pClaim struct {
	ID         uuid.UUID `json:"id"`
	Cidr       string    `json:"cidr"`
	State      string    `json:"state"`
	Source     string    `json:"source"`
	AutoDelete bool      `json:"auto_delete"`
}

func (f *frig) newEndpoint(a *client, name string) string {
	f.t.Helper()
	var created struct {
		Endpoints []pEndpoint `json:"endpoints"`
	}
	a.do("POST", "/endpoints", map[string]any{"type": f.endpointType(), "names": []string{name}, "profile_id": f.env.A.Profile.String()},
		idem("access-"+name)).want(201, "").json(&created)
	return created.Endpoints[0].ID.String()
}

func TestAuthorizedIPFlow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(f.env.B.Tenant, f.env.B.User)
	ep := f.newEndpoint(a, "access")
	base := "/endpoints/" + ep + "/authorized-ips"

	// Rule 3: no row, no Require.
	a.do("PATCH", "/endpoints/"+ep, map[string]any{"require_authorized_ips": true}).want(422, "validation_failed")

	// Add: the client's own address and a /16. A refused prefix refuses all, at its index.
	var added struct {
		Items []pAuthorized `json:"items"`
	}
	a.post(base, map[string]any{"cidrs": []string{"198.18.0.0/15", "1.2.3.4.5"}}).want(422, "validation_failed")
	a.post(base, map[string]any{"cidrs": []string{a.ip, "198.18.0.0/16"}}).want(201, "").json(&added)
	if len(added.Items) != 2 {
		t.Fatalf("%d rows added", len(added.Items))
	}
	a.post(base, map[string]any{"cidrs": []string{"198.18.0.0/16"}}).want(422, "validation_failed")

	// The list marks the row that holds the address of the request, and not for another client.
	var page pAuthorizedPage
	a.get(base).want(200, "").json(&page)
	current := 0
	var mine, wide pAuthorized
	for _, r := range page.Items {
		if r.IsCurrent {
			current++
			mine = r
		} else {
			wide = r
		}
	}
	if current != 1 || mine.Cidr != a.ip+"/32" || wide.Cidr != "198.18.0.0/16" {
		t.Fatalf("list %+v", page.Items)
	}
	var onePage pAuthorizedPage
	a.get(base+"?limit=1").want(200, "").json(&onePage)
	if len(onePage.Items) != 1 || onePage.NextCursor == "" {
		t.Fatalf("first page %+v", onePage)
	}
	var next pAuthorizedPage
	a.get(base+"?limit=1&cursor="+onePage.NextCursor).want(200, "").json(&next)
	if len(next.Items) != 1 || next.Items[0].ID == onePage.Items[0].ID {
		t.Errorf("second page %+v after %+v", next, onePage)
	}
	var found pAuthorizedPage
	a.get(base+"?q=198.18").want(200, "").json(&found)
	if len(found.Items) != 1 || found.Items[0].ID != wide.ID {
		t.Errorf("search %+v", found)
	}

	// Rule 1: the row that holds the caller's address stays.
	a.post(base+":delete", map[string]any{"ids": []string{mine.ID.String()}}).want(422, "validation_failed")
	a.do("PATCH", base+"/"+wide.ID.String(), map[string]any{"cleanup_opt_in": true}).want(200, "")
	var patched pAuthorized
	a.do("PATCH", base+"/"+wide.ID.String(), map[string]any{"cleanup_opt_in": false}).want(200, "").json(&patched)
	if patched.OptIn {
		t.Error("the opt-in did not turn off")
	}

	// Rule 2: with Require on, the last row stays.
	a.do("PATCH", "/endpoints/"+ep, map[string]any{"require_authorized_ips": true}).want(200, "")
	a.post(base+":delete", map[string]any{"ids": []string{wide.ID.String(), mine.ID.String()}}).want(422, "validation_failed")
	var n int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.authorized_ips WHERE endpoint_id = $1`, []any{uuid.MustParse(ep)}, &n)
	if n != 2 {
		t.Errorf("a refused delete left %d rows", n)
	}
	a.post(base+":delete", map[string]any{"ids": []string{wide.ID.String()}}).want(204, "")

	// Another tenant's Endpoint and rows are 404.
	b.get(base).want(404, "not_found")
	b.post(base, map[string]any{"cidrs": []string{"198.18.0.0/16"}}).want(404, "not_found")
	b.post(base+":delete", map[string]any{"ids": []string{mine.ID.String()}}).want(404, "not_found")
	var bPage pAuthorizedPage
	b.get("/endpoints/"+f.env.B.Endpoint.String()+"/authorized-ips").want(200, "").json(&bPage)
	for _, r := range bPage.Items {
		if r.ID == mine.ID || r.ID == wide.ID {
			t.Error("B lists A's rows")
		}
	}
}

func TestDdnsHostFlow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(f.env.B.Tenant, f.env.B.User)
	ep := f.newEndpoint(a, "ddns")
	base := "/endpoints/" + ep + "/ddns-hosts"
	type host struct {
		ID       uuid.UUID `json:"id"`
		Hostname string    `json:"hostname"`
		LastIps  []string  `json:"last_ips"`
	}
	var h host
	a.post(base, map[string]any{"hostname": "Home.Example.ORG"}).want(201, "").json(&h)
	if h.Hostname != "home.example.org" || h.LastIps == nil {
		t.Errorf("host %+v", h)
	}
	a.post(base, map[string]any{"hostname": "home.example.org"}).want(422, "validation_failed")
	a.post(base, map[string]any{"hostname": "localhost"}).want(422, "validation_failed")
	var list struct {
		Hosts []host `json:"hosts"`
	}
	a.get(base).want(200, "").json(&list)
	if len(list.Hosts) != 1 {
		t.Errorf("%d hosts", len(list.Hosts))
	}
	// A host that learned rows takes them with it, and its address (the client's) refuses the delete.
	f.env.Exec(t, `INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr, source, ddns_host_id) VALUES ($1, $2, $3::cidr, 'ddns', $4)`,
		A.Tenant, uuid.MustParse(ep), a.ip+"/32", h.ID)
	a.post(base+"/"+h.ID.String()+":delete", map[string]any{}).want(422, "validation_failed")
	f.env.Exec(t, `UPDATE ctrlz.authorized_ips SET cidr = '203.0.113.99/32' WHERE ddns_host_id = $1`, h.ID)
	a.post(base+"/"+h.ID.String()+":delete", map[string]any{}).want(204, "")
	var n int
	f.env.Scan(t, `SELECT count(*) FROM ctrlz.authorized_ips WHERE endpoint_id = $1`, []any{uuid.MustParse(ep)}, &n)
	if n != 0 {
		t.Errorf("%d rows stayed with the host gone", n)
	}
	a.post(base+"/"+h.ID.String()+":delete", map[string]any{}).want(404, "not_found")
	b.get(base).want(404, "not_found")
	b.post(base, map[string]any{"hostname": "x.example.org"}).want(404, "not_found")
}

// claimHostName is the claim host of the rig (CTRLZ_CLAIM_HOST): the name the claim route answers on and no other.
const claimHostName = "verify.example.test"

// press sends one POST /public/claim-link to the claim host as a request from ip, with the transport header Caddy sets. hdr adds or
// replaces headers (a browser adds Origin and Sec-Fetch-Site).
func (f *frig) press(ip string, body map[string]any, hdr map[string]string) *resp {
	f.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v1/public/claim-link", bytes.NewReader(raw))
	req.Host = claimHostName
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", "flow-test")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Ctrlz-Proto", "HTTP/2.0")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	return &resp{t: f.t, Code: w.Code, Body: w.Body.Bytes(), H: w.Header()}
}

// browserHdr is what a page of the claim host adds to its request.
var browserHdr = map[string]string{"Origin": "https://" + claimHostName, "Sec-Fetch-Site": "same-origin"}

type pPress struct {
	AccountCode string   `json:"account_code"`
	Address     string   `json:"address"`
	Ticket      string   `json:"ticket"`
	Outcome     string   `json:"outcome"`
	Legacy      []string `json:"legacy"`
}

type pLink struct {
	URL       *string `json:"url"`
	CreatedAt *string `json:"created_at"`
}

// linkOf makes the Endpoint's claim link as the owner would and returns its value (the last segment of the URL). Plain DNS is set on by
// SQL: the route that turns it on has its own tests.
func (f *frig) linkOf(c *client, ep string) string {
	f.t.Helper()
	f.env.Exec(f.t, `UPDATE ctrlz.endpoints SET legacy_dns = true WHERE id = $1`, uuid.MustParse(ep))
	var l pLink
	c.post("/endpoints/"+ep+"/claim-link:rotate", map[string]any{}).want(200, "").json(&l)
	if l.URL == nil || !strings.HasPrefix(*l.URL, "https://"+claimHostName+"/c/") || l.CreatedAt == nil {
		f.t.Fatalf("the link %+v is not on the claim host", l)
	}
	return strings.TrimPrefix(*l.URL, "https://"+claimHostName+"/c/")
}

// The claims of an Endpoint by link, end to end (docs/specs/p3-endpoints.md 4.6, 7.5; D82): the two presses, the newest proof of an
// address wins across tenants, the list, the toggle, the delete, the rotation, and what another tenant cannot reach.
func TestClaimFlow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	f.env.Exec(t, `UPDATE ctrlz.plans SET max_ip_claims = 100`)
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 100`)
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(B.Tenant, B.User)
	ep := f.newEndpoint(a, "claims")
	bEp := B.Endpoint.String()
	base := "/endpoints/" + ep + "/ip-claims"
	aLink, bLink := f.linkOf(a, ep), f.linkOf(b, bEp)

	// GET returns the same value; B cannot read, rotate or list A's.
	var got pLink
	a.get("/endpoints/"+ep+"/claim-link").want(200, "").json(&got)
	if got.URL == nil || !strings.HasSuffix(*got.URL, aLink) {
		t.Errorf("GET claim-link: %+v", got)
	}
	b.get("/endpoints/"+ep+"/claim-link").want(404, "not_found")
	b.post("/endpoints/"+ep+"/claim-link:rotate", map[string]any{}).want(404, "not_found")
	b.get(base).want(404, "not_found")

	// The first press writes nothing and answers the account code of the owner (the one /me shows) and the address the service saw.
	if a.me().Tenant.AccountCode == "" || a.me().Tenant.AccountCode == b.me().Tenant.AccountCode {
		t.Fatalf("account codes: %q and %q", a.me().Tenant.AccountCode, b.me().Tenant.AccountCode)
	}
	var first pPress
	f.press(a.ip, map[string]any{"link": aLink}, nil).want(200, "").json(&first)
	if first.AccountCode != a.me().Tenant.AccountCode || first.Address != a.ip || first.Outcome != "" || first.Ticket == "" {
		t.Fatalf("first press %+v", first)
	}
	var list struct {
		Claims []pClaim `json:"claims"`
	}
	a.get(base).want(200, "").json(&list)
	if len(list.Claims) != 0 {
		t.Fatalf("the first press wrote: %+v", list.Claims)
	}
	// A value this service never made and a malformed one are the one 404: the shape and the tag are judged before the schema (7.5 step 2).
	f.press(a.ip, map[string]any{"link": strings.Repeat("a", 26)}, nil).want(404, "not_found")
	f.press(a.ip, map[string]any{"link": "short"}, nil).want(404, "not_found")

	// A script confirms with no ticket (and in upper case, as a phone's keyboard may write it): linked, with the two Legacy DNS addresses.
	var done pPress
	f.press(a.ip, map[string]any{"link": strings.ToUpper(aLink), "confirm": true}, nil).want(200, "").json(&done)
	if done.Outcome != "linked" || done.Address != a.ip || len(done.Legacy) != 2 {
		t.Fatalf("confirmed press %+v", done)
	}
	f.press(a.ip, map[string]any{"link": aLink, "confirm": true}, nil).want(200, "").json(&done)
	if done.Outcome != "already_linked" {
		t.Errorf("a second press from the same address: %+v", done)
	}
	a.get(base).want(200, "").json(&list)
	if len(list.Claims) != 1 || list.Claims[0].Cidr != a.ip+"/32" || list.Claims[0].Source != "link" || list.Claims[0].AutoDelete {
		t.Fatalf("list %+v", list.Claims)
	}
	claim := list.Claims[0]

	// A browser confirms only after a pause since its first press: a double click (no ticket, or a ticket made a moment ago) is answered
	// as a first press and writes nothing; a ticket 2 s old is believed; a ticket of another link or source is not.
	ip2 := "198.51.77.9"
	var p pPress
	f.press(ip2, map[string]any{"link": aLink, "confirm": true}, browserHdr).want(200, "").json(&p)
	if p.Outcome != "" || p.Ticket == "" {
		t.Fatalf("a browser confirm with no ticket: %+v", p)
	}
	tk := p.Ticket
	f.press(ip2, map[string]any{"link": aLink, "confirm": true, "ticket": tk}, browserHdr).want(200, "").json(&p)
	if p.Outcome != "" {
		t.Errorf("a ticket made a moment ago: %+v", p)
	}
	f.ck.add(2 * time.Second)
	f.press("198.51.78.9", map[string]any{"link": aLink, "confirm": true, "ticket": tk}, browserHdr).want(200, "").json(&p)
	if p.Outcome != "" {
		t.Errorf("a ticket of another source: %+v", p)
	}
	f.press(ip2, map[string]any{"link": bLink, "confirm": true, "ticket": tk}, browserHdr).want(200, "").json(&p)
	if p.Outcome != "" {
		t.Errorf("a ticket of another link: %+v", p)
	}
	a.get(base).want(200, "").json(&list)
	if len(list.Claims) != 1 {
		t.Fatalf("a refused browser confirm wrote: %+v", list.Claims)
	}
	f.press(ip2, map[string]any{"link": aLink, "confirm": true, "ticket": tk}, browserHdr).want(200, "").json(&p)
	if p.Outcome != "linked" || p.Address != ip2 {
		t.Fatalf("a ticket two seconds old: %+v", p)
	}

	// The newest proof wins across tenants: B presses from A's address, and A's claim is gone from A's list and in B's.
	f.press(a.ip, map[string]any{"link": bLink, "confirm": true}, nil).want(200, "").json(&p)
	if p.Outcome != "linked" {
		t.Fatalf("B's press: %+v", p)
	}
	a.get(base).want(200, "").json(&list)
	for _, c := range list.Claims {
		if c.Cidr == a.ip+"/32" {
			t.Errorf("A still lists the address B took: %+v", c)
		}
	}
	var bl struct {
		Claims []pClaim `json:"claims"`
	}
	b.get("/endpoints/"+bEp+"/ip-claims").want(200, "").json(&bl)
	// B's list holds the address it took and the claim the seed gave its Endpoint.
	took := false
	for _, c := range bl.Claims {
		took = took || c.Cidr == a.ip+"/32"
	}
	if len(bl.Claims) != 2 || !took {
		t.Errorf("B's list %+v", bl.Claims)
	}
	// The claim A lost is not A's to toggle, and B reaches none of A's rows by any path.
	a.do("PATCH", base+"/"+claim.ID.String(), map[string]any{"auto_delete": true}).want(404, "not_found")
	a.get(base).want(200, "").json(&list)
	if len(list.Claims) != 1 {
		t.Fatalf("A's list %+v", list.Claims)
	}
	own := list.Claims[0]
	b.do("PATCH", base+"/"+own.ID.String(), map[string]any{"auto_delete": true}).want(404, "not_found")
	b.post(base+"/"+own.ID.String()+":release", map[string]any{}).want(404, "not_found")
	b.post("/endpoints/"+bEp+"/ip-claims/"+own.ID.String()+":release", map[string]any{}).want(404, "not_found")

	// The toggle: on, then off; a body of another shape is refused.
	var toggled pClaim
	a.do("PATCH", base+"/"+own.ID.String(), map[string]any{"auto_delete": true}).want(200, "").json(&toggled)
	if !toggled.AutoDelete || toggled.ID != own.ID {
		t.Errorf("toggle on: %+v", toggled)
	}
	a.do("PATCH", base+"/"+own.ID.String(), map[string]any{"auto_delete": false}).want(200, "").json(&toggled)
	if toggled.AutoDelete {
		t.Errorf("toggle off: %+v", toggled)
	}
	a.do("PATCH", base+"/"+own.ID.String(), map[string]any{"auto_delete": "yes"}).want(400, "")

	// Delete: 204, then 404. A suspended claim is not deleted by its tenant, and nobody presses over it.
	a.post(base+"/"+own.ID.String()+":release", map[string]any{}).want(204, "")
	a.post(base+"/"+own.ID.String()+":release", map[string]any{}).want(404, "not_found")
	f.press("198.51.79.9", map[string]any{"link": aLink, "confirm": true}, nil).want(200, "")
	f.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE endpoint_id = $1 AND state = 'active'`, uuid.MustParse(ep))
	a.get(base).want(200, "").json(&list)
	if len(list.Claims) == 0 {
		t.Fatal("no suspended claim listed")
	}
	a.post(base+"/"+list.Claims[0].ID.String()+":release", map[string]any{}).want(409, "ip_suspended")
	f.press("198.51.79.9", map[string]any{"link": bLink, "confirm": true}, nil).want(409, "ip_suspended")

	// A New link ends the old value at once, and the claims stay.
	oldLink := aLink
	aLink = f.linkOf(a, ep)
	if aLink == oldLink {
		t.Fatal("rotate returned the same value")
	}
	f.press(a.ip, map[string]any{"link": oldLink}, nil).want(404, "not_found")
	f.press(a.ip, map[string]any{"link": aLink}, nil).want(200, "")
	var after struct {
		Claims []pClaim `json:"claims"`
	}
	a.get(base).want(200, "").json(&after)
	if len(after.Claims) != len(list.Claims) {
		t.Errorf("the rotation changed the claims: %d then %d", len(list.Claims), len(after.Claims))
	}

	// The route is the claim host's: on the panel host it is the one 404, and so is a transport that is not HTTP/1.1 or HTTP/2.
	req := httptest.NewRequest("POST", "/api/v1/public/claim-link", strings.NewReader(`{"link":"`+aLink+`"}`))
	req.Host = host
	req.Header.Set("X-Forwarded-For", a.ip) // the pipeline refuses a request with no client address before the claim gate judges its host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Ctrlz-Proto", "HTTP/2.0")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	if w.Code != 404 {
		t.Errorf("the claim route on the panel host: %d", w.Code)
	}
	f.press(a.ip, map[string]any{"link": aLink}, map[string]string{"X-Ctrlz-Proto": "HTTP/3.0"}).want(404, "")
	f.press(a.ip, map[string]any{"link": aLink}, map[string]string{"Sec-Fetch-Site": "cross-site"}).want(403, "forbidden")
}

// The press budgets (P3 7.5 step 7): 20 confirmed presses an hour for one Endpoint, and 60 an hour for one tenant over all its Endpoints,
// each from its own address (the buckets are the process's own and run on the real clock, so the hour is not waited for).
func TestClaimPressBudgets(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	f.env.Exec(t, `UPDATE ctrlz.plans SET max_ip_claims = 1000`)
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 1000`)
	a := f.makeSession(A.Tenant, A.User)
	var links []string
	for i := 0; i < 4; i++ {
		links = append(links, f.linkOf(a, f.newEndpoint(a, fmt.Sprintf("budget-%d", i))))
	}
	n := 0
	press := func(link string) *resp {
		n++
		return f.press(fmt.Sprintf("8.8.%d.%d", n/250+1, n%250+1), map[string]any{"link": link, "confirm": true}, nil)
	}
	for i := 0; i < 20; i++ {
		press(links[0]).want(200, "")
	}
	press(links[0]).want(429, "rate_limited")
	// Two more Endpoints use the tenant's remaining 40, and the next press of any other is refused.
	for e := 1; e < 3; e++ {
		for i := 0; i < 20; i++ {
			press(links[e]).want(200, "")
		}
	}
	press(links[3]).want(429, "rate_limited")
}

// A press that writes no row gives its units back (A-r2-2, A-r2-6): a router that presses every few minutes from the one address
// ends already_linked each time, and must neither use up the Endpoint's 20 an hour nor the tenant's 60, or the press that moves an address
// would meet 429.
func TestClaimRefreshesDoNotSpendThePressBudgets(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	f.env.Exec(t, `UPDATE ctrlz.plans SET max_ip_claims = 1000`)
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 1000`)
	a := f.makeSession(A.Tenant, A.User)
	link := f.linkOf(a, f.newEndpoint(a, "refresh"))
	var done pPress
	f.press("8.8.1.1", map[string]any{"link": link, "confirm": true}, nil).want(200, "").json(&done)
	if done.Outcome != "linked" {
		t.Fatalf("the first confirmed press: %+v", done)
	}
	// Far above the 20 an hour of the Endpoint (the value's own 30 a minute is the class that bounds a loop, so the refreshes go in
	// bursts under it and the clock moves a minute between them).
	for i := 0; i < 60; i++ {
		if i%25 == 24 {
			f.ck.add(time.Minute)
		}
		f.press("8.8.1.1", map[string]any{"link": link, "confirm": true}, nil).want(200, "").json(&done)
		if done.Outcome != "already_linked" {
			t.Fatalf("refresh %d: %+v", i, done)
		}
	}
	// The budget is untouched: a new address still moves.
	f.press("8.8.1.2", map[string]any{"link": link, "confirm": true}, nil).want(200, "").json(&done)
	if done.Outcome != "linked" {
		t.Fatalf("a new address after 60 refreshes: %+v", done)
	}
}
