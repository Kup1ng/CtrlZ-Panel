package api

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
)

// The setup codes of the Linux script over the generators route (p6-ops 9.9): each tenant gets its own values, the zone CA rows decide what
// the code holds, and the DoH token of a code reaches nobody who could not already see it on the page.

type pLinuxCode struct {
	V        int    `json:"v"`
	Host     string `json:"host"`
	Primary  string `json:"primary"`
	Fallback string `json:"fallback"`
	DoHPath  string `json:"doh_path"`
	CAPEM    string `json:"ca_pem"`
	PrevZone string `json:"prev_zone"`
}

// linuxCode asks a client for a setup code of an Endpoint and returns the text and what it holds.
func linuxCode(t *testing.T, c *client, endpoint, query string) (string, pLinuxCode) {
	t.Helper()
	rr := c.get("/endpoints/"+endpoint+"/generators?generator="+query).want(200, "")
	text := strings.TrimSpace(string(rr.Body))
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		t.Fatalf("the code is not base64url: %v", err)
	}
	var out pLinuxCode
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("the code is not JSON: %v", err)
	}
	return text, out
}

func TestLinuxSetupCodesOfTwoTenants(t *testing.T) {
	r := newLinkRig(t)
	f, a := r.f, r.a
	b := f.makeSession(f.env.B.Tenant, f.env.B.User)
	var bep struct {
		Endpoints []pEndpoint `json:"endpoints"`
	}
	b.do("POST", "/endpoints", map[string]any{"type": f.endpointType(), "names": []string{"linux of tenant B"}, "profile_id": f.env.B.Profile.String()},
		idem("linux-b-1")).want(201, "").json(&bep)
	aid, bid := r.ep.ID.String(), bep.Endpoints[0].ID.String()
	token := func(c *client, id string) string {
		var view struct {
			DoHURL string `json:"doh_url"`
		}
		c.get("/endpoints/"+id+"/resolvers").want(200, "").json(&view)
		return view.DoHURL[strings.LastIndex(view.DoHURL, "/")+1:]
	}
	aToken, bToken := token(a, aid), token(b, bid)
	if aToken == bToken || len(aToken) < 20 {
		t.Fatal("the two Endpoints have no tokens of their own, so this test would prove nothing")
	}

	// No zone CA row: no ca_pem. The DoT code has no path, the DoH code the path of the page's URL.
	_, plain := linuxCode(t, a, aid, "linux-dot")
	if plain.V != 1 || plain.Host != r.ep.ResolverID+"."+linkZone || plain.Primary != "192.0.2.1" || plain.Fallback != "192.0.2.2" ||
		plain.DoHPath != "" || plain.CAPEM != "" || plain.PrevZone != "" {
		t.Errorf("DoT code without a zone CA: %+v", plain)
	}
	aText, aCode := linuxCode(t, a, aid, "linux-doh")
	if aCode.DoHPath != "/"+aToken {
		t.Errorf("the DoH code of A holds another path than its page")
	}
	bText, bCode := linuxCode(t, b, bid, "linux-doh")
	if bCode.DoHPath != "/"+bToken || bCode.Host != bep.Endpoints[0].ResolverID+"."+linkZone || strings.Contains(bText, aText) {
		t.Errorf("the DoH code of B is not B's own")
	}
	// A client is a label of the host.
	if _, kid := linuxCode(t, a, aid, "linux-doh&client=kid"); kid.Host != r.ep.ResolverID+"-kid."+linkZone || kid.DoHPath != "/"+aToken {
		t.Errorf("client code host %q", kid.Host)
	}
	// Another tenant's Endpoint is nobody's, for either code.
	for _, g := range []string{"linux-dot", "linux-doh"} {
		b.get("/endpoints/"+aid+"/generators?generator="+g).want(404, "not_found")
		a.get("/endpoints/"+bid+"/generators?generator="+g).want(404, "not_found")
	}

	// A zone CA that names the current and the previous zone: both tenants' codes carry it, and prev_zone with it.
	const prev = "dns.old.links.example.test"
	now := f.ck.now()
	ca := newTrustCA(t, "zone CA of the test", now.Add(-time.Hour), now.Add(24*time.Hour))
	zoneRow := func(chain string, names ...string) {
		f.env.Exec(t, `UPDATE ctrlz.certificates SET state = 'retired' WHERE kind = 'zone_ca'`)
		f.env.Exec(t, `INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, names, source)
		VALUES ('zone_ca', $1, $2, $3, 'active', $4::text[], 'issued')`, chain, ca.cert.NotBefore, ca.cert.NotAfter, names)
	}
	zoneRow(ca.pem(), linkZone, prev)
	for _, c := range []struct {
		c  *client
		id string
	}{{a, aid}, {b, bid}} {
		for _, g := range []string{"linux-dot", "linux-doh"} {
			if _, got := linuxCode(t, c.c, c.id, g); got.CAPEM != ca.pem() || got.PrevZone != prev {
				t.Errorf("%s: the code does not carry the zone CA and the previous zone (prev %q)", g, got.PrevZone)
			}
		}
	}

	// Neither value reaches the API's view or the share page, which has no session.
	view := a.get("/endpoints/"+aid+"/resolvers").want(200, "")
	shared := r.open(valueOf(t, r.share(map[string]any{}).URL)).want(200, "")
	for name, body := range map[string]string{"resolvers view": string(view.Body), "share view": string(shared.Body)} {
		for _, hidden := range []string{"CERTIFICATE", prev, "ca_pem", "prev_zone"} {
			if strings.Contains(body, hidden) {
				t.Errorf("the %s holds %q", name, hidden)
			}
		}
	}

	// A CA of another zone (the hub has not reissued yet) is no root the script could use, and a row that is no certificate takes no page down.
	zoneRow(ca.pem(), prev)
	if _, got := linuxCode(t, a, aid, "linux-dot"); got.CAPEM != "" || got.PrevZone != "" {
		t.Errorf("a CA that does not name the zone is in the code")
	}
	zoneRow("x", linkZone)
	a.get("/endpoints/"+aid+"/resolvers").want(200, "")
	if _, got := linuxCode(t, a, aid, "linux-dot"); got.CAPEM != "" {
		t.Errorf("a broken CA row is in the code")
	}

	// The token and the codes that hold it are in no log line and no audit or job row.
	secrets := []string{aToken, bToken, aText, bText}
	authtest.AssertTextClean(t, "the process log", f.logs.String(), secrets...)
	f.env.AssertSinksClean(t, secrets...)
	f.env.AssertServerLogClean(t, secrets...)
}
