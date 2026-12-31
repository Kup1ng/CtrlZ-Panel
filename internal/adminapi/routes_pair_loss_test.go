package adminapi

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// p4b-proxy 13.1, finding T404-loc-1: a change of the global pair that takes a location from it is refused, and changes nothing,
// until the admin has named every location it takes. The counts behind the question cross tenants and show none of them.

type pairImpact struct {
	Locations []struct {
		ID   string `json:"id"`
		City string `json:"city"`
	} `json:"locations"`
	Profiles int `json:"profiles"`
	Accounts int `json:"accounts"`
}

func impactPath(primary, fallback string) string {
	return "/settings/global-pair/impact?primary_node_id=" + primary + "&fallback_node_id=" + fallback
}

// Mutations caught: a pair route that does not judge the loss (200 where 409 is wanted); a judge that accepts any confirmation
// (the partial lists and the location that came between the page and the write); a count that forgets Auto targets when nothing
// stays shared, or counts them while something does; a count of rows and not of profiles; a judge of pairs that are not global;
// a tenant's id or rule in the answer.
func TestAPairChangeThatTakesLocationsAsksFirst(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	n3 := r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "loss-3")
	n4 := r.addNode(t, 4, "active", "93.184.230.4", "93.184.230.104", "loss-4")
	exit := func(node, tag, country, city string) string {
		t.Helper()
		var l xrayList
		xrayCreateReq(b, node, map[string]any{"configs": []any{xrayInput(tag, country, city)}}).want(201, "").json(&l)
		return l.Items[0].Location.ID
	}
	// The global pair (nodes 1 and 2) shares Frankfurt and Paris; node 3 has Paris only and node 4 nothing.
	frankfurt := exit(seedNode1, "de-1", "DE", "Frankfurt")
	exit(seedNode2, "de-2", "DE", "Frankfurt")
	paris := exit(seedNode1, "fr-1", "FR", "Paris")
	exit(seedNode2, "fr-2", "FR", "Paris")
	exit(n3, "fr-3", "FR", "Paris")
	// The seed gives the first profile of each of the two tenants a Default Rule to Frankfurt. The second profile of A follows Auto,
	// which names no location; a second rule of A's first profile must not count it twice.
	rule := `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action, target_kind, target_location_id)
VALUES ($1, $2, $3, 'domain', 'redirect', $4, $5)`
	r.env.Exec(t, rule, r.env.A.Tenant, r.env.A.Profile2, "auto.example.com", "auto", nil)
	r.env.Exec(t, rule, r.env.A.Tenant, r.env.A.Profile, "twice.example.com", "location", frankfurt)

	noTenant := func(body []byte) {
		t.Helper()
		for _, secret := range []string{r.env.A.Tenant.String(), r.env.B.Tenant.String(), r.env.A.Profile.String(), r.env.B.Profile.String(), "twice.example.com"} {
			if strings.Contains(string(body), secret) {
				t.Fatalf("the answer shows %q of a tenant", secret)
			}
		}
	}
	impact := func(p, f string, locations []string, profiles, accounts int) {
		t.Helper()
		res := b.get(impactPath(p, f)).want(200, "")
		noTenant(res.Body)
		var im pairImpact
		res.json(&im)
		var got []string
		for _, l := range im.Locations {
			got = append(got, l.ID)
		}
		slices.Sort(got)
		slices.Sort(locations)
		if !slices.Equal(got, locations) || im.Profiles != profiles || im.Accounts != accounts {
			t.Fatalf("impact of %s and %s: %v, %d profiles, %d accounts; want %v, %d, %d", p, f, got, im.Profiles, im.Accounts, locations, profiles, accounts)
		}
	}
	impact(seedNode1, n3, []string{frankfurt}, 2, 2)
	// Nothing stays shared, so A's Auto profile loses its location too.
	impact(n3, n4, []string{frankfurt, paris}, 3, 2)
	impact(seedNode2, seedNode1, nil, 0, 0)
	// The path is written out: internal/lint reads it to see that the documented refusal is driven.
	b.get("/settings/global-pair/impact?primary_node_id="+seedNode1+"&fallback_node_id="+seedNode1).want(422, "validation_failed")
	b.get(impactPath(seedNode1, uuid.NewString())).want(422, "validation_failed")

	globalPair := func() string {
		t.Helper()
		var id string
		r.env.Scan(t, `SELECT global_pair_id::text FROM ctrlz.public_settings`, nil, &id)
		return id
	}
	members := func(pair string) (p, f string) {
		t.Helper()
		r.env.Scan(t, `SELECT primary_node_id::text, fallback_node_id::text FROM ctrlz.node_pairs WHERE id = $1`, []any{pair}, &p, &f)
		return p, f
	}
	_, jobs := r.locJobs(t)
	untouched := func(step string) {
		t.Helper()
		p, f := members(seedPair)
		if globalPair() != seedPair || p != seedNode1 || f != seedNode2 {
			t.Fatalf("%s: a refused change left global %s with %s and %s", step, globalPair(), p, f)
		}
		if n := r.count(t, `SELECT count(*) FROM ctrlz.node_pairs`); n != 1 {
			t.Fatalf("%s: a refused change left %d pairs", step, n)
		}
		if _, all := r.locJobs(t); all != jobs {
			t.Fatalf("%s: a refused change left %d locations_changed jobs, not %d", step, all, jobs)
		}
		if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action IN ('pair.create', 'pair.update', 'settings.global_pair')`); n != 0 {
			t.Fatalf("%s: a refused change left %d audit rows", step, n)
		}
	}

	// A new pair that is made global in the same change.
	b.post("/pairs", map[string]any{"primary_node_id": n3, "fallback_node_id": n4, "make_global": true}).want(409, "locations_lost")
	b.post("/pairs", map[string]any{"primary_node_id": n3, "fallback_node_id": n4, "make_global": true, "confirm_lost_locations": []string{paris}}).want(409, "locations_lost")
	untouched("create")

	// A new member of the global pair.
	change := func(confirm ...string) map[string]any {
		body := map[string]any{"primary_node_id": seedNode1, "fallback_node_id": n3}
		if confirm != nil {
			body["confirm_lost_locations"] = confirm
		}
		return body
	}
	b.put("/pairs/"+seedPair, change()).want(409, "locations_lost")
	b.put("/pairs/"+seedPair, change(uuid.NewString())).want(409, "locations_lost")
	untouched("update")

	// A location that the pair came to share after the page asked is not covered by what the admin agreed to.
	london := exit(seedNode1, "gb-1", "GB", "London")
	exit(seedNode2, "gb-2", "GB", "London")
	_, jobs = r.locJobs(t)
	b.put("/pairs/"+seedPair, change(frankfurt)).want(409, "locations_lost")
	untouched("update after a new exit")

	var changed struct {
		LocationsLost bool `json:"locations_lost"`
	}
	b.put("/pairs/"+seedPair, change(frankfurt, london)).want(200, "").json(&changed)
	if p, f := members(seedPair); !changed.LocationsLost || p != seedNode1 || f != n3 {
		t.Fatalf("the confirmed change: locations_lost %v, pair %s and %s", changed.LocationsLost, p, f)
	}
	if _, all := r.locJobs(t); all != jobs+1 {
		t.Fatalf("the confirmed change queued %d locations_changed jobs, want 1", all-jobs)
	}
	// The audit row says that locations were taken and how many, so that the use of the confirmation can be shown afterwards.
	// Mutation caught: the count not written, or a constant.
	lostInAudit := func(action string, want int) {
		t.Helper()
		if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = $1 AND (params ->> 'locations_lost')::int = $2`, action, want); n != 1 {
			t.Errorf("%d audit rows of %s with locations_lost %d, want 1", n, action, want)
		}
	}
	lostInAudit("pair.update", 2)

	// A pair that is not global takes nothing from anyone: it is made, and changed, with no confirmation.
	var other struct {
		ID            string `json:"id"`
		LocationsLost *bool  `json:"locations_lost"`
	}
	b.post("/pairs", map[string]any{"primary_node_id": seedNode2, "fallback_node_id": n4, "make_global": false}).want(201, "").json(&other)
	if other.LocationsLost != nil {
		t.Fatal("a pair that is not global says it took locations")
	}
	b.put("/pairs/"+other.ID, map[string]any{"primary_node_id": n4, "fallback_node_id": seedNode2}).want(200, "")
	lostInAudit("pair.create", 0)
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'pair.update' AND (params ->> 'locations_lost')::int = 0`); n != 1 {
		t.Errorf("%d audit rows of a harmless pair.update with locations_lost 0, want 1", n)
	}

	// The switch of the global pair: nodes 4 and 2 share nothing, and Paris is what the global pair shares now.
	b.put("/settings/global-pair", map[string]any{"pair_id": other.ID}).want(409, "locations_lost")
	if globalPair() != seedPair {
		t.Fatalf("a refused switch moved the global pair to %s", globalPair())
	}
	changed.LocationsLost = false
	b.put("/settings/global-pair", map[string]any{"pair_id": other.ID, "confirm_lost_locations": []string{paris}}).want(200, "").json(&changed)
	if !changed.LocationsLost || globalPair() != other.ID {
		t.Fatalf("the confirmed switch: locations_lost %v, global %s", changed.LocationsLost, globalPair())
	}
	lostInAudit("settings.global_pair", 1)
}
