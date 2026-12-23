package adminapi

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// The tests of the resolver document and the bind addresses (p4b-proxy 8, 9.1, 13.1, package B10). Like the node routes' they run against
// Postgres through the real handler, the real grants and the real triggers.

type resolverUpstreamView struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	Address         string `json:"address"`
	BootstrapIP     string `json:"bootstrap_ip"`
	TLSName         string `json:"tls_name"`
	TimeoutMs       int    `json:"timeout_ms"`
	HealthIntervalS int    `json:"health_interval_s"`
	Trusted         bool   `json:"trusted"`
	ViaLocationID   string `json:"via_location_id"`
	ViaLocation     *struct {
		ID          string `json:"id"`
		CountryCode string `json:"country_code"`
	} `json:"via_location"`
	Health *struct {
		Healthy   bool `json:"healthy"`
		LatencyMs int  `json:"latency_ms"`
	} `json:"health"`
}

type resolverGroupView struct {
	Name      string                 `json:"name"`
	Upstreams []resolverUpstreamView `json:"upstreams"`
}

type resolverDoc struct {
	Mode   string              `json:"mode"`
	Groups []resolverGroupView `json:"groups"`
	Rules  []struct {
		MatchType    string `json:"match_type"`
		MatchValue   string `json:"match_value"`
		Group        string `json:"group"`
		FinalDefault bool   `json:"final_default"`
	} `json:"rules"`
	AvailableLocations []struct {
		ID string `json:"id"`
	} `json:"available_locations"`
	LocalUnbound *struct {
		Healthy bool `json:"healthy"`
	} `json:"local_unbound"`
	ReportedAt string `json:"reported_at"`
}

// resolverBody is a document of two groups and four rules that the checks accept.
func resolverBody() map[string]any {
	return map[string]any{
		"mode": "hybrid",
		"groups": []any{
			map[string]any{"name": "main", "upstreams": []any{
				map[string]any{"kind": "doh", "address": "dns.example.net/dns-query", "bootstrap_ip": "203.0.113.7", "trusted": true},
				map[string]any{"kind": "udp", "address": "198.51.100.9:53"},
			}},
			map[string]any{"name": "ir", "upstreams": []any{
				map[string]any{"kind": "dot", "address": "dot.example.net", "bootstrap_ip": "2001:db8::53", "timeout_ms": 1500},
			}},
		},
		"rules": []any{
			map[string]any{"match_type": "suffix", "match_value": "example.org", "group": "main"},
			map[string]any{"match_type": "geosite", "match_value": "geosite:ir", "group": "ir"},
			map[string]any{"match_type": "qtype", "match_value": "AAAA", "group": "main"},
			map[string]any{"group": "main", "final_default": true},
		},
	}
}

// group finds a group by name. The store answers the groups by name and the document keeps no order of them (8.1), so a test never reads
// one by its place in the request.
func (d resolverDoc) group(t *testing.T, name string) resolverGroupView {
	t.Helper()
	for _, g := range d.Groups {
		if g.Name == name {
			return g
		}
	}
	t.Fatalf("no group %q in %+v", name, d.Groups)
	return resolverGroupView{}
}

func resolverPath(node string) string { return fmt.Sprintf("/nodes/%s/resolver", node) }

// TestResolverRoundTrip covers GET and PUT /nodes/{id}/resolver: what a save stores, answers and audits, that a row sent with its id keeps
// it (so the node's health history of it stays), and that what the node reported shows beside the row.
func TestResolverRoundTrip(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	var empty resolverDoc
	b.get(fmt.Sprintf("/nodes/%s/resolver", seedNode1)).want(200, "").json(&empty)
	if empty.Mode != "recursive" || len(empty.Groups) != 0 || len(empty.Rules) != 0 {
		t.Fatalf("a new node's document: %+v", empty)
	}

	var v resolverDoc
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), resolverBody()).want(200, "").json(&v)
	if v.Mode != "hybrid" || len(v.Groups) != 2 || len(v.group(t, "main").Upstreams) != 2 || len(v.Rules) != 4 {
		t.Fatalf("saved %+v", v)
	}
	first := v.group(t, "main").Upstreams[0]
	if first.Kind != "doh" || first.Address != "dns.example.net/dns-query" || first.BootstrapIP != "203.0.113.7" || !first.Trusted || first.TimeoutMs != 2000 || first.HealthIntervalS != 30 {
		t.Fatalf("first upstream %+v", first)
	}
	// A udp address is stored as netip prints it, and a numeric DoH host would give the bootstrap by itself.
	if got := v.group(t, "main").Upstreams[1]; got.Kind != "udp" || got.Address != "198.51.100.9:53" || got.BootstrapIP != "" {
		t.Fatalf("udp upstream %+v", got)
	}
	last := v.Rules[3]
	if !last.FinalDefault || last.MatchType != "" || last.MatchValue != "" || last.Group != "main" {
		t.Fatalf("final rule %+v", last)
	}
	var mode string
	r.env.Scan(t, `SELECT resolve_mode FROM ctrlz.nodes WHERE id = $1`, []any{seedNode1}, &mode)
	if mode != "hybrid" || r.count(t, `SELECT count(*) FROM ctrlz.node_upstreams WHERE node_id = $1`, seedNode1) != 3 || r.count(t, `SELECT count(*) FROM ctrlz.node_resolver_rules WHERE node_id = $1`, seedNode1) != 4 {
		t.Fatalf("stored mode %q", mode)
	}
	if r.auditCount(t, "node.resolver_update") != 1 {
		t.Fatal("no audit row of the save")
	}
	// The audit row holds counts and the mode: no address, name or match value.
	var params string
	r.env.Scan(t, `SELECT params::text FROM ctrlz.audit_log WHERE action = 'node.resolver_update'`, nil, &params)
	for _, leak := range []string{"example", "203.0.113", "198.51.100", "2001:db8"} {
		if strings.Contains(params, leak) {
			t.Fatalf("the audit row holds %q: %s", leak, params)
		}
	}

	// The health the node reported (version_info.upstreams, by the id without dashes) shows beside the row.
	hexID := strings.ReplaceAll(first.ID, "-", "")
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = jsonb_build_object('upstreams', jsonb_build_array(
  jsonb_build_object('id', $2::text, 'healthy', true, 'latency_ms', 17),
  jsonb_build_object('id', repeat('f', 32), 'healthy', false, 'latency_ms', 0))), last_heartbeat_at = now() WHERE id = $1`, seedNode1, hexID)
	var read resolverDoc
	b.get(fmt.Sprintf("/nodes/%s/resolver", seedNode1)).want(200, "").json(&read)
	if h := read.group(t, "main").Upstreams[0].Health; h == nil || !h.Healthy || h.LatencyMs != 17 {
		t.Fatalf("health of the first upstream: %+v", h)
	}
	if read.group(t, "main").Upstreams[1].Health != nil {
		t.Fatal("a row the node did not report has a health")
	}
	if read.LocalUnbound == nil || read.LocalUnbound.Healthy || read.ReportedAt == "" {
		t.Fatalf("local unbound %+v reported_at %q", read.LocalUnbound, read.ReportedAt)
	}

	// A save that names the stored ids keeps them, in the new order; a row with no id is new and one that is left out is gone.
	body := resolverBody()
	groups := body["groups"].([]any)
	main := groups[0].(map[string]any)["upstreams"].([]any)
	udp := main[1].(map[string]any)
	udp["id"] = read.group(t, "main").Upstreams[1].ID
	dohRow := main[0].(map[string]any)
	dohRow["id"] = first.ID
	groups[0].(map[string]any)["upstreams"] = []any{udp, dohRow} // swapped
	groups[1].(map[string]any)["upstreams"] = []any{map[string]any{"kind": "dot", "address": "dot2.example.net", "bootstrap_ip": "2001:db8::54"}}
	var again resolverDoc
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), body).want(200, "").json(&again)
	if again.group(t, "main").Upstreams[0].ID != read.group(t, "main").Upstreams[1].ID || again.group(t, "main").Upstreams[1].ID != first.ID {
		t.Fatalf("the ids did not follow the rows: %+v", again.group(t, "main"))
	}
	if again.group(t, "ir").Upstreams[0].ID == read.group(t, "ir").Upstreams[0].ID {
		t.Fatal("a new row kept the id of a row that was left out")
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.node_upstreams WHERE node_id = $1`, seedNode1) != 3 {
		t.Fatal("the rows left out were not deleted")
	}
	if r.auditCount(t, "node.resolver_update") != 2 {
		t.Fatal("the second save is not audited")
	}

	// An upstream-mode document with the groups removed is refused; recursive mode with none is the empty document.
	var cleared resolverDoc
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), map[string]any{"mode": "recursive", "groups": []any{}, "rules": []any{}}).want(200, "").json(&cleared)
	if cleared.Mode != "recursive" || len(cleared.Groups) != 0 || r.count(t, `SELECT count(*) FROM ctrlz.node_upstreams WHERE node_id = $1`, seedNode1) != 0 {
		t.Fatalf("cleared %+v", cleared)
	}
	r.assertQuiet(t)
}

// TestResolverRefusals covers the codes of PUT /nodes/{id}/resolver, each with nothing written.
func TestResolverRefusals(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	b.get(fmt.Sprintf("/nodes/%s/resolver", uuid.NewString())).want(404, "not_found")
	b.put(fmt.Sprintf("/nodes/%s/resolver", uuid.NewString()), resolverBody()).want(404, "not_found")

	untouched := func(t *testing.T) {
		t.Helper()
		if r.count(t, `SELECT count(*) FROM ctrlz.node_upstreams`) != 0 || r.count(t, `SELECT count(*) FROM ctrlz.node_resolver_rules`) != 0 || r.auditCount(t, "node.resolver_update") != 0 {
			t.Fatal("a refused save wrote something")
		}
	}
	edit := func(f func(d map[string]any)) map[string]any {
		d := resolverBody()
		f(d)
		return d
	}
	firstUp := func(d map[string]any) map[string]any {
		return d["groups"].([]any)[0].(map[string]any)["upstreams"].([]any)[0].(map[string]any)
	}
	field := func(res *aresp, name string) {
		t.Helper()
		if !strings.Contains(string(res.Body), name) {
			t.Fatalf("the answer does not name %q: %s", name, res.Body)
		}
	}

	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), edit(func(d map[string]any) { d["rules"].([]any)[0].(map[string]any)["group"] = "nope" })).want(422, "resolver_invalid"), "rules/0/group")
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), edit(func(d map[string]any) {
		d["rules"].([]any)[1].(map[string]any)["match_value"] = "geosite:no-such-service"
	})).want(422, "resolver_invalid"), "rules/1/match_value")
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), edit(func(d map[string]any) { firstUp(d)["address"] = "dns.example.net:0" })).want(422, "resolver_invalid"), "groups/0/upstreams/0/address")
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), edit(func(d map[string]any) { d["mode"] = "upstream"; d["groups"] = []any{}; d["rules"] = []any{} })).want(422, "resolver_invalid"), "groups")
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), edit(func(d map[string]any) { firstUp(d)["id"] = uuid.NewString() })).want(422, "resolver_invalid"), "groups/0/upstreams/0/id")
	// The bounds of D31: 17 upstreams, 129 rules.
	// The schema bounds one group at 16 upstreams, the groups at 8 and the rules at 128; the total of 16 is the check's, so it is asked across two groups.
	many := edit(func(d map[string]any) {
		var a, c []any
		for i := 0; i < 9; i++ {
			a = append(a, map[string]any{"kind": "udp", "address": fmt.Sprintf("198.51.100.%d:53", i+10)})
		}
		for i := 0; i < 8; i++ {
			c = append(c, map[string]any{"kind": "udp", "address": fmt.Sprintf("198.51.100.%d:53", i+30)})
		}
		d["groups"] = []any{map[string]any{"name": "main", "upstreams": a}, map[string]any{"name": "ir", "upstreams": c}}
		d["rules"] = []any{}
	})
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), many).want(422, "resolver_invalid"), "groups/1/upstreams")
	untouched(t)

	// A geosite tag of the catalog is taken.
	var slug string
	r.env.Scan(t, `SELECT slug FROM ctrlz.catalog_service ORDER BY slug LIMIT 1`, nil, &slug)
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), edit(func(d map[string]any) {
		d["rules"].([]any)[1].(map[string]any)["match_value"] = "geosite:" + slug
	})).want(200, "")
	r.env.Exec(t, `DELETE FROM ctrlz.node_upstreams`)
	r.env.Exec(t, `DELETE FROM ctrlz.node_resolver_rules`)

	// The loop rule: an upstream may not be an address of a node (SC 5.2a). The seeded node answers on 93.184.216.1.
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode2), edit(func(d map[string]any) { firstUp(d)["bootstrap_ip"] = "93.184.216.1" })).want(409, "upstream_loop"), "groups/0/upstreams/0/bootstrap_ip")
	// A numeric host is its own bootstrap, so there the loop is the address the admin typed.
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode2), edit(func(d map[string]any) {
		firstUp(d)["address"] = "93.184.216.1/dns-query"
		// The node-side rule judges first: a bootstrap that differs from a numeric host is 422, so the loop check is reached only without it.
		delete(firstUp(d), "bootstrap_ip")
	})).want(409, "upstream_loop"), "groups/0/upstreams/0/address")
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode2), edit(func(d map[string]any) {
		d["groups"].([]any)[0].(map[string]any)["upstreams"].([]any)[1].(map[string]any)["address"] = "93.184.216.2:5353"
	})).want(409, "upstream_loop"), "groups/0/upstreams/1/address")
	// The bind address of a node counts too.
	r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "resolver-loop")
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode2), edit(func(d map[string]any) { firstUp(d)["bootstrap_ip"] = "10.0.0.9" })).want(409, "upstream_loop")

	// A location: only for DoH, and only one the node has available.
	loc := r.xrayCreate(t, b, seedNode1, "via-de").Location.ID
	// A location is available exactly while an enabled config exists (the trigger of migration 0105 keeps location_availability), so a new
	// enabled config makes it available at once. "Not available yet" is therefore a config that is switched off.
	r.env.Exec(t, `UPDATE ctrlz.node_location_configs SET enabled = false WHERE node_id = $1`, seedNode1)
	dot := edit(func(d map[string]any) {
		d["groups"].([]any)[1].(map[string]any)["upstreams"].([]any)[0].(map[string]any)["via_location_id"] = loc
	})
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), dot).want(422, "via_location_kind"), "groups/1/upstreams/0/via_location_id")
	udp := edit(func(d map[string]any) {
		d["groups"].([]any)[0].(map[string]any)["upstreams"].([]any)[1].(map[string]any)["via_location_id"] = loc
	})
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), udp).want(422, "via_location_kind")
	viaDoH := edit(func(d map[string]any) { firstUp(d)["via_location_id"] = loc })
	// The config exists but the worker has not made the location available yet: refused. A location that does not exist is refused alike.
	field(b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), viaDoH).want(409, "via_location_unavailable"), "groups/0/upstreams/0/via_location_id")
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), edit(func(d map[string]any) { firstUp(d)["via_location_id"] = uuid.NewString() })).want(409, "via_location_unavailable")
	r.env.Exec(t, `UPDATE ctrlz.node_location_configs SET enabled = true WHERE node_id = $1 AND location_id = $2`, seedNode1, loc)
	var v resolverDoc
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), viaDoH).want(200, "").json(&v)
	if got := v.group(t, "main").Upstreams[0]; got.ViaLocationID != loc || got.ViaLocation == nil || got.ViaLocation.CountryCode != "DE" {
		t.Fatalf("the location of the upstream: %+v", got)
	}
	if len(v.AvailableLocations) != 1 || v.AvailableLocations[0].ID != loc {
		t.Fatalf("available locations %+v", v.AvailableLocations)
	}
	// The same location is not available on the other node.
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode2), viaDoH).want(409, "via_location_unavailable")

	// A revoked node takes no change.
	// Slot 3 holds resolver-loop above and slot is unique, so the revoked node takes the free slot 4.
	revoked := r.addNode(t, 4, "revoked", "93.184.230.4", "93.184.230.104", "resolver-revoked")
	b.put(fmt.Sprintf("/nodes/%s/resolver", revoked), resolverBody()).want(409, "node_state")
	r.assertQuiet(t)
}

// TestResolverNodesAreIsolated is the two-node case of the document: a save on one node touches no row of the other, and an upstream id of
// one node is no handle on the other's row.
func TestResolverNodesAreIsolated(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	var a, c resolverDoc
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), resolverBody()).want(200, "").json(&a)
	other := resolverBody()
	other["groups"].([]any)[0].(map[string]any)["upstreams"] = []any{map[string]any{"kind": "udp", "address": "198.51.100.77:53"}}
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode2), other).want(200, "").json(&c)
	if r.count(t, `SELECT count(*) FROM ctrlz.node_upstreams WHERE node_id = $1`, seedNode1) != 3 {
		t.Fatal("the save on the second node changed the first")
	}
	// The second node names the first one's row by its id: it is refused, and the row stays where it was.
	steal := resolverBody()
	steal["groups"].([]any)[0].(map[string]any)["upstreams"].([]any)[0].(map[string]any)["id"] = a.group(t, "main").Upstreams[0].ID
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode2), steal).want(422, "resolver_invalid")
	if r.count(t, `SELECT count(*) FROM ctrlz.node_upstreams WHERE node_id = $1 AND id = $2`, seedNode1, a.group(t, "main").Upstreams[0].ID) != 1 {
		t.Fatal("the first node's row is gone")
	}
	var again resolverDoc
	b.get(fmt.Sprintf("/nodes/%s/resolver", seedNode2)).want(200, "").json(&again)
	if m := again.group(t, "main"); len(m.Upstreams) != 1 || m.Upstreams[0].Address != "198.51.100.77:53" {
		t.Fatalf("the second node's document: %+v", m)
	}
}

type bindView struct {
	DNSBind    string `json:"dns_bind_ip"`
	ProxyBind  string `json:"proxy_bind_ip"`
	DNSAdv     string `json:"dns_advertised_ip"`
	ProxyAdv   string `json:"proxy_advertised_ip"`
	BindError  string `json:"bind_error"`
	RoleHeld   bool   `json:"role_held"`
	PairPeerID string `json:"pair_peer_id"`
}

// TestBindAddresses covers PUT /nodes/{id}/bind-addresses (9.1): the bind addresses change and the advertised ones do not, a repeat changes
// nothing, and bind_error shows what the node reported.
func TestBindAddresses(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	id := r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "bind-me")
	path := fmt.Sprintf("/nodes/%s/bind-addresses", id)
	var before bindView
	b.get("/nodes/"+id).want(200, "").json(&before)
	if before.DNSBind != "10.0.0.9" || before.ProxyBind != "10.0.0.10" {
		t.Fatalf("seed %+v", before)
	}

	var v bindView
	b.put(path, map[string]any{"dns_bind_ip": "10.0.0.19", "proxy_bind_ip": "10.0.0.20"}).want(200, "").json(&v)
	if v.DNSBind != "10.0.0.19" || v.ProxyBind != "10.0.0.20" || v.DNSAdv != before.DNSAdv || v.ProxyAdv != before.ProxyAdv {
		t.Fatalf("after %+v", v)
	}
	if r.auditCount(t, "node.bind_change") != 1 {
		t.Fatal("no audit row of the change")
	}
	var params string
	r.env.Scan(t, `SELECT params::text FROM ctrlz.audit_log WHERE action = 'node.bind_change'`, nil, &params)
	if strings.Contains(params, "10.0.0") || !strings.Contains(params, `"dns_changed": true`) && !strings.Contains(params, `"dns_changed":true`) {
		t.Fatalf("the audit row: %s", params)
	}
	// Nothing was given up and no pair job was queued: the advertised addresses are the ones the pair and the clients know.
	if r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'pair_change'`) != 0 {
		t.Fatal("a bind change queued a pair job")
	}
	// A repeat changes nothing and writes no audit row.
	b.put(path, map[string]any{"dns_bind_ip": "10.0.0.19", "proxy_bind_ip": "10.0.0.20"}).want(200, "")
	if r.auditCount(t, "node.bind_change") != 1 {
		t.Fatal("a repeat was audited")
	}

	// What the node reported shows on the node: the hub writes version_info.bind_error.
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = jsonb_build_object('bind_error', 'dns_not_local') WHERE id = $1`, id)
	b.get("/nodes/"+id).want(200, "").json(&v)
	if v.BindError != "dns_not_local" {
		t.Fatalf("bind_error %q", v.BindError)
	}
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = jsonb_build_object('bind_error', 'none') WHERE id = $1`, id)
	b.get("/nodes/"+id).want(200, "").json(&v)
	if v.BindError != "" {
		t.Fatalf("bind_error %q after none", v.BindError)
	}

	// Refusals.
	b.put(fmt.Sprintf("/nodes/%s/bind-addresses", uuid.NewString()), map[string]any{"dns_bind_ip": "10.0.0.19", "proxy_bind_ip": "10.0.0.20"}).want(404, "not_found")
	for _, bad := range []map[string]any{
		{"dns_bind_ip": "0.0.0.0", "proxy_bind_ip": "10.0.0.20"},
		{"dns_bind_ip": "127.0.0.1", "proxy_bind_ip": "10.0.0.20"},
		{"dns_bind_ip": "10.0.0.19", "proxy_bind_ip": "::ffff:10.0.0.20"},
		{"dns_bind_ip": "10.0.0.19", "proxy_bind_ip": "224.0.0.1"},
		// One address for both roles, and an exact swap of the two roles: a live node applies neither.
		{"dns_bind_ip": "10.0.0.19", "proxy_bind_ip": "10.0.0.19"},
		{"dns_bind_ip": "10.0.0.20", "proxy_bind_ip": "10.0.0.19"},
	} {
		b.put(path, bad).want(422, "address_refused")
	}
	// An address an upstream names is no bind address of a node (SC 5.2a, Loops).
	var res resolverDoc
	other := resolverBody()
	other["groups"].([]any)[0].(map[string]any)["upstreams"] = []any{map[string]any{"kind": "udp", "address": "10.0.0.77:53"}}
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), other).want(200, "").json(&res)
	b.put(path, map[string]any{"dns_bind_ip": "10.0.0.77", "proxy_bind_ip": "10.0.0.20"}).want(409, "upstream_loop")
	var still bindView
	b.get("/nodes/"+id).want(200, "").json(&still)
	if still.DNSBind != "10.0.0.19" {
		t.Fatalf("a refused change moved the address: %+v", still)
	}
	revoked := r.addNode(t, 4, "revoked", "93.184.230.4", "93.184.230.104", "bind-revoked")
	b.put(fmt.Sprintf("/nodes/%s/bind-addresses", revoked), map[string]any{"dns_bind_ip": "10.0.0.19", "proxy_bind_ip": "10.0.0.20"}).want(409, "node_state")
	r.assertQuiet(t)
}
