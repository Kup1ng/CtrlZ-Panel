package adminapi

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The tests of the location and Xray config routes (p4b-proxy 13.1, package B8). Like the node routes' they run against Postgres through the
// real handler, the real grants and the real triggers. The credential of every fixture exit is xrayExitID: no read, no audit row and no
// error body may hold it, and only :reveal returns it.

const xrayExitID = "5783a3e7" + "-e373-51cd-8642-" + "c83782b807c5"

// xrayFragment is a vless exit that the allow-list takes as it is, with the given extra text spliced into the outbound.
func xrayFragment(server, extra string) string {
	return `{"outbounds":[{"protocol":"vless","settings":{"address":"` + server + `","port":443,"id":"` + xrayExitID + `","encryption":"none"}` + extra + `}]}`
}

// xrayInput is one config of a create request.
func xrayInput(tag, country, city string) map[string]any {
	return map[string]any{
		"location": map[string]any{"country_code": country, "city": city}, "tag": tag, "priority": 0, "enabled": true,
		"note": "a test exit", "fragment": xrayFragment("203.0.113.7", ""),
	}
}

func xrayCreateBody(tag string) map[string]any {
	return map[string]any{"configs": []any{xrayInput(tag, "DE", "Frankfurt")}}
}

type xrayView struct {
	ID       string `json:"id"`
	NodeID   string `json:"node_id"`
	Tag      string `json:"tag"`
	Priority int    `json:"priority"`
	Enabled  bool   `json:"enabled"`
	Note     string `json:"note"`
	Location struct {
		ID          string `json:"id"`
		WireID      int    `json:"wire_id"`
		CountryCode string `json:"country_code"`
		City        string `json:"city"`
		Label       string `json:"label"`
	} `json:"location"`
	SchemaVersion   string   `json:"schema_version"`
	AcceptedUnknown []string `json:"accepted_unknown"`
	Summary         struct {
		Protocol string `json:"protocol"`
		Network  string `json:"network"`
		Security string `json:"security"`
		Server   string `json:"server"`
		Port     int    `json:"port"`
	} `json:"summary"`
	State struct {
		State     string `json:"state"`
		Error     string `json:"error"`
		Healthy   *bool  `json:"healthy"`
		LatencyMs *int   `json:"latency_ms"`
	} `json:"state"`
}

type xrayList struct {
	Items []xrayView `json:"items"`
}

// xrayCreate makes one config of Frankfurt on a node and returns it.
func (r *rig) xrayCreate(t *testing.T, b *browser, node, tag string) xrayView {
	t.Helper()
	var l xrayList
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", node), xrayCreateBody(tag)).want(201, "").json(&l)
	if len(l.Items) != 1 {
		t.Fatalf("created %d configs, want 1", len(l.Items))
	}
	return l.Items[0]
}

// The three requests below send one fixed path each; internal/lint errorcodes_test.go lists them in requestHelpers, so that an assertion
// chained on one of them counts for the operation of that path.
func xrayCreateReq(b *browser, node string, body any) *aresp {
	return b.post(fmt.Sprintf("/nodes/%s/xray-configs", node), body)
}

func xrayPutReq(b *browser, id string, body any) *aresp {
	return b.put(fmt.Sprintf("/xray-configs/%s", id), body)
}

func xrayCopyReq(b *browser, node string, body any) *aresp {
	return b.post(fmt.Sprintf("/nodes/%s/xray-configs:copy", node), body)
}

func (r *rig) xrayRows(t *testing.T, node string) int {
	t.Helper()
	return r.count(t, `SELECT count(*) FROM ctrlz.node_location_configs WHERE node_id = $1`, node)
}

// xrayDigest is the SHA-256 of a stored fragment as the node hashes it. No route returns it any more (B8 review round 1: an unkeyed digest of
// a credential-bearing text is a dictionary oracle), so a test that asks whether the fragment changed reads it from the row.
func (r *rig) xrayDigest(t *testing.T, id string) string {
	t.Helper()
	var d string
	r.env.Scan(t, `SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(fragment::text, 'UTF8')), 'hex') FROM ctrlz.node_location_configs WHERE id = $1`, []any{id}, &d)
	return d
}

// TestXrayConfigLifecycle covers create, list, reveal, update and delete of one config: what each answers, what is stored, and that the
// fragment leaves only through the reveal.
func TestXrayConfigLifecycle(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	revBefore := r.count(t, `SELECT xray_rev FROM ctrlz.nodes WHERE id = $1`, seedNode1)
	c := r.xrayCreate(t, b, seedNode1, "de-one")
	if c.Tag != "de-one" || !c.Enabled || c.Location.CountryCode != "DE" || c.Location.City != "Frankfurt" || c.Location.WireID < 1 {
		t.Fatalf("created %+v", c)
	}
	if c.Summary.Protocol != "vless" || c.Summary.Server != "203.0.113.7" || c.Summary.Port != 443 || c.State.State != "pending" || c.SchemaVersion == "" {
		t.Fatalf("summary or state of the new config: %+v", c)
	}
	if r.count(t, `SELECT xray_rev FROM ctrlz.nodes WHERE id = $1`, seedNode1) <= revBefore {
		t.Fatal("the counter the hub reads did not move")
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'locations_changed'`) != 1 {
		t.Fatal("no locations_changed job was queued with the new availability")
	}

	digest0 := r.xrayDigest(t, c.ID)

	// No read returns a fragment or its credential, nor a digest of it.
	list := b.get(fmt.Sprintf("/nodes/%s/xray-configs", seedNode1)).want(200, "")
	if strings.Contains(string(list.Body), xrayExitID) || strings.Contains(string(list.Body), `"fragment"`) || strings.Contains(string(list.Body), "sha256") {
		t.Fatalf("the list holds a fragment: %s", list.Body)
	}
	var l xrayList
	list.json(&l)
	if len(l.Items) != 1 || l.Items[0].ID != c.ID {
		t.Fatalf("list %+v", l)
	}

	// The reveal is the one door: it returns the fragment and writes an audit row of ids.
	var rev struct {
		Config   xrayView `json:"config"`
		Fragment string   `json:"fragment"`
	}
	b.post(fmt.Sprintf("/xray-configs/%s:reveal", c.ID), nil).want(200, "").json(&rev)
	if !strings.Contains(rev.Fragment, xrayExitID) || rev.Config.ID != c.ID {
		t.Fatalf("reveal: %+v", rev)
	}
	if r.auditCount(t, "xray_config.reveal") != 1 {
		t.Fatal("no audit row of the reveal")
	}
	b.post(fmt.Sprintf("/xray-configs/%s:reveal", uuid.NewString()), nil).want(404, "not_found")

	// Priority and the switch change without the fragment: the digest, the schema version and the accepted paths stay.
	var w struct {
		Config          xrayView `json:"config"`
		LocationRemoved bool     `json:"location_removed"`
	}
	b.put(fmt.Sprintf("/xray-configs/%s", c.ID), map[string]any{
		"location": map[string]any{"country_code": "DE", "city": "frankfurt"}, "tag": "de-one", "priority": 7, "enabled": false, "note": "off",
	}).want(200, "").json(&w)
	if w.Config.Priority != 7 || w.Config.Enabled || w.Config.Note != "off" || r.xrayDigest(t, c.ID) != digest0 || w.Config.Location.ID != c.Location.ID {
		t.Fatalf("after a change without the fragment: %+v", w.Config)
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.location_availability WHERE node_id = $1`, seedNode1) != 0 {
		t.Fatal("a disabled config still makes the location available")
	}
	// A new fragment changes the digest and is audited with it, and the credential is nowhere in the audit rows.
	b.put(fmt.Sprintf("/xray-configs/%s", c.ID), map[string]any{
		"location": map[string]any{"country_code": "DE", "city": "Frankfurt"}, "tag": "de-one", "priority": 7, "enabled": true,
		"fragment": xrayFragment("198.51.100.9", ""),
	}).want(200, "").json(&w)
	if r.xrayDigest(t, c.ID) == digest0 || w.Config.Summary.Server != "198.51.100.9" || !w.Config.Enabled {
		t.Fatalf("after a new fragment: %+v", w.Config)
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE params::text LIKE '%' || $1 || '%'`, "5783a3e7") != 0 {
		t.Fatal("an audit row holds the credential of an exit")
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action LIKE 'xray_config.%' AND params::text LIKE '%sha256%'`) != 0 {
		t.Fatal("an audit row of a config holds a digest of the fragment")
	}
	if r.auditCount(t, "xray_config.create") != 1 || r.auditCount(t, "xray_config.update") != 2 {
		t.Fatalf("audit rows: create %d, update %d", r.auditCount(t, "xray_config.create"), r.auditCount(t, "xray_config.update"))
	}

	// Another location by a label, and a move: the config leaves Frankfurt for it.
	b.put(fmt.Sprintf("/xray-configs/%s", c.ID), map[string]any{
		"location": map[string]any{"label": "Lab exit"}, "tag": "de-one", "priority": 0, "enabled": true,
	}).want(200, "").json(&w)
	if w.Config.Location.Label != "Lab exit" || w.Config.Location.CountryCode != "" || w.Config.Location.WireID == c.Location.WireID {
		t.Fatalf("after a move: %+v", w.Config.Location)
	}

	b.call("DELETE", fmt.Sprintf("/xray-configs/%s", c.ID), nil).want(204, "")
	if r.xrayRows(t, seedNode1) != 0 || r.auditCount(t, "xray_config.delete") != 1 {
		t.Fatal("the delete left the row or no audit row")
	}
	b.call("DELETE", fmt.Sprintf("/xray-configs/%s", c.ID), nil).want(404, "not_found")
	b.put(fmt.Sprintf("/xray-configs/%s", c.ID), map[string]any{"location": map[string]any{"label": "x"}, "tag": "x", "priority": 0, "enabled": true}).want(404, "not_found")
	b.get(fmt.Sprintf("/nodes/%s/xray-configs", uuid.NewString())).want(404, "not_found")
}

// TestXrayConfigRefusals covers every specific error of the create and update routes, and that a refusal writes nothing.
func TestXrayConfigRefusals(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	one := func(mut func(m map[string]any)) map[string]any {
		in := xrayInput("tag-a", "DE", "Berlin")
		mut(in)
		return map[string]any{"configs": []any{in}}
	}
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", uuid.NewString()), xrayCreateBody("t")).want(404, "not_found")

	// A fragment the allow-list never takes: freedom first.
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) { m["fragment"] = `{"outbounds":[{"protocol":"freedom"}]}` })).want(422, "xray_rejected")
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) { m["fragment"] = `not json` })).want(422, "xray_rejected")
	// An unknown key blocks until its exact path is accepted, and the accepted path is stored and audited.
	unknown := xrayFragment("203.0.113.7", `,"streamSettings":{"newThing":{"a":1}}`)
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) { m["fragment"] = unknown })).want(422, "xray_unknown_keys")
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) {
		m["fragment"] = unknown
		m["accept_unknown"] = []string{"outbounds[0].streamSettings.somethingElse"}
	})).want(422, "xray_unknown_keys")
	var l xrayList
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) {
		m["fragment"] = unknown
		m["accept_unknown"] = []string{"outbounds[0].streamSettings.newThing", "outbounds[0].streamSettings.notThere"}
	})).want(201, "").json(&l)
	if len(l.Items) != 1 || len(l.Items[0].AcceptedUnknown) != 1 || l.Items[0].AcceptedUnknown[0] != "outbounds[0].streamSettings.newThing" {
		t.Fatalf("the accepted paths that were used: %+v", l.Items)
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'xray_config.create' AND params::text LIKE '%newThing%'`) != 1 {
		t.Fatal("the accepted path is not in the audit row (D11)")
	}
	// A whole configuration with parts left out needs accept_left_out.
	whole := `{"log":{"loglevel":"warning"},"outbounds":[{"protocol":"vless","settings":{"address":"203.0.113.7","port":443,"id":"` + xrayExitID + `","encryption":"none"}},{"protocol":"freedom","tag":"direct"}]}`
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) { m["tag"] = "tag-b"; m["fragment"] = whole })).want(422, "xray_left_out")
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) { m["tag"] = "tag-b"; m["fragment"] = whole; m["accept_left_out"] = true })).want(201, "")
	// The tag is the node's: the same tag again, in one request or across two.
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) {})).want(409, "tag_taken")
	xrayCreateReq(b, seedNode1, map[string]any{"configs": []any{xrayInput("twin", "DE", "Bonn"), xrayInput("twin", "DE", "Bonn")}}).want(409, "tag_taken")
	// A location is a country with an optional city, or a label alone.
	for name, loc := range map[string]map[string]any{
		"both":            {"country_code": "DE", "label": "x"},
		"no such country": {"country_code": "ZZ"},
		"city alone":      {"city": "Berlin"},
		"empty":           {},
	} {
		xrayCreateReq(b, seedNode1, one(func(m map[string]any) { m["tag"] = "loc"; m["location"] = loc })).want(422, "location_invalid")
		_ = name
	}
	// A blank label is refused by the schema before the handler, as every blank identifier is.
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) { m["tag"] = "loc"; m["location"] = map[string]any{"label": "   "} })).want(400, "bad_request")
	// Nothing of the refused ones was written: the two accepted configs only, and the failed batch left no location behind.
	if n := r.xrayRows(t, seedNode1); n != 2 {
		t.Fatalf("%d configs, want the two that were accepted", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.locations WHERE city = 'Bonn'`); n != 0 {
		t.Fatalf("a refused batch made %d locations", n)
	}

	// A revoked node takes no config; a pending one does (the admin prepares it before the approval).
	revoked := r.addNode(t, 3, "revoked", "93.184.230.3", "93.184.230.103", "xray-revoked")
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", revoked), xrayCreateBody("t")).want(409, "node_state")
	pending := r.addNode(t, 4, "pending", "93.184.230.4", "93.184.230.104", "xray-pending")
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", pending), xrayCreateBody("t")).want(201, "")

	// A node on a release this build has no allow-list for cannot have its configs judged.
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{"xray_version":"v26.99.9"}' WHERE id = $1`, pending)
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", pending), xrayCreateBody("u")).want(422, "xray_rejected")
	// The release the node reports names the table: a known one is the table of the config.
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{"xray_version":"v26.11.9"}' WHERE id = $1`, pending)
	var m xrayList
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", pending), xrayCreateBody("u")).want(201, "").json(&m)
	if m.Items[0].SchemaVersion != "v26.11.9" {
		t.Fatalf("schema_version %q", m.Items[0].SchemaVersion)
	}

	// Update: the tag of another config, a new location that is no key, an unknown key and a whole configuration.
	xrayCreateReq(b, seedNode1, one(func(m map[string]any) { m["tag"] = "tag-c"; m["priority"] = 3 })).want(201, "")
	id := l.Items[0].ID
	body := func(mut func(m map[string]any)) map[string]any {
		m := map[string]any{"location": map[string]any{"country_code": "DE", "city": "Berlin"}, "tag": "tag-a", "priority": 0, "enabled": true}
		mut(m)
		return m
	}
	xrayPutReq(b, id, body(func(m map[string]any) { m["tag"] = "tag-c" })).want(409, "tag_taken")
	xrayPutReq(b, id, body(func(m map[string]any) { m["location"] = map[string]any{"country_code": "ZZ"} })).want(422, "location_invalid")
	xrayPutReq(b, id, body(func(m map[string]any) { m["fragment"] = `{"outbounds":[{"protocol":"freedom"}]}` })).want(422, "xray_rejected")
	xrayPutReq(b, id, body(func(m map[string]any) { m["fragment"] = unknown })).want(422, "xray_unknown_keys")
	xrayPutReq(b, id, body(func(m map[string]any) { m["fragment"] = whole })).want(422, "xray_left_out")
	xrayPutReq(b, id, body(func(m map[string]any) { m["fragment"] = whole; m["accept_left_out"] = true })).want(200, "")
}

// TestXrayConfigLimit: 64 configs a node, all or none.
func TestXrayConfigLimit(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	batch := func(from, n int) map[string]any {
		var in []any
		for i := from; i < from+n; i++ {
			in = append(in, xrayInput(fmt.Sprintf("t-%d", i), "NL", "Amsterdam"))
		}
		return map[string]any{"configs": in}
	}
	xrayCreateReq(b, seedNode2, batch(0, 64)).want(201, "")
	xrayCreateReq(b, seedNode2, batch(64, 1)).want(409, "xray_config_limit")
	if n := r.xrayRows(t, seedNode2); n != 64 {
		t.Fatalf("%d configs, want 64", n)
	}
	// All or none: a batch that is over the limit as a whole writes none of its configs, on a node that has room for some.
	b.call("DELETE", fmt.Sprintf("/xray-configs/%s", r.firstConfig(t, seedNode2)), nil).want(204, "")
	xrayCreateReq(b, seedNode2, batch(100, 2)).want(409, "xray_config_limit")
	if n := r.xrayRows(t, seedNode2); n != 63 {
		t.Fatalf("%d configs after a refused batch, want 63", n)
	}
}

func (r *rig) firstConfig(t *testing.T, node string) string {
	t.Helper()
	var id string
	r.env.Scan(t, `SELECT id::text FROM ctrlz.node_location_configs WHERE node_id = $1 ORDER BY id LIMIT 1`, []any{node}, &id)
	return id
}

// TestXrayRoutesNeedAFreshAdmin: every mutation asks for a code of the last two hours, the reveal and the parse among them because they
// hand a fragment out, and the reads do not.
func TestXrayRoutesNeedAFreshAdmin(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	c := r.xrayCreate(t, b, seedNode1, "fresh")
	r.env.Exec(t, `UPDATE ctrlz.admin_sessions SET totp_verified_at = now() - interval '3 hours'`)
	one := map[string]any{"location": map[string]any{"label": "x"}, "tag": "x", "priority": 0, "enabled": true}
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", seedNode1), xrayCreateBody("n")).want(403, "totp_fresh_required")
	b.post(fmt.Sprintf("/nodes/%s/xray-configs:copy", seedNode1), map[string]any{"to_node_id": seedNode2, "ids": []string{c.ID}}).want(403, "totp_fresh_required")
	b.post(fmt.Sprintf("/nodes/%s/xray:fetch", seedNode1), map[string]any{"version": "v26.11.9"}).want(403, "totp_fresh_required")
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": "vless://x"}).want(403, "totp_fresh_required")
	b.put(fmt.Sprintf("/xray-configs/%s", c.ID), one).want(403, "totp_fresh_required")
	b.call("DELETE", fmt.Sprintf("/xray-configs/%s", c.ID), nil).want(403, "totp_fresh_required")
	// D88 (p1-auth 3.5a): this route asks for a token made for it and never reads the window.
	b.noStepUp = true
	b.post(fmt.Sprintf("/xray-configs/%s:reveal", c.ID), nil).want(403, "step_up_required")
	b.noStepUp = false
	b.put("/settings/proxy", map[string]any{"grant_width": "exact", "probe_urls": []string{"http://example.org/ok"}}).want(403, "totp_fresh_required")
	b.get("/locations").want(200, "")
	b.get("/xray/releases").want(200, "")
	b.get("/settings/proxy").want(200, "")
	b.get(fmt.Sprintf("/nodes/%s/xray-configs", seedNode1)).want(200, "")
	if r.xrayRows(t, seedNode1) != 1 || r.auditCount(t, "xray_config.reveal") != 0 {
		t.Fatal("a refused request wrote something")
	}
}

// TestXrayBodiesAreBoundedAt64KiB: the create, update and parse routes take up to 64 KiB, and more is refused before it is read.
func TestXrayBodiesAreBoundedAt64KiB(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	big := strings.Repeat("a", 70<<10)
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", seedNode1), map[string]any{"configs": []any{map[string]any{"location": map[string]any{"label": "x"}, "tag": "x", "priority": 0, "enabled": true, "fragment": big}}}).want(413, "too_large")
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": big}).want(413, "too_large")
	// Under the bound a body is read: a list of links is a paste, not a refusal of size.
	var links []string
	for i := 0; i < 90; i++ {
		links = append(links, fmt.Sprintf("vless://%s@203.0.113.%d:443?encryption=none&security=none&type=tcp#n%d", xrayExitID, i+1, i))
	}
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": strings.Join(links, "\n")}).want(200, "")
}

type parseOut struct {
	Release    string `json:"release"`
	Candidates []struct {
		Line     int                          `json:"line"`
		Note     string                       `json:"note"`
		Protocol string                       `json:"protocol"`
		Fragment string                       `json:"fragment"`
		Preview  string                       `json:"preview"`
		Warnings []struct{ Path, Msg string } `json:"warnings"`
		Rejected []struct{ Path, Msg string } `json:"rejected"`
		Omitted  []string                     `json:"omitted"`
	} `json:"candidates"`
	Errors []struct {
		Line int    `json:"line"`
		Msg  string `json:"msg"`
	} `json:"errors"`
	LeftOut []string `json:"left_out"`
}

// TestParseXrayText covers the three inputs of 7.3 and writes nothing.
func TestParseXrayText(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	rows := r.count(t, `SELECT count(*) FROM ctrlz.node_location_configs`)
	good := fmt.Sprintf("vless://%s@203.0.113.7:443?encryption=none&security=none&type=tcp#first", xrayExitID)
	var p parseOut
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": good + "\n\nnot a link\n" + good + "x"}).want(200, "").json(&p)
	if p.Release == "" || len(p.Candidates) < 1 || p.Candidates[0].Fragment == "" || p.Candidates[0].Note != "first" || p.Candidates[0].Protocol != "vless" || p.Candidates[0].Line != 1 {
		t.Fatalf("links: %+v", p)
	}
	if len(p.Errors) == 0 || p.Errors[0].Line != 3 {
		t.Fatalf("the line that is no link must be named: %+v", p.Errors)
	}
	// A whole configuration: the outbound is a candidate, freedom is not, and the rest is left out.
	whole := `{"log":{},"inbounds":[],"outbounds":[{"protocol":"vless","settings":{"address":"203.0.113.7","port":443,"id":"` + xrayExitID + `","encryption":"none"}},{"protocol":"freedom","tag":"direct"}]}`
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": whole}).want(200, "").json(&p)
	if len(p.Candidates) != 1 || len(p.LeftOut) != 2 || p.Candidates[0].Fragment == "" {
		t.Fatalf("configuration: %+v", p)
	}
	// An unknown key is a warning with its exact path, and the preview shows it; the normal form waits for the path to be accepted.
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": xrayFragment("203.0.113.7", `,"streamSettings":{"newThing":{"a":1}}`)}).want(200, "").json(&p)
	if len(p.Candidates) != 1 || p.Candidates[0].Fragment != "" || p.Candidates[0].Preview == "" || len(p.Candidates[0].Warnings) != 1 ||
		p.Candidates[0].Warnings[0].Path != "outbounds[0].streamSettings.newThing" {
		t.Fatalf("unknown key: %+v", p)
	}
	// A rejection names its path.
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": `{"protocol":"loopback"}`}).want(200, "").json(&p)
	if len(p.Candidates) != 1 || len(p.Candidates[0].Rejected) == 0 || p.Candidates[0].Fragment != "" {
		t.Fatalf("rejected: %+v", p)
	}
	// More than 100 links is too many; a paste that is no JSON is a refusal of the field.
	var many []string
	for i := 0; i < 101; i++ {
		many = append(many, fmt.Sprintf("vless://%s@203.0.113.7:443?encryption=none&security=none&type=tcp#n%d", xrayExitID, i))
	}
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": strings.Join(many, "\n")}).want(413, "xray_too_large")
	b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": `{"outbounds": [`}).want(422, "validation_failed")
	b.post("/xray-configs:parse", map[string]any{"node_id": uuid.NewString(), "text": good}).want(404, "not_found")
	if r.count(t, `SELECT count(*) FROM ctrlz.node_location_configs`) != rows {
		t.Fatal("a parse wrote a config")
	}
	if r.auditCount(t, "xray_config.create") != 0 {
		t.Fatal("a parse wrote an audit row")
	}
}

// TestCopyXrayConfigs covers the copy to another node: tag suffix, release of the target, the limit and the refusals.
func TestCopyXrayConfigs(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	src := r.xrayCreate(t, b, seedNode1, "de-one")
	r.xrayCreate(t, b, seedNode2, "de-one") // the tag is taken on the target
	var l xrayList
	b.post(fmt.Sprintf("/nodes/%s/xray-configs:copy", seedNode1), map[string]any{"to_node_id": seedNode2, "ids": []string{src.ID}}).want(201, "").json(&l)
	if len(l.Items) != 1 || l.Items[0].Tag != "de-one-2" || l.Items[0].NodeID != seedNode2 || l.Items[0].Location.ID != src.Location.ID ||
		r.xrayDigest(t, l.Items[0].ID) != r.xrayDigest(t, src.ID) || l.Items[0].ID == src.ID {
		t.Fatalf("copy: %+v", l.Items)
	}
	if r.auditCount(t, "xray_config.copy") != 1 {
		t.Fatal("no audit row of the copy")
	}
	xrayCopyReq(b, seedNode1, map[string]any{"to_node_id": seedNode1, "ids": []string{src.ID}}).want(422, "validation_failed")
	xrayCopyReq(b, seedNode1, map[string]any{"to_node_id": seedNode2, "ids": []string{src.ID, src.ID}}).want(422, "validation_failed")
	// A config of another node is not found through this node.
	xrayCopyReq(b, seedNode1, map[string]any{"to_node_id": seedNode2, "ids": []string{l.Items[0].ID}}).want(404, "not_found")
	xrayCopyReq(b, seedNode1, map[string]any{"to_node_id": uuid.NewString(), "ids": []string{src.ID}}).want(404, "not_found")
	b.post(fmt.Sprintf("/nodes/%s/xray-configs:copy", uuid.NewString()), map[string]any{"to_node_id": seedNode2, "ids": []string{src.ID}}).want(404, "not_found")
	// A revoked target takes none.
	revoked := r.addNode(t, 3, "revoked", "93.184.230.3", "93.184.230.103", "copy-revoked")
	xrayCopyReq(b, seedNode1, map[string]any{"to_node_id": revoked, "ids": []string{src.ID}}).want(409, "node_state")
	// A target on a release this build cannot judge refuses the copy.
	other := r.addNode(t, 4, "active", "93.184.230.4", "93.184.230.104", "copy-other")
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{"xray_version":"v26.99.9"}' WHERE id = $1`, other)
	xrayCopyReq(b, seedNode1, map[string]any{"to_node_id": other, "ids": []string{src.ID}}).want(422, "xray_rejected")
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{}' WHERE id = $1`, other)
	// A stored fragment that the table now judges with an unknown key and no accepted path is refused, not copied as it is.
	r.env.Exec(t, `INSERT INTO ctrlz.node_location_configs (node_id, location_id, tag, fragment, schema_version)
SELECT $1, location_id, 'odd', $2::jsonb, 'v26.11.9' FROM ctrlz.node_location_configs WHERE id = $3`,
		seedNode1, xrayFragment("203.0.113.7", `,"streamSettings":{"newThing":{"a":1}}`), src.ID)
	var odd string
	r.env.Scan(t, `SELECT id::text FROM ctrlz.node_location_configs WHERE tag = 'odd'`, nil, &odd)
	xrayCopyReq(b, seedNode1, map[string]any{"to_node_id": other, "ids": []string{odd}}).want(422, "xray_unknown_keys")
	// A target that is full takes none, and no config is made.
	r.env.Exec(t, `INSERT INTO ctrlz.node_location_configs (node_id, location_id, tag, fragment, schema_version)
SELECT $1, $2, 'fill-' || g, $3::jsonb, 'v26.11.9' FROM generate_series(1, 64) g`, other, src.Location.ID, xrayFragment("203.0.113.7", ""))
	xrayCopyReq(b, seedNode1, map[string]any{"to_node_id": other, "ids": []string{src.ID}}).want(409, "xray_config_limit")
	if n := r.xrayRows(t, other); n != 64 {
		t.Fatalf("%d configs on the full node", n)
	}
}

// TestXrayStateAndLocations covers what a node reported, GET /locations, the shared flag of a pair and location_removed.
func TestXrayStateAndLocations(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a := r.xrayCreate(t, b, seedNode1, "de-a")
	c := r.xrayCreate(t, b, seedNode2, "de-b")

	// What a node reports is shown for the fragment it reports on; a report on another fragment is the one before an edit.
	r.env.Exec(t, `INSERT INTO ctrlz.node_location_config_state (config_id, node_id, fragment_sha256, state, healthy, latency_ms)
VALUES ($1, $2, decode($3, 'hex'), 'applied', true, 42)`, a.ID, seedNode1, r.xrayDigest(t, a.ID))
	r.env.Exec(t, `INSERT INTO ctrlz.node_location_config_state (config_id, node_id, fragment_sha256, state, healthy)
VALUES ($1, $2, decode(repeat('ab', 32), 'hex'), 'applied', true)`, c.ID, seedNode2)
	var l xrayList
	b.get(fmt.Sprintf("/nodes/%s/xray-configs", seedNode1)).want(200, "").json(&l)
	if l.Items[0].State.State != "applied" || l.Items[0].State.Healthy == nil || !*l.Items[0].State.Healthy || l.Items[0].State.LatencyMs == nil || *l.Items[0].State.LatencyMs != 42 {
		t.Fatalf("state of a config that was reported on: %+v", l.Items[0].State)
	}
	b.get(fmt.Sprintf("/nodes/%s/xray-configs", seedNode2)).want(200, "").json(&l)
	if l.Items[0].State.State != "pending" {
		t.Fatalf("a report on another fragment must read as pending: %+v", l.Items[0].State)
	}
	// A report that the config's own node did not write is no state of the config.
	r.env.Exec(t, `UPDATE ctrlz.node_location_config_state SET node_id = $2 WHERE config_id = $1`, a.ID, seedNode2)
	b.get(fmt.Sprintf("/nodes/%s/xray-configs", seedNode1)).want(200, "").json(&l)
	if l.Items[0].State.State != "pending" {
		t.Fatalf("a row of another node shown as the state: %+v", l.Items[0].State)
	}

	var locs struct {
		Items []struct {
			Location struct {
				ID          string `json:"id"`
				CountryCode string `json:"country_code"`
			} `json:"location"`
			Nodes []struct {
				NodeID         string `json:"node_id"`
				Configs        int    `json:"configs"`
				EnabledConfigs int    `json:"enabled_configs"`
				Available      bool   `json:"available"`
			} `json:"nodes"`
			Pairs []struct {
				PairID        string `json:"pair_id"`
				IsGlobal      bool   `json:"is_global"`
				Shared        bool   `json:"shared"`
				MissingNodeID string `json:"missing_node_id"`
			} `json:"pairs"`
		} `json:"items"`
	}
	b.get("/locations").want(200, "").json(&locs)
	found := false
	for _, it := range locs.Items {
		if it.Location.ID != a.Location.ID {
			continue
		}
		found = true
		avail := 0
		for _, n := range it.Nodes {
			if n.Available && n.Configs == 1 && n.EnabledConfigs == 1 {
				avail++
			}
		}
		shared := false
		for _, p := range it.Pairs {
			shared = shared || (p.PairID == seedPair && p.IsGlobal && p.Shared)
		}
		if avail != 2 || !shared {
			t.Fatalf("Frankfurt on both nodes of the pair: %+v", it)
		}
	}
	if !found {
		t.Fatal("the location is not in GET /locations")
	}

	// Deleting the config of one node takes the location from the pair that used it: the answer says so.
	var gone struct {
		LocationRemoved bool `json:"location_removed"`
	}
	b.call("DELETE", fmt.Sprintf("/xray-configs/%s", c.ID), nil).want(200, "").json(&gone)
	if !gone.LocationRemoved {
		t.Fatal("location_removed is false for a location both nodes of the pair had")
	}
	b.get("/locations").want(200, "").json(&locs)
	for _, it := range locs.Items {
		if it.Location.ID == a.Location.ID {
			for _, p := range it.Pairs {
				if p.PairID == seedPair && (p.Shared || p.MissingNodeID != seedNode2) {
					t.Fatalf("after the delete the pair must lack it on node 2: %+v", p)
				}
			}
		}
	}
	// A config of a location the peer does not have takes nothing from the pair: 204.
	b.call("DELETE", fmt.Sprintf("/xray-configs/%s", a.ID), nil).want(204, "")
}

// TestXrayReleasesAndFetch covers GET /xray/releases and the request that a node fetch a release.
func TestXrayReleasesAndFetch(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	c := r.xrayCreate(t, b, seedNode1, "rel")
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{"xray_version":"v26.11.9","xray_upgrade":{"fetched":"v26.11.9","version":"v26.11.9","ok":false,"failed_ids":["`+strings.ReplaceAll(c.ID, "-", "")+`"]}}' WHERE id = $1`, seedNode1)
	var rel struct {
		Releases []string `json:"releases"`
		Nodes    []struct {
			NodeID           string   `json:"node_id"`
			Installed        string   `json:"installed"`
			Fetched          string   `json:"fetched"`
			FetchRequested   string   `json:"fetch_requested"`
			UpgradeOK        *bool    `json:"upgrade_ok"`
			UpgradeFailedIDs []string `json:"upgrade_failed_ids"`
			Refused          []struct {
				Release   string   `json:"release"`
				ConfigIDs []string `json:"config_ids"`
			} `json:"refused"`
		} `json:"nodes"`
	}
	b.get("/xray/releases").want(200, "").json(&rel)
	if len(rel.Releases) == 0 || len(rel.Nodes) < 2 {
		t.Fatalf("releases: %+v", rel)
	}
	for _, n := range rel.Nodes {
		if n.NodeID == seedNode1 && (n.Installed != "v26.11.9" || n.Fetched != "v26.11.9" || n.UpgradeOK == nil || *n.UpgradeOK || len(n.UpgradeFailedIDs) != 1 || len(n.Refused) != 0) {
			t.Fatalf("node 1: %+v", n)
		}
	}
	// A config that the table refuses is listed by release, so it is fixed before an upgrade.
	r.env.Exec(t, `UPDATE ctrlz.node_location_configs SET fragment = $2::jsonb WHERE id = $1`, c.ID, xrayFragment("203.0.113.7", `,"streamSettings":{"newThing":{"a":1}}`))
	b.get("/xray/releases").want(200, "").json(&rel)
	for _, n := range rel.Nodes {
		if n.NodeID == seedNode1 && (len(n.Refused) != 1 || len(n.Refused[0].ConfigIDs) != 1 || n.Refused[0].ConfigIDs[0] != c.ID) {
			t.Fatalf("refused: %+v", n.Refused)
		}
	}

	rev := r.count(t, `SELECT xray_rev FROM ctrlz.nodes WHERE id = $1`, seedNode1)
	var acc struct {
		NodeID  string `json:"node_id"`
		Version string `json:"version"`
	}
	b.post(fmt.Sprintf("/nodes/%s/xray:fetch", seedNode1), map[string]any{"version": "v26.11.9"}).want(202, "").json(&acc)
	if acc.NodeID != seedNode1 || acc.Version != "v26.11.9" {
		t.Fatalf("fetch: %+v", acc)
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.nodes WHERE id = $1 AND xray_fetch_version = 'v26.11.9'`, seedNode1) != 1 || r.count(t, `SELECT xray_rev FROM ctrlz.nodes WHERE id = $1`, seedNode1) <= rev {
		t.Fatal("the request is not stored with a moved counter")
	}
	if r.auditCount(t, "node.xray_fetch") != 1 {
		t.Fatal("no audit row of the fetch")
	}
	b.post(fmt.Sprintf("/nodes/%s/xray:fetch", seedNode1), map[string]any{"version": "v99.0.0"}).want(422, "validation_failed")
	b.post(fmt.Sprintf("/nodes/%s/xray:fetch", uuid.NewString()), map[string]any{"version": "v26.11.9"}).want(404, "not_found")
	pending := r.addNode(t, 3, "pending", "93.184.230.3", "93.184.230.103", "fetch-pending")
	b.post(fmt.Sprintf("/nodes/%s/xray:fetch", pending), map[string]any{"version": "v26.11.9"}).want(409, "node_state")
	b.post(fmt.Sprintf("/nodes/%s/xray:fetch", seedNode1), map[string]any{"version": "26.11.9"}).want(400, "bad_request")
}

// TestProxySettings covers GET and PUT /settings/proxy.
func TestProxySettings(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	var p struct {
		GrantWidth string   `json:"grant_width"`
		ProbeURLs  []string `json:"probe_urls"`
	}
	b.get("/settings/proxy").want(200, "").json(&p)
	if p.GrantWidth != "exact" || len(p.ProbeURLs) != 2 {
		t.Fatalf("defaults: %+v", p)
	}
	for name, urls := range map[string][]string{
		"none":       {},
		"three":      {"http://a.example.org/x", "http://b.example.org/x", "http://c.example.org/x"},
		"https":      {"https://example.org/x"},
		"loopback":   {"http://127.0.0.1/x"},
		"private":    {"http://10.1.2.3/x"},
		"link local": {"http://169.254.169.254/x"},
		"localhost":  {"http://localhost/x"},
		"internal":   {"http://db.internal/x"},
		"no dot":     {"http://intranet/x"},
		"userinfo":   {"http://user@example.org/x"},
		"repeated":   {"http://example.org/x", "http://EXAMPLE.org/x"},
		"percent":    {"http://probe.example.org/a%20b"},
		"zone":       {"http://[fe80::1%25eth0]/x"},
	} {
		if rec := b.put("/settings/proxy", map[string]any{"grant_width": "exact", "probe_urls": urls}); rec.Code != 422 && rec.Code != 400 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	b.put("/settings/proxy", map[string]any{"grant_width": "exact", "probe_urls": []string{"http://127.0.0.1/x"}}).want(422, "validation_failed")
	// A percent sign is the 422 of every other bad probe address, not the constraint error of the insert (SH14-r1-2).
	b.put("/settings/proxy", map[string]any{"grant_width": "exact", "probe_urls": []string{"http://probe.example.org/a%20b"}}).want(422, "validation_failed")
	b.put("/settings/proxy", map[string]any{"grant_width": "exact", "probe_urls": []string{"http://example.org/x", "http://EXAMPLE.org/x"}}).want(422, "validation_failed")
	b.put("/settings/proxy", map[string]any{"grant_width": "wide", "probe_urls": []string{"http://example.org/x"}}).want(400, "bad_request")
	if r.auditCount(t, "settings.proxy") != 0 {
		t.Fatal("a refused change left an audit row")
	}
	good := map[string]any{"grant_width": "prefix24", "probe_urls": []string{"http://probe.example.org/204", "http://8.8.4.4/204"}}
	b.put("/settings/proxy", good).want(200, "").json(&p)
	if p.GrantWidth != "prefix24" || len(p.ProbeURLs) != 2 || r.auditCount(t, "settings.proxy") != 1 {
		t.Fatalf("after the change: %+v", p)
	}
	// The same values change nothing and write no audit row.
	b.put("/settings/proxy", good).want(200, "")
	if r.auditCount(t, "settings.proxy") != 1 {
		t.Fatal("a repeat wrote an audit row")
	}
	b.get("/settings/proxy").want(200, "").json(&p)
	if p.GrantWidth != "prefix24" || p.ProbeURLs[0] != "http://probe.example.org/204" {
		t.Fatalf("GET after PUT: %+v", p)
	}
}

// TestNodeViewCarriesTheProxyState: the node's Xray release and proxy state come from version_info, and the open alert names the node.
func TestNodeViewCarriesTheProxyState(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{"xray_version":"v26.11.9","proxy":{"listening":true,"open_connections":12}}' WHERE id = $1`, seedNode1)
	r.env.Exec(t, `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('warning', 'proxy_unreachable', jsonb_build_object('key', $1::text))`, seedNode1)
	var n struct {
		XrayVersion      string `json:"xray_version"`
		ProxyListening   *bool  `json:"proxy_listening"`
		ProxyOpen        *int   `json:"proxy_open_connections"`
		ProxyUnreachable *bool  `json:"proxy_unreachable"`
	}
	b.get("/nodes/"+seedNode1).want(200, "").json(&n)
	if n.XrayVersion != "v26.11.9" || n.ProxyListening == nil || !*n.ProxyListening || n.ProxyOpen == nil || *n.ProxyOpen != 12 || n.ProxyUnreachable == nil || !*n.ProxyUnreachable {
		t.Fatalf("node: %+v", n)
	}
	b.get("/nodes/"+seedNode2).want(200, "").json(&n)
	if n.ProxyUnreachable == nil || *n.ProxyUnreachable {
		t.Fatalf("the alert of another node was shown: %+v", n)
	}
}

// TestXrayPutReportsARemovedLocation: the switch and a move empty a location the pair still used as a delete does, and the answer says
// so; a revoked node takes no edit of a config it already holds.
func TestXrayPutReportsARemovedLocation(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a := r.xrayCreate(t, b, seedNode1, "de-a")
	r.xrayCreate(t, b, seedNode2, "de-b") // the peer of the global pair has Frankfurt too
	put := func(id string, loc map[string]any, enabled bool) (w struct {
		LocationRemoved bool `json:"location_removed"`
	}) {
		t.Helper()
		xrayPutReq(b, id, map[string]any{"location": loc, "tag": "de-a", "priority": 0, "enabled": enabled}).want(200, "").json(&w)
		return w
	}
	frankfurt := map[string]any{"country_code": "DE", "city": "Frankfurt"}

	if !put(a.ID, frankfurt, false).LocationRemoved {
		t.Fatal("a switch that empties Frankfurt on a node whose pair peer has it did not say so")
	}
	if put(a.ID, frankfurt, true).LocationRemoved {
		t.Fatal("a switch on says a location was removed")
	}
	if !put(a.ID, map[string]any{"label": "Lab exit"}, true).LocationRemoved {
		t.Fatal("a move that empties Frankfurt on the node did not say so")
	}
	// The label is a location no peer has: leaving it takes nothing from a pair.
	if put(a.ID, frankfurt, true).LocationRemoved {
		t.Fatal("leaving a location the peer lacks says a location was removed")
	}

	// A revoked node takes no edit: the node moves from active to revoked only.
	n := r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "xray-gone")
	c := r.xrayCreate(t, b, n, "gone")
	r.env.Exec(t, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1`, n)
	xrayPutReq(b, c.ID, map[string]any{"location": frankfurt, "tag": "gone", "priority": 1, "enabled": true}).want(409, "node_state")
}

// TestXrayWriteErrNamesTheField: a tag race on a PUT names the field the page maps ("tag"), and on a list the place of the config.
func TestXrayWriteErrNamesTheField(t *testing.T) {
	for field, want := range map[string]string{"": "tag", "configs/3": "configs/3/tag"} {
		err := xrayWriteErr(store.ErrConflict, field)
		var he *httpx.Error
		if !errors.As(err, &he) || he.Code != httpx.CodeTagTaken || len(he.Fields) != 1 || he.Fields[0].Name != want {
			t.Fatalf("field %q: %#v", field, err)
		}
	}
}

// TestProbeURLOK: the probe address is http only, with a public host, and a host of digits is no name (the inet_aton forms that netip
// refuses and a resolver may read as loopback or private).
func TestProbeURLOK(t *testing.T) {
	for _, ok := range []string{"http://probe.example.org/204", "http://8.8.4.4/204", "http://a.b.co:8080/x", "http://xn--p1ai.xn--p1ai/x"} {
		if !probeURLOK(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"HTTP://probe.example.org/204", "https://example.org/x", "http://127.1/", "http://10.0.0.010/admin", "http://0x7f.0.0.1/",
		"http://1.2.3.0xff/", "http://example.0x1/", "http://12345678/", "http://127.0.0.1/", "http://localhost/x", "http://a.example.org\x00/",
		// A zone makes netip.Prefix.Contains false for every range, so the class check calls the address public, and the wire check of
		// ValidateNodeConfig then refuses it for every node (G-PG1-20).
		"http://[2606:4700::1111%25x]/", "http://[2606:4700::1111%25eth0]:8080/204", "http://[::1%25x]/",
		// The CHECK of migration 0114 refuses a percent sign anywhere, so the route does too and answers 422, not a constraint error (SH14-r1-2).
		"http://probe.example.org/a%20b", "http://probe.example.org/x?q=%41"} {
		if probeURLOK(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestLocationsCountTheProfilesThatTargetThem: GET /locations carries, for each location, how many profiles of every tenant have a target
// that names it (13.1, the number of the warning before a removal), once for a profile however many targets it has, across two tenants,
// and nothing of those tenants. pair_peer_has says whether the node's pair partner has the location.
func TestLocationsCountTheProfilesThatTargetThem(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a := r.xrayCreate(t, b, seedNode1, "de-a")
	lab := xrayInput("lab", "", "")
	lab["location"] = map[string]any{"label": "Lab exit"}
	xrayCreateReq(b, seedNode1, map[string]any{"configs": []any{lab}}).want(201, "")
	loc := a.Location.ID

	target := func(tenant, profile any, key string) {
		r.env.Exec(t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action, target_kind, target_location_id)
VALUES ($1, $2, $3, 'domain', 'redirect', 'location', $4)`, tenant, profile, key, loc)
	}
	// Tenant A: one profile with two rules and a folder; tenant B: one profile with one rule. Three targets, two profiles.
	target(r.env.A.Tenant, r.env.A.Profile, "one.example.com")
	target(r.env.A.Tenant, r.env.A.Profile, "two.example.com")
	r.env.Exec(t, `INSERT INTO ctrlz.rule_folders (tenant_id, profile_id, name, action, target_kind, target_location_id)
VALUES ($1, $2, 'moved', 'redirect', 'location', $3)`, r.env.A.Tenant, r.env.A.Profile, loc)
	target(r.env.B.Tenant, r.env.B.Profile, "one.example.com")
	// A profile of tenant A that targets another place does not count, nor does Auto, which names no location.
	r.env.Exec(t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action, target_kind)
VALUES ($1, $2, 'auto.example.com', 'domain', 'redirect', 'auto')`, r.env.A.Tenant, r.env.A.Profile2)

	type row struct {
		Location struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		} `json:"location"`
		Profiles int `json:"profiles"`
		Nodes    []struct {
			NodeID      string `json:"node_id"`
			PairPeerHas bool   `json:"pair_peer_has"`
		} `json:"nodes"`
	}
	var locs struct {
		Items []row `json:"items"`
	}
	res := b.get("/locations").want(200, "")
	res.json(&locs)
	seen := 0
	for _, it := range locs.Items {
		switch it.Location.ID {
		case loc:
			seen++
			if it.Profiles != 2 {
				t.Fatalf("profiles that target Frankfurt: %d, want 2 (A once, B once)", it.Profiles)
			}
			for _, n := range it.Nodes {
				// Node 1 has Frankfurt and node 2 does not: node 1's partner lacks it, and node 2's partner has it.
				if want := n.NodeID == seedNode2; n.PairPeerHas != want {
					t.Fatalf("pair_peer_has of node %s is %v", n.NodeID, n.PairPeerHas)
				}
			}
		default:
			if it.Location.Label == "Lab exit" && it.Profiles != 0 {
				t.Fatalf("a location no profile targets has %d", it.Profiles)
			}
		}
	}
	if seen != 1 {
		t.Fatalf("Frankfurt appears %d times", seen)
	}
	for _, secret := range []string{r.env.A.Tenant.String(), r.env.B.Tenant.String(), r.env.A.Profile.String(), r.env.B.Profile.String(), "one.example.com"} {
		if strings.Contains(string(res.Body), secret) {
			t.Fatalf("GET /locations shows %q of a tenant", secret)
		}
	}
}
