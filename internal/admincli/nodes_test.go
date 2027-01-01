package admincli_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtel"
)

// Container tests: they run on GitHub (D69). nodes is a global table with no tenant, so there is no second tenant to read it from; the isolation
// that matters here is between nodes, and the tests hold the raise rules (one node at a time, 180 s and 10 minutes) to the function that owns them.

type nodeJSON struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Slot           int     `json:"slot"`
	Status         string  `json:"status"`
	RunningVersion *uint64 `json:"running_version"`
	NodeVersion    string  `json:"node_version"`
	TargetVersion  *int64  `json:"target_version"`
	CatalogVersion *uint64 `json:"catalog_version"`
	TargetSetAt    *string `json:"target_set_at"`
	NodeUpgrade    *struct {
		Target uint64 `json:"target"`
		State  string `json:"state"`
		Error  string `json:"error"`
	} `json:"node_upgrade"`
	HeartbeatAgeS  *int64 `json:"heartbeat_age_s"`
	Isolated       bool   `json:"isolated"`
	Resolves       *bool  `json:"resolves"`
	AppliedSeq     int64  `json:"applied_seq"`
	Head           int64  `json:"head"`
	OpenQuarantine int    `json:"open_quarantine"`
	DNSWithdrawn   bool   `json:"dns_withdrawn"`
	DNSHold        bool   `json:"dns_hold"`
}

func (r *rig) addNode(slot int, status, info string) uuid.UUID {
	r.t.Helper()
	id := uuid.New()
	r.env.Exec(r.t, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip, version_info) VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
		id, slot, fmt.Sprintf("n%d", slot), status, fmt.Sprintf("192.0.2.%d", slot), info)
	return id
}

func installed(v int) string {
	return fmt.Sprintf(`{"node_version":"v%d","bundles":[{"kind":"node","version":%d,"state":"ready","code":"","installed_version":%d}]}`, v, v, v)
}

func (r *rig) targetOf(id uuid.UUID) *int64 {
	r.t.Helper()
	var v *int64
	r.env.Scan(r.t, `SELECT target_version FROM ctrlz.nodes WHERE id = $1`, []any{id}, &v)
	return v
}

func (r *rig) targetRows() int {
	return r.count(`SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.target'`)
}

// `nodes` is the host tool's input for the rolling upgrade: a node that reports nothing must read as null, never as a version, because a step
// that takes a missing value for zero would end on a node that has not reported.
func TestNodesPrintsOneObjectPerNodeWithWhatItReported(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `TRUNCATE ctrlz.nodes CASCADE`)
	if code := r.run("nodes"); code != 0 || strings.TrimSpace(r.out.String()) != "[]" {
		t.Fatalf("no node: exit %d, %q", code, r.out.String())
	}
	a := r.addNode(1, "active", `{"node_version":"v7","catalog_version":1798675200,"isolated":true,"bundles":[{"kind":"geoip","version":3,"state":"ready","code":"","installed_version":3},`+
		`{"kind":"node","version":8,"state":"ready","code":"","installed_version":7}],`+
		`"node_upgrade":{"target":8,"state":"rolled_back","error":"dns_down"}}`)
	// A node that holds no catalogue says 0.
	r.addNode(2, "active", `{"catalog_version":0}`)
	// One path of two is up; node 1 says nothing of any path.
	r.addNode(3, "active", `{"upstreams":[{"id":"aa","healthy":false,"latency_ms":0},{"id":"bb","healthy":true,"latency_ms":3}]}`)
	r.env.Exec(r.t, `UPDATE ctrlz.nodes SET target_version = 8, target_set_at = now(), last_heartbeat_at = now() - interval '12 seconds',
	  applied_seq = 4, dns_withdrawn = true, dns_hold = true WHERE id = $1`, a)
	r.env.Exec(r.t, `INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason) VALUES ($1, 4, 'x', 'y'), ($1, 5, 'x', 'z')`, a)
	r.env.Exec(r.t, `UPDATE ctrlz.node_quarantine SET cleared_at = now() WHERE node_id = $1 AND seq = 5`, a)
	if code := r.run("nodes"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	var rows []nodeJSON
	if err := json.Unmarshal(r.out.Bytes(), &rows); err != nil {
		t.Fatalf("not JSON: %v: %s", err, r.out.String())
	}
	if len(rows) != 3 || rows[0].ID != a.String() || rows[0].Slot != 1 || rows[1].Slot != 2 {
		t.Fatalf("rows in slot order: %+v", rows)
	}
	// Mutations: `resolves` from `isolated` alone, true for a node that lists no path, or true only when every path is up.
	for i, want := range []bool{false, false, true} {
		if got := rows[i].Resolves; got == nil || *got != want {
			t.Errorf("node %d resolves: %v, want %v", i+1, got, want)
		}
	}
	// The catalogue a node serves, as it said it. Mutations: the field dropped from the listing, or a node without a catalogue (0, or no
	// word at all) printed as version 0.
	if rows[0].CatalogVersion == nil || *rows[0].CatalogVersion != 1798675200 || rows[1].CatalogVersion != nil || rows[2].CatalogVersion != nil {
		t.Errorf("catalog_version: %v %v %v", rows[0].CatalogVersion, rows[1].CatalogVersion, rows[2].CatalogVersion)
	}
	n := rows[0]
	if n.RunningVersion == nil || *n.RunningVersion != 7 || n.NodeVersion != "v7" || n.TargetVersion == nil || *n.TargetVersion != 8 || n.TargetSetAt == nil {
		t.Errorf("versions: %+v", n)
	}
	if n.NodeUpgrade == nil || n.NodeUpgrade.State != "rolled_back" || n.NodeUpgrade.Target != 8 || n.NodeUpgrade.Error != "dns_down" {
		t.Errorf("node_upgrade: %+v", n.NodeUpgrade)
	}
	if n.HeartbeatAgeS == nil || *n.HeartbeatAgeS < 12 || *n.HeartbeatAgeS > 120 || !n.Isolated || n.AppliedSeq != 4 || n.OpenQuarantine != 1 || !n.DNSWithdrawn || !n.DNSHold {
		t.Errorf("state: %+v", n)
	}
	q := rows[1]
	if q.RunningVersion != nil || q.TargetVersion != nil || q.NodeUpgrade != nil || q.HeartbeatAgeS != nil || q.OpenQuarantine != 0 {
		t.Errorf("a node that reported nothing reads as null, never as zero: %+v", q)
	}
	for _, leak := range []string{"192.0.2", "spki", "version_info"} {
		if strings.Contains(r.out.String(), leak) {
			t.Errorf("the listing carries %q", leak)
		}
	}
	if code := r.run("nodes", "extra"); code != 2 {
		t.Errorf("an argument: exit %d, want a usage error", code)
	}
}

// Set and clear each write one row, with the version and nothing else; a refusal writes none and changes nothing.
func TestNodeTargetSetsAndClearsWithOneAuditRowEach(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `TRUNCATE ctrlz.nodes CASCADE`)
	a := r.addNode(1, "active", installed(7))
	if code := r.run("node-target", a.String(), "8"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	if v := r.targetOf(a); v == nil || *v != 8 {
		t.Fatalf("target %v", v)
	}
	var res struct {
		Node    string `json:"node"`
		Target  *int64 `json:"target"`
		Outcome string `json:"outcome"`
	}
	if err := json.Unmarshal(r.out.Bytes(), &res); err != nil || res.Outcome != "ok" || res.Target == nil || *res.Target != 8 || res.Node != a.String() {
		t.Fatalf("stdout %q: %v", r.out.String(), err)
	}
	const row = `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.target' AND target = $1 AND params = $2::jsonb`
	if n := r.count(row, "node:"+a.String(), `{"version":8,"cleared":false}`); n != 1 {
		t.Fatalf("%d rows for the set", n)
	}
	if code := r.run("node-target", a.String(), "--clear"); code != 0 {
		t.Fatalf("clear: exit %d: %s", code, r.errb.String())
	}
	if v := r.targetOf(a); v != nil {
		t.Fatalf("target after a clear: %v", *v)
	}
	if n := r.count(row, "node:"+a.String(), `{"version":0,"cleared":true}`); n != 1 {
		t.Fatalf("%d rows for the clear", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.target' AND params::text ~ '[^0-9a-z_{}": ,]'`); n != 0 {
		t.Errorf("a node.target row holds more than closed names and numbers")
	}
}

// The rules of a raise belong to the function, so the command can only report them: each word has its own exit 3 and its own stdout, and a refusal
// leaves no row and no change.
func TestNodeTargetRefusesWithTheWordOfTheRule(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `TRUNCATE ctrlz.nodes CASCADE`)
	a := r.addNode(1, "active", installed(10))
	b := r.addNode(2, "active", installed(10))
	pending := r.addNode(3, "pending", installed(10))
	low := r.addNode(4, "active", installed(9))
	refused := func(name string, args []string, word string) {
		t.Helper()
		before := r.targetRows()
		if code := r.run(args...); code != 3 {
			t.Fatalf("%s: exit %d, want 3: %s", name, code, r.errb.String())
		}
		if !strings.Contains(r.out.String(), `"outcome":"`+word+`"`) || !strings.Contains(r.errb.String(), "refused: "+word) {
			t.Fatalf("%s: stdout %q stderr %q, want the word %s", name, r.out.String(), r.errb.String(), word)
		}
		if r.targetRows() != before {
			t.Fatalf("%s: a refusal wrote an audit row", name)
		}
	}
	refused("unknown node", []string{"node-target", uuid.NewString(), "11"}, "not_found")
	refused("pending node", []string{"node-target", pending.String(), "11"}, "not_active")
	refused("below installed", []string{"node-target", a.String(), "9"}, "below_installed")
	if v := r.targetOf(a); v != nil {
		t.Fatalf("a refusal set a target: %d", *v)
	}

	// A first raise is allowed; a second inside 180 s is too soon, whichever node it names, even with the first node already at its target.
	if code := r.run("node-target", a.String(), "11"); code != 0 {
		t.Fatalf("first raise: exit %d: %s", code, r.errb.String())
	}
	refused("second raise while the first node is below its target", []string{"node-target", b.String(), "11"}, "other_node_pending")
	r.env.Exec(r.t, `UPDATE ctrlz.nodes SET version_info = $2::jsonb WHERE id = $1`, a, installed(11))
	refused("second raise inside 180 s", []string{"node-target", b.String(), "11"}, "too_soon")
	r.env.Exec(r.t, `UPDATE ctrlz.nodes SET target_set_at = now() - interval '200 seconds' WHERE id = $1`, a)
	if code := r.run("node-target", b.String(), "11"); code != 0 {
		t.Fatalf("a raise after 180 s: exit %d: %s", code, r.errb.String())
	}

	// A clear is not a way round the pace: the next raise waits ten minutes from it.
	r.env.Exec(r.t, `UPDATE ctrlz.nodes SET version_info = $2::jsonb, target_set_at = now() - interval '200 seconds' WHERE id = $1`, b, installed(11))
	if code := r.run("node-target", a.String(), "--clear"); code != 0 {
		t.Fatalf("clear: exit %d: %s", code, r.errb.String())
	}
	if code := r.run("node-target", b.String(), "--clear"); code != 0 {
		t.Fatalf("clear: exit %d: %s", code, r.errb.String())
	}
	refused("raise right after a clear", []string{"node-target", low.String(), "11"}, "too_soon")
	r.env.Exec(r.t, `UPDATE ctrlz.nodes SET target_set_at = now() - interval '11 minutes' WHERE target_version IS NULL`)
	if code := r.run("node-target", low.String(), "11"); code != 0 {
		t.Fatalf("a raise ten minutes after the clear: exit %d: %s", code, r.errb.String())
	}
}

func TestNodeTargetUsageErrorsChangeNothing(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `TRUNCATE ctrlz.nodes CASCADE`)
	a := r.addNode(1, "active", installed(1)).String()
	for name, args := range map[string][]string{
		"no argument":          {"node-target"},
		"no version":           {"node-target", a},
		"not an id":            {"node-target", "n1", "5"},
		"the nil id":           {"node-target", uuid.Nil.String(), "5"},
		"version zero":         {"node-target", a, "0"},
		"negative":             {"node-target", a, "-3"},
		"text":                 {"node-target", a, "latest"},
		"above the wire bound": {"node-target", a, "9007199254740993"},
		"a version and clear":  {"node-target", a, "5", "--clear"},
		"three arguments":      {"node-target", a, "5", "6"},
	} {
		if code := r.run(args...); code != 2 {
			t.Errorf("%s: exit %d, want a usage error", name, code)
		}
	}
	if r.targetRows() != 0 {
		t.Errorf("a usage error wrote a row")
	}
	if v := r.targetOf(uuid.MustParse(a)); v != nil {
		t.Errorf("a usage error set a target")
	}
}

// A clear of a target that was never set changes nothing (the function answers ok and leaves target_set_at alone), so the chain must not
// carry a clear for it: a reader rebuilding the ten-minute rule from the audit rows would read a clear that never started it.
func TestNodeTargetClearOfAnUnsetTargetWritesNoRow(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `TRUNCATE ctrlz.nodes CASCADE`)
	a := r.addNode(1, "active", installed(7))
	if code := r.run("node-target", a.String(), "--clear"); code != 0 {
		t.Fatalf("clear of an unset target: exit %d: %s", code, r.errb.String())
	}
	if !strings.Contains(r.out.String(), `"outcome":"ok"`) {
		t.Errorf("stdout %q: the answer of the function is still printed", r.out.String())
	}
	if n := r.targetRows(); n != 0 {
		t.Errorf("%d node.target rows for a clear that changed nothing", n)
	}
	var setAt *string
	r.env.Scan(r.t, `SELECT target_set_at::text FROM ctrlz.nodes WHERE id = $1`, []any{a}, &setAt)
	if setAt != nil {
		t.Errorf("target_set_at moved to %s", *setAt)
	}
}

// heartbeat_age_s is the age of a column the hub writes every BeatEvery, so the limit the host tool judges freshness by must clear that pace
// with room for the node's own interval, or a healthy node would read as silent.
func TestHeartbeatFreshLimitClearsTheHubsWritePace(t *testing.T) {
	if got, least := time.Duration(admincli.HeartbeatFreshS)*time.Second, 2*hubtel.BeatEvery; got < least {
		t.Errorf("HeartbeatFreshS is %v, below twice the write pace %v", got, least)
	}
}

// `global_role` orders a rolling upgrade (p7-admin-ops 10.9 item 4: the fallback of the global pair first, its primary last), so it must be
// the pair that public_settings names, and null for every node outside it, including a node of another pair.
// Mutation: reading any pair, not the global one, or printing the empty word instead of null, fails here.
func TestNodesPrintsTheGlobalRoleOfThePairAndNullElsewhere(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `UPDATE ctrlz.public_settings SET global_pair_id = NULL`)
	r.env.Exec(r.t, `TRUNCATE ctrlz.node_pairs, ctrlz.nodes CASCADE`)
	pri, fb := r.addNode(1, "active", `{}`), r.addNode(2, "active", `{}`)
	oth1, oth2 := r.addNode(3, "active", `{}`), r.addNode(4, "active", `{}`)
	var global uuid.UUID
	r.env.Scan(r.t, `INSERT INTO ctrlz.node_pairs (primary_node_id, fallback_node_id) VALUES ($1, $2) RETURNING id`, []any{pri, fb}, &global)
	r.env.Exec(r.t, `INSERT INTO ctrlz.node_pairs (primary_node_id, fallback_node_id) VALUES ($1, $2)`, oth1, oth2)
	// TRUNCATE .. CASCADE above also emptied public_settings, which references node_pairs, so an UPDATE would match no row and the pair would
	// never be the global one; the singleton is written back with its pair.
	r.env.Exec(r.t, `INSERT INTO ctrlz.public_settings (singleton, global_pair_id) VALUES (true, $1) ON CONFLICT (singleton) DO UPDATE SET global_pair_id = EXCLUDED.global_pair_id`, global)
	if code := r.run("nodes"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	var rows []struct {
		ID         string  `json:"id"`
		GlobalRole *string `json:"global_role"`
	}
	if err := json.Unmarshal(r.out.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{pri.String(): "primary", fb.String(): "fallback", oth1.String(): "", oth2.String(): ""}
	if len(rows) != 4 {
		t.Fatalf("rows: %+v", rows)
	}
	for _, n := range rows {
		got := ""
		if n.GlobalRole != nil {
			got = *n.GlobalRole
		}
		if got != want[n.ID] || (want[n.ID] == "" && n.GlobalRole != nil) {
			t.Errorf("node %s: global_role %v, want %q", n.ID, n.GlobalRole, want[n.ID])
		}
	}
}
