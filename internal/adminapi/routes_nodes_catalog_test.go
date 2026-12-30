package adminapi

import (
	"strings"
	"testing"
)

// p6-catalog 11.3: a pair may not take a node whose dns holds no catalogue set while a version is current (node_catalog_missing), and the answer
// names the nodes. With no current version the rule is silent and a node already in the pair is not judged again by a change.
func TestPairRoutesRefuseANodeWithoutTheCatalogue(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	n3 := r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "cat-3")
	n4 := r.addNode(t, 4, "active", "93.184.230.4", "93.184.230.104", "cat-4")
	pb := func(p, f string) map[string]any {
		return map[string]any{"primary_node_id": p, "fallback_node_id": f, "make_global": false}
	}
	setVersion := func(id string, v int64) {
		r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = jsonb_build_object('catalog_version', $2::bigint) WHERE id = $1`, id, v)
	}

	// No version is current: nobody lacks anything.
	var made pairOut
	b.post("/pairs", pb(n3, n4)).want(201, "").json(&made)
	b.call("DELETE", "/pairs/"+made.ID, nil).want(204, "")

	r.env.Exec(t, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES (1700000000, decode(repeat('01', 16), 'hex'), 'current')`)
	setVersion(n3, 1700000000)
	// n3 holds the set, n4 reports none: the answer is 409 node_catalog_missing and it names n4 and not n3.
	got := b.post("/pairs", pb(n3, n4)).want(409, "node_catalog_missing")
	body := string(got.Body)
	if !strings.Contains(body, n4) || strings.Contains(body, n3) {
		t.Fatalf("the answer should name only the node without the set: %s", body)
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.node_pairs WHERE primary_node_id IN ($1, $2)`, n3, n4) != 0 {
		t.Fatal("a refused pair was kept")
	}
	setVersion(n4, 1700000000)
	b.post("/pairs", pb(n3, n4)).want(201, "").json(&made)

	// A change that only swaps the members does not judge them: n3 is already in the pair.
	setVersion(n3, 0)
	b.put("/pairs/"+made.ID, pb(n4, n3)).want(200, "")
	// A change that joins a node judges it. The four slots are all taken (the two of the fixture and n3, n4), so the joining node is one freed from
	// its pair: the fixture pair keeps its primary and takes n3 in the place of its fallback.
	b.call("DELETE", "/pairs/"+made.ID, nil).want(204, "")
	b.put("/pairs/"+seedPair, pb(seedNode1, n3)).want(409, "node_catalog_missing")
	setVersion(n3, 1700000000)
	b.put("/pairs/"+seedPair, pb(seedNode1, n3)).want(200, "")
}
