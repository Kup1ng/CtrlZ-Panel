package adminapi

import (
	"fmt"
	"testing"
)

// T-065: the routes that change which locations a pair has queue the job that judges every profile again (p4b-proxy 6.3), and the
// ones that cannot change it queue none. The job is a function of the state, so a newer one supersedes an unfinished older one: after
// a route there is exactly one queued job, and the count of all of them has gone up by one.

func (r *rig) locJobs(t *testing.T) (queued, all int) {
	t.Helper()
	return r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'locations_changed' AND state = 'queued'`),
		r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'locations_changed'`)
}

// wantLocJob checks the job count after a route: one queued, and all of them as many as expected.
func (r *rig) wantLocJob(t *testing.T, step string, allWant int) {
	t.Helper()
	if q, all := r.locJobs(t); all != allWant || (allWant > 0 && q != 1) {
		t.Fatalf("%s: %d locations_changed jobs, %d queued; want %d, and one queued", step, all, q, allWant)
	}
}

// A pair is created, changed, made global and dissolved, and the address of a paired node moves: each queues the job (holdSharedLocations),
// and a refused change queues none.
func TestPairRoutesQueueLocationsChanged(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	n3 := r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "loc-3")
	n4 := r.addNode(t, 4, "active", "93.184.230.4", "93.184.230.104", "loc-4")
	pb := func(p, f string, global bool) map[string]any {
		return map[string]any{"primary_node_id": p, "fallback_node_id": f, "make_global": global}
	}
	r.wantLocJob(t, "start", 0)

	b.post("/pairs", pb(n3, n3, false)).want(422, "validation_failed")
	b.post("/pairs", pb(seedNode1, n3, false)).want(409, "second_peer")
	r.wantLocJob(t, "refused changes", 0)

	var made pairOut
	b.post("/pairs", pb(n3, n4, false)).want(201, "").json(&made)
	r.wantLocJob(t, "create pair", 1)
	// The pair_change job beside it is queued with the global pair, not the spare one just made: the job after it reads this when
	// this one is superseded before it began (store.PairJobParams). Mutation: the job queued with no params.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'pair_change' AND state = 'queued'
		AND params ->> 'primary' = '93.184.216.1' AND params ->> 'fallback' = '93.184.216.2'`); n != 1 {
		t.Errorf("%d queued pair_change jobs hold the global pair, want 1", n)
	}

	b.put("/pairs/"+made.ID, map[string]any{"primary_node_id": n4, "fallback_node_id": n3, "make_global": false}).want(200, "")
	r.wantLocJob(t, "update pair", 2)

	// The global pair moves to the new one and back: both directions queue.
	b.put("/settings/global-pair", map[string]any{"pair_id": made.ID}).want(200, "")
	r.wantLocJob(t, "global pair to the new pair", 3)
	b.put("/settings/global-pair", map[string]any{"pair_id": seedPair}).want(200, "")
	r.wantLocJob(t, "global pair back", 4)
	// Naming the pair that is already global is no change and queues nothing.
	b.put("/settings/global-pair", map[string]any{"pair_id": seedPair}).want(200, "")
	r.wantLocJob(t, "the same global pair again", 4)

	b.call("DELETE", "/pairs/"+made.ID, nil).want(204, "")
	r.wantLocJob(t, "delete pair", 5)

	// A node of a pair that gets other addresses changes what its devices resolve, and the set of its pair with it.
	b.put(fmt.Sprintf("/nodes/%s/addresses", seedNode1), map[string]any{"dns_advertised_ip": "93.184.232.1", "proxy_advertised_ip": "93.184.232.101"}).want(200, "")
	r.wantLocJob(t, "addresses of a paired node", 6)
}

// An Xray config route queues the job only when it can change what a node has: create (an enabled config), update (the switch or the
// location of a config that is or becomes enabled), delete (an enabled config) and copy. A change of a note or priority, a disabled config
// created, moved or deleted, queue none.
func TestXrayConfigRoutesQueueLocationsChanged(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	frankfurt := map[string]any{"country_code": "DE", "city": "Frankfurt"}
	label := map[string]any{"label": "Lab exit"}
	put := func(id string, loc map[string]any, priority int, enabled bool) {
		t.Helper()
		b.put("/xray-configs/"+id, map[string]any{"location": loc, "tag": "de-one", "priority": priority, "enabled": enabled}).want(200, "")
	}

	c := r.xrayCreate(t, b, seedNode1, "de-one")
	r.wantLocJob(t, "create enabled", 1)

	put(c.ID, frankfurt, 7, true) // priority only
	r.wantLocJob(t, "priority change", 1)

	put(c.ID, frankfurt, 7, false) // disable
	r.wantLocJob(t, "disable", 2)

	put(c.ID, label, 7, false) // move while disabled on both sides
	r.wantLocJob(t, "move of a disabled config", 2)

	put(c.ID, label, 7, true) // enable
	r.wantLocJob(t, "enable", 3)

	put(c.ID, frankfurt, 7, true) // move while enabled
	r.wantLocJob(t, "move of an enabled config", 4)

	b.call("DELETE", "/xray-configs/"+c.ID, nil).want(204, "")
	r.wantLocJob(t, "delete of an enabled config", 5)

	// A copy to another node can give that node a location.
	src := r.xrayCreate(t, b, seedNode1, "de-two")
	r.wantLocJob(t, "create enabled again", 6)
	var l xrayList
	b.post(fmt.Sprintf("/nodes/%s/xray-configs:copy", seedNode1), map[string]any{"to_node_id": seedNode2, "ids": []string{src.ID}}).want(201, "").json(&l)
	r.wantLocJob(t, "copy", 7)

	// A config created disabled, and deleted, never touched the availability.
	off := xrayInput("off-one", "DE", "Berlin")
	off["enabled"] = false
	var made xrayList
	b.post(fmt.Sprintf("/nodes/%s/xray-configs", seedNode1), map[string]any{"configs": []any{off}}).want(201, "").json(&made)
	r.wantLocJob(t, "create disabled", 7)
	b.call("DELETE", "/xray-configs/"+made.Items[0].ID, nil).want(204, "")
	r.wantLocJob(t, "delete of a disabled config", 7)
}
