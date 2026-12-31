package adminapi

import (
	"fmt"
	"testing"
)

// A change that takes a location from a node takes the path of the node's own resolver with it when an upstream goes out through
// that location (T-404-panel-half-1). The answers of the switch, the move and the delete say so, and so does GET /locations before
// the admin does it, whatever the other node of the pair has.
func TestXraySaysWhenTheResolverOfTheNodeGoesOutThroughTheLocation(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a := r.xrayCreate(t, b, seedNode1, "de-a")
	c := r.xrayCreate(t, b, seedNode2, "de-b")
	body := resolverBody()
	body["groups"].([]any)[0].(map[string]any)["upstreams"].([]any)[0].(map[string]any)["via_location_id"] = a.Location.ID
	b.put(fmt.Sprintf("/nodes/%s/resolver", seedNode1), body).want(200, "")

	// shown is what GET /locations says of Frankfurt for the two nodes.
	shown := func() map[string]bool {
		t.Helper()
		var l struct {
			Items []struct {
				Location struct {
					ID string `json:"id"`
				} `json:"location"`
				Nodes []struct {
					NodeID string `json:"node_id"`
					Uses   *bool  `json:"resolver_uses_location"`
				} `json:"nodes"`
			} `json:"items"`
		}
		b.get("/locations").want(200, "").json(&l)
		out := map[string]bool{}
		for _, it := range l.Items {
			if it.Location.ID != a.Location.ID {
				continue
			}
			for _, n := range it.Nodes {
				if n.Uses == nil {
					t.Fatalf("node %s has no resolver_uses_location", n.NodeID)
				}
				out[n.NodeID] = *n.Uses
			}
		}
		return out
	}
	type written struct {
		LocationRemoved bool `json:"location_removed"`
		ResolverUses    bool `json:"resolver_uses_location"`
	}
	put := func(enabled bool) (w written) {
		t.Helper()
		loc := map[string]any{"country_code": "DE", "city": "Frankfurt"}
		xrayPutReq(b, a.ID, map[string]any{"location": loc, "tag": "de-a", "priority": 0, "enabled": enabled}).want(200, "").json(&w)
		return w
	}
	mode := func(m string) { r.env.Exec(t, `UPDATE ctrlz.nodes SET resolve_mode = $2 WHERE id = $1`, seedNode1, m) }

	// Fails if the fact is not asked for per node: the pair's other node has no such upstream.
	if got := shown(); !got[seedNode1] || got[seedNode2] {
		t.Fatalf("GET /locations: %v", got)
	}
	// Fails if the switch does not look at the resolver, or looks only when the peer lacks the location (it has it here).
	if got := put(false); !got.LocationRemoved || !got.ResolverUses {
		t.Fatalf("switching off the config the resolver goes out through: %+v", got)
	}
	// Nothing is taken by a switch on. Fails if the answer says what the resolver uses rather than what the change took.
	if got := put(true); got.LocationRemoved || got.ResolverUses {
		t.Fatalf("switching it on: %+v", got)
	}

	// A recursive node keeps its rows and asks none of them. Fails without the mode in the two statements.
	mode("recursive")
	if got := shown(); got[seedNode1] {
		t.Fatalf("a recursive node goes out through nothing: %v", got)
	}
	if got := put(false); got.ResolverUses {
		t.Fatalf("switching off under a recursive resolver: %+v", got)
	}
	put(true)
	mode("upstream")

	// The other node's config: its own resolver has no such upstream, and node 1 still has the location.
	var gone written
	b.call("DELETE", "/xray-configs/"+c.ID, nil).want(200, "").json(&gone)
	if !gone.LocationRemoved || gone.ResolverUses {
		t.Fatalf("delete on the node whose resolver does not use it: %+v", gone)
	}
	// The last config of the node, with no peer left to have the location: only the resolver is left to say. Fails if the delete
	// answers 204 unless the pair lost the location.
	b.call("DELETE", "/xray-configs/"+a.ID, nil).want(200, "").json(&gone)
	if gone.LocationRemoved || !gone.ResolverUses {
		t.Fatalf("delete of the exit the resolver goes out through: %+v", gone)
	}
}
