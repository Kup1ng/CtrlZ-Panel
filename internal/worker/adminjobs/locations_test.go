package adminjobs_test

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/adminjobs"
)

const (
	seedLoc1 = "00000000-0000-7000-8000-0000000000a1" // DE Frankfurt, the seed's location
	seedLoc2 = "00000000-0000-7000-8000-0000000000a2"
)

// config makes an enabled Xray config of a location on a node, as the admin route will; the database trigger makes the location
// available on the node.
func (r *rig) config(node, loc, tag string) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.node_location_configs (node_id, location_id, tag, fragment, schema_version) VALUES ($1, $2, $3, '{}'::jsonb, 'v26.11.9')`, node, loc, tag)
}

func (r *rig) defaultFlag(profile any) bool {
	r.t.Helper()
	return r.count(`SELECT count(*) FROM ctrlz.profile_options WHERE profile_id = $1 AND default_location_unavailable`, profile) == 1
}

// locations_changed (P4b 6.3): a profile's Default Rule that redirects to a location is flagged while the location is not on both
// nodes of the pair, the flag is cleared when it is, each tenant is judged against its own profile only, and a profile with a
// location target is marked for the compiler whenever availability moves.
func TestLocationsChangedFlagsAndClearsPerProfileAndMarksTheCompiler(t *testing.T) {
	r := newRig(t, adminjobs.Config{})
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `INSERT INTO ctrlz.locations (id, wire_id, country_code, city) VALUES ($1, 2, 'NL', 'Amsterdam')`, seedLoc2)
	// B's Default Rule redirects to the second location; A's stays on the seed's first.
	r.env.Exec(t, `UPDATE ctrlz.profile_options SET default_target_location_id = $2 WHERE profile_id = $1`, b.Profile, seedLoc2)
	// The first location is on node 1 only; the second on both.
	r.config(seedNode1, seedLoc1, "de-1")
	r.config(seedNode1, seedLoc2, "nl-1")
	r.config(seedNode2, seedLoc2, "nl-2")
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)

	id := r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	if n := r.runOnce(); n != 1 {
		t.Fatalf("ran %d jobs", n)
	}
	if state, _ := r.job(id); state != "done" {
		t.Fatalf("job state %s", state)
	}
	if !r.defaultFlag(a.Profile) {
		t.Error("A's Default Rule to a location on one node only was not flagged")
	}
	if r.defaultFlag(b.Profile) {
		t.Error("B's Default Rule to a location on both nodes was flagged")
	}
	for _, p := range []any{a.Profile, b.Profile} {
		if r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE aggregate_type = 'profile' AND aggregate_id = $1`, p) == 0 {
			t.Errorf("profile %v holds a location target and was not marked", p)
		}
	}

	// The first location comes to node 2: A's flag is cleared, B's profile is judged again and stays clear.
	r.config(seedNode2, seedLoc1, "de-2")
	r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	r.runOnce()
	if r.defaultFlag(a.Profile) || r.defaultFlag(b.Profile) {
		t.Error("a flag stayed after the location was on both nodes")
	}

	// And leaves again: flagged again, for A only (B does not use it).
	r.env.Exec(t, `DELETE FROM ctrlz.node_location_configs WHERE node_id = $1 AND tag = 'de-2'`, seedNode2)
	r.queue(adminjobs.KindLocationsChanged, map[string]string{})
	r.runOnce()
	if !r.defaultFlag(a.Profile) || r.defaultFlag(b.Profile) {
		t.Error("the flag did not follow the location back out")
	}
}
