package dbtest

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/periodic"
)

// The job that gives a block root to the accounts that had a Redirect through a location before the writers made one (p4b-proxy
// 6.5). Each place a destination is stored counts, alone; a Redirect to an address or a host name does not.
func TestBlockRootsJobMakesARootForEveryPlaceARedirectThroughALocationIsStored(t *testing.T) {
	const loc = "00000000-0000-7000-8000-0000000000a1" // the seed's Frankfurt
	// The seed gives each tenant a rule to an address, a service to a host name, a folder with no action and a Default Rule to a
	// location. Without the last there is nothing that goes through a location.
	const noDefault = `UPDATE ctrlz.profile_options SET default_action = 'bypass', default_target_kind = NULL, default_target_location_id = NULL WHERE tenant_id = $1`
	for _, c := range []struct {
		name, store string
	}{
		// Each case fails when its own EXISTS of the statement is left out.
		{"a rule", `UPDATE ctrlz.rules SET target_kind = 'auto', target_ipv4 = NULL WHERE tenant_id = $1`},
		{"a folder", `UPDATE ctrlz.rule_folders SET action = 'redirect', target_kind = 'random' WHERE tenant_id = $1`},
		{"a service", `UPDATE ctrlz.profile_services SET target_kind = 'location', target_location_id = '` + loc + `', target_host = NULL WHERE tenant_id = $1`},
		{"the Default Rule", `UPDATE ctrlz.profile_options SET default_action = 'redirect', default_target_kind = 'location', default_target_location_id = '` + loc + `' WHERE tenant_id = $1`},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			a, b := r.env.A, r.env.B
			r.env.Exec(t, `DELETE FROM ctrlz.block_roots`)
			r.env.Exec(t, noDefault, a.Tenant)
			r.env.Exec(t, noDefault, b.Tenant)
			roots := func(tenant any) int {
				return r.count(`SELECT count(*) FROM ctrlz.block_roots WHERE tenant_id = $1`, tenant)
			}

			// Addresses and host names alone: no account gets a root. Fails if the statement counts every Redirect.
			r.run(periodic.JobBlockRoots)
			if roots(a.Tenant) != 0 || roots(b.Tenant) != 0 {
				t.Fatalf("a Redirect to an address or a host name made a root: A %d, B %d", roots(a.Tenant), roots(b.Tenant))
			}

			// Only B stores one. Fails if the statement looks at the rows of every tenant and not of the one it inserts for.
			r.env.Exec(t, c.store, b.Tenant)
			r.run(periodic.JobBlockRoots)
			if roots(a.Tenant) != 0 {
				t.Error("the Redirect of B made a root for A")
			}
			if roots(b.Tenant) != 1 {
				t.Fatalf("roots of B = %d, want 1", roots(b.Tenant))
			}
			// The row is empty: the hub, which holds block_root_key, is the only one that fills it.
			if r.count(`SELECT count(*) FROM ctrlz.block_roots WHERE cert_der IS NOT NULL OR spki_sha256 IS NOT NULL`) != 0 {
				t.Error("the job wrote certificate material")
			}

			// A second run changes nothing, and does not fail on the row that is there.
			r.run(periodic.JobBlockRoots)
			if roots(b.Tenant) != 1 || roots(a.Tenant) != 0 {
				t.Errorf("after a second run: A %d, B %d", roots(a.Tenant), roots(b.Tenant))
			}
		})
	}
}
