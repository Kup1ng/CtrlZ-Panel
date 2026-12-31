package adminjobs_test

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/adminjobs"
)

// T-064: the flag columns of every table a target lives in (p4b-proxy 6.3). The older test of locations_changed covers the Default Rule
// that redirects to a named location; these cover the other three tables, a service whose catalog row limits its regions, the Auto
// and Random targets on an empty set (the CASE branches of the statements in store/locflags.go), each flag both set and cleared, and
// that a statement bounded by one tenant and one profile touches nothing else.

// flagMap reads every location_unavailable column of a tenant as "kind:name" -> value. One string comes back from the database, so the
// rig needs no multi-row reader.
func (r *rig) flagMap(tenant uuid.UUID) map[string]bool {
	r.t.Helper()
	var s string
	err := r.env.DB.Scan(r.env.Ctx, `SELECT COALESCE(string_agg(k || '=' || v::text, ',' ORDER BY k), '') FROM (
  SELECT 'rule:' || rule_key AS k, location_unavailable AS v FROM ctrlz.rules WHERE tenant_id = $1
  UNION ALL SELECT 'folder:' || name, location_unavailable FROM ctrlz.rule_folders WHERE tenant_id = $1
  UNION ALL SELECT 'service:' || service_slug, location_unavailable FROM ctrlz.profile_services WHERE tenant_id = $1
  UNION ALL SELECT 'default:' || p.name, o.default_location_unavailable FROM ctrlz.profile_options o JOIN ctrlz.profiles p ON p.tenant_id = o.tenant_id AND p.id = o.profile_id WHERE o.tenant_id = $1
) x`, []any{tenant}, &s)
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string]bool{}
	for _, kv := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v == "true"
		}
	}
	return out
}

func (r *rig) wantFlags(phase string, tenant uuid.UUID, want map[string]bool) {
	r.t.Helper()
	got := r.flagMap(tenant)
	if !maps.Equal(got, want) {
		var diff []string
		for k, w := range want {
			if g, ok := got[k]; !ok || g != w {
				diff = append(diff, fmt.Sprintf("%s: got %v (present %v), want %v", k, g, ok, w))
			}
		}
		for k := range got {
			if _, ok := want[k]; !ok {
				diff = append(diff, k+": a row nobody expected")
			}
		}
		r.t.Errorf("%s: flags differ:\n  %s", phase, strings.Join(diff, "\n  "))
	}
}

func (r *rig) rule(tenant, profile any, key, action string, kind, loc any, flag bool) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action, target_kind, target_location_id, location_unavailable)
VALUES ($1, $2, $3, 'domain', $4, $5, $6, $7)`, tenant, profile, key, action, kind, loc, flag)
}

func (r *rig) folder(tenant, profile any, name string, action, kind, loc any, flag bool) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.rule_folders (tenant_id, profile_id, name, action, target_kind, target_location_id, location_unavailable)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, tenant, profile, name, action, kind, loc, flag)
}

func (r *rig) service(tenant, profile any, slug string, kind, loc any, flag bool) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.profile_services (tenant_id, profile_id, service_slug, action, target_kind, target_location_id, location_unavailable)
VALUES ($1, $2, $3, 'redirect', $4, $5, $6)`, tenant, profile, slug, kind, loc, flag)
}

func (r *rig) defaultTarget(tenant, profile any, kind any, flag bool) {
	r.t.Helper()
	r.env.Exec(r.t, `INSERT INTO ctrlz.profile_options (tenant_id, profile_id, default_action, default_target_kind, default_location_unavailable) VALUES ($1, $2, 'redirect', $3, $4)`,
		tenant, profile, kind, flag)
}

// The set of a profile moves through four states, and in each the flag of every row of tenant A is checked in full (a stray flag on a row
// nobody expected fails too). Rows start with the wrong value on purpose in both directions, so the first run both sets and clears.
//
//	1: Frankfurt (DE) only on node 1, Amsterdam (NL) on both          set {NL}
//	2: Frankfurt on both too                                          set {DE, NL}
//	3: node 2 has no config at all                                    set {}
//	4: node 2 has both again                                          set {DE, NL}
//
// youtube is limited to NL by its catalog row, plex-tv to FR (so its set is always empty), the others have no limit.
func TestLocationsChangedFlagColumnsOfRulesFoldersServicesAndEmptySets(t *testing.T) {
	r := newRig(t, adminjobs.Config{})
	a, b := r.env.A, r.env.B
	r.env.Exec(t, `INSERT INTO ctrlz.locations (id, wire_id, country_code, city) VALUES ($1, 2, 'NL', 'Amsterdam')`, seedLoc2)
	r.env.Exec(t, `UPDATE ctrlz.catalog_service SET allowed_regions = '{NL}' WHERE slug = 'youtube'`)
	r.env.Exec(t, `UPDATE ctrlz.catalog_service SET allowed_regions = '{FR}' WHERE slug = 'plex-tv'`)
	r.config(seedNode1, seedLoc1, "de-1")
	r.config(seedNode1, seedLoc2, "nl-1")
	r.config(seedNode2, seedLoc2, "nl-2")

	// Tenant A: the seed's rows stay (a rule to an address, a folder with no action of its own, the Default Rule to Frankfurt on the
	// first profile) and these are added.
	p3 := uuid.Must(uuid.NewV7())
	r.env.Exec(t, `INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES ($1, $2, 'three')`, a.Tenant, p3)
	r.defaultTarget(a.Tenant, a.Profile2, "auto", false)
	r.defaultTarget(a.Tenant, p3, "random", true) // wrong: a non-empty set
	redirect := "redirect"
	r.rule(a.Tenant, a.Profile, "r-de", redirect, "location", seedLoc1, false)
	r.rule(a.Tenant, a.Profile, "r-nl", redirect, "location", seedLoc2, true) // wrong
	r.rule(a.Tenant, a.Profile, "r-auto", redirect, "auto", nil, false)
	r.rule(a.Tenant, a.Profile, "r-random", redirect, "random", nil, true) // wrong
	r.rule(a.Tenant, a.Profile, "r-block", "block", nil, nil, true)        // wrong: no target
	r.folder(a.Tenant, a.Profile, "f-de", redirect, "location", seedLoc1, false)
	r.folder(a.Tenant, a.Profile, "f-nl", redirect, "location", seedLoc2, true) // wrong
	r.folder(a.Tenant, a.Profile, "f-auto", redirect, "auto", nil, false)
	r.folder(a.Tenant, a.Profile, "f-random", redirect, "random", nil, true) // wrong
	r.folder(a.Tenant, a.Profile, "f-plain", nil, nil, nil, true)            // wrong: no target
	// The seed's youtube row redirects to a host: it becomes a location target limited to NL by the catalog.
	r.env.Exec(t, `UPDATE ctrlz.profile_services SET target_kind = 'location', target_location_id = $3, target_host = NULL WHERE tenant_id = $1 AND profile_id = $2 AND service_slug = 'youtube'`,
		a.Tenant, a.Profile, seedLoc1)
	r.service(a.Tenant, a.Profile, "vimeo", "location", seedLoc1, false)
	r.service(a.Tenant, a.Profile, "plex-tv", "auto", nil, false)
	r.service(a.Tenant, a.Profile, "prime-video", "random", nil, true)      // wrong
	r.service(a.Tenant, a.Profile, "paramount", "location", seedLoc2, true) // wrong

	// Tenant B holds a rule to Frankfurt too. It is judged by the same job, against B's own rows.
	r.rule(b.Tenant, b.Profile, "b-de", redirect, "location", seedLoc1, false)

	base := func(m map[string]bool) map[string]bool {
		out := map[string]bool{
			"rule:example.test": false, "rule:r-de": false, "rule:r-nl": false, "rule:r-auto": false, "rule:r-random": false, "rule:r-block": false,
			"folder:work": false, "folder:f-de": false, "folder:f-nl": false, "folder:f-auto": false, "folder:f-random": false, "folder:f-plain": false,
			"service:youtube": false, "service:vimeo": false, "service:plex-tv": false, "service:prime-video": false, "service:paramount": false,
			"default:one": false, "default:two": false, "default:three": false,
		}
		maps.Copy(out, m)
		return out
	}
	run := func() {
		t.Helper()
		id := r.queue(adminjobs.KindLocationsChanged, map[string]string{})
		if n := r.runOnce(); n != 1 {
			t.Fatalf("ran %d jobs", n)
		}
		if state, _ := r.job(id); state != "done" {
			t.Fatalf("job state %s", state)
		}
	}

	run()
	r.wantFlags("1 (set {NL})", a.Tenant, base(map[string]bool{
		"rule:r-de": true, "folder:f-de": true, "default:one": true,
		"service:youtube": true,                          // Frankfurt is not in the service's own set {NL}
		"service:vimeo":   true, "service:plex-tv": true, // an empty set for Auto, whatever the profile's set is
	}))
	// B's rule is B's: Frankfurt is on one node only for B as well, so it is flagged by B's own judgement, and A's rows did not decide it.
	if got := r.flagMap(b.Tenant)["rule:b-de"]; !got {
		t.Error("tenant B's rule to a location outside the set was not flagged")
	}

	r.config(seedNode2, seedLoc1, "de-2")
	run()
	r.wantFlags("2 (set {DE, NL})", a.Tenant, base(map[string]bool{
		"service:youtube": true, // still: the service allows NL only, so a flag that follows the profile's set would be wrong here
		"service:plex-tv": true,
	}))
	if r.flagMap(b.Tenant)["rule:b-de"] {
		t.Error("tenant B's flag stayed after the location was on both nodes")
	}

	r.env.Exec(t, `DELETE FROM ctrlz.node_location_configs WHERE node_id = $1`, seedNode2)
	run()
	r.wantFlags("3 (empty set)", a.Tenant, base(map[string]bool{
		"rule:r-de": true, "rule:r-nl": true, "rule:r-auto": true, "rule:r-random": true,
		"folder:f-de": true, "folder:f-nl": true, "folder:f-auto": true, "folder:f-random": true,
		"service:youtube": true, "service:vimeo": true, "service:plex-tv": true, "service:prime-video": true, "service:paramount": true,
		"default:one": true, "default:two": true, "default:three": true,
	}))

	r.config(seedNode2, seedLoc2, "nl-2")
	r.config(seedNode2, seedLoc1, "de-2")
	run()
	r.wantFlags("4 (set {DE, NL} again)", a.Tenant, base(map[string]bool{"service:youtube": true, "service:plex-tv": true}))

}

// The statements are bounded by the tenant of the transaction and the profile they are given: naming another tenant's profile changes no
// row of it (the policy and the tenant_id of the statement both hold), and naming one profile leaves the same tenant's other profiles
// alone. A nil set is the empty set.
func TestLocationFlagWritesAreBoundedByTenantAndProfile(t *testing.T) {
	r := newRig(t, adminjobs.Config{})
	a, b := r.env.A, r.env.B
	redirect := "redirect"
	r.rule(a.Tenant, a.Profile, "a-de", redirect, "location", seedLoc1, false)
	r.defaultTarget(a.Tenant, a.Profile2, "auto", false)
	r.rule(b.Tenant, b.Profile, "b-de", redirect, "location", seedLoc1, false)
	r.rule(b.Tenant, b.Profile, "b-auto", redirect, "auto", nil, false)
	r.service(b.Tenant, b.Profile, "vimeo", "location", seedLoc1, false) // on an empty set this row is wrong until B's own run
	w := r.env.Worker(t)
	ctx := r.env.Ctx

	// A transaction of tenant A names B's profile: nothing of B changes, whatever the set.
	var c store.LocFlagCounts
	var moved bool
	err := w.WithTenant(ctx, a.Tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
		if c, err = tx.LocationFlagsApply(b.Profile, nil); err != nil {
			return err
		}
		moved, err = tx.LocationServiceFlag(b.Profile, "vimeo", nil)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Total() != 0 || moved {
		t.Fatalf("tenant A's transaction changed %+v rows and service %v of tenant B's profile", c, moved)
	}
	for k, v := range r.flagMap(b.Tenant) {
		if v {
			t.Errorf("tenant B's %s was flagged by a transaction of tenant A", k)
		}
	}

	// A's own profile 2: its Default Rule (Auto on an empty set) is flagged, and the rows of profile 1 beside it are not.
	err = w.WithTenant(ctx, a.Tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
		c, err = tx.LocationFlagsApply(a.Profile2, nil)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Default != 1 || c.Rules != 0 || c.Folders != 0 {
		t.Fatalf("profile 2 changed %+v, want its Default Rule only", c)
	}
	got := r.flagMap(a.Tenant)
	if !got["default:two"] || got["rule:a-de"] || got["default:one"] {
		t.Errorf("flags after the run on profile 2: %v", got)
	}

	// The same call again changes nothing (the statement writes only a row whose flag differs).
	err = w.WithTenant(ctx, a.Tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
		c, err = tx.LocationFlagsApply(a.Profile2, []uuid.UUID{})
		return err
	})
	if err != nil || c.Total() != 0 {
		t.Fatalf("a repeat changed %+v (%v)", c, err)
	}

	// B's own transaction flags B's two rows and the Default Rule of its first profile (the seed's, to Frankfurt), and A's stay as they were.
	err = w.WithTenant(ctx, b.Tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
		if c, err = tx.LocationFlagsApply(b.Profile, nil); err != nil {
			return err
		}
		moved, err = tx.LocationServiceFlag(b.Profile, "vimeo", nil)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Rules != 2 || c.Default != 1 || !moved {
		t.Fatalf("B's own transaction changed %+v and service %v, want two rules, the Default Rule and the service", c, moved)
	}
	if after := r.flagMap(a.Tenant); after["rule:a-de"] || after["default:one"] {
		t.Errorf("tenant A's rows moved with tenant B's run: %v", after)
	}
}
