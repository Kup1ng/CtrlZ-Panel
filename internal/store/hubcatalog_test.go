package store_test

import (
	"bytes"
	"sort"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The statements of hubcatalog.go, the geosite join of hubctl.go and NodesWithoutCatalog of nodes_routes.go through each role's own login, against the
// migrated schema. Container tests: they run on GitHub (D69).

func hashesOf(fs []store.HubCatalogFile) []string {
	var out []string
	for _, f := range fs {
		out = append(out, string(f.Hash))
	}
	sort.Strings(out)
	return out
}

// p6-catalog 11.2: the hub is told the files of the current, the previous and the retired versions, and of no staged or failed one.
func TestHubCatalogServedListsTheVersionsANodeMayStillAskFor(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)

	if got, err := hub.HubCatalogServed(ctx); err != nil || got.Released != 0 || len(got.Files) != 0 {
		t.Fatalf("an empty catalogue: %+v %v", got, err)
	}
	var retired, previous, current, staged int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		mk := func(name string) int64 {
			v := stage(t, g, "schedule")
			if err := g.CatalogFilterTableAdd(v, "ads-trackers", "strict", digest(name+"/t"), 10, 2); err != nil {
				t.Fatal(err)
			}
			if err := g.CatalogFileAdd(v, "service", digest(name+"/s"), 5, 1); err != nil {
				t.Fatal(err)
			}
			return v
		}
		retired = mk("r")
		previous = mk("p")
		current = mk("c")
		for _, v := range []int64{retired, previous, current} {
			if _, err := g.CatalogRelease(v, false); err != nil {
				t.Fatal(err)
			}
		}
		// Each release moves current to previous and previous to retired, so three releases leave one of each.
		staged = mk("s")
		return nil
	})
	got, err := hub.HubCatalogServed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Released != current {
		t.Fatalf("released %d, want %d", got.Released, current)
	}
	var want []string
	for _, n := range []string{"r", "p", "c"} {
		want = append(want, string(digest(n+"/t")), string(digest(n+"/s")))
	}
	sort.Strings(want)
	have := hashesOf(got.Files)
	if len(have) != len(want) {
		t.Fatalf("%d files, want %d", len(have), len(want))
	}
	for i := range want {
		if have[i] != want[i] {
			t.Fatalf("file %d differs", i)
		}
	}
	for _, f := range got.Files {
		if bytes.Equal(f.Hash, digest("s/t")) || bytes.Equal(f.Hash, digest("s/s")) {
			t.Fatalf("a file of the staged version %d is served", staged)
		}
		if f.Version == staged || f.Size <= 0 {
			t.Fatalf("file %+v", f)
		}
	}
}

// A version a compensation took out of use is not served: its tables were never released, or the release was undone.
func TestHubCatalogServedDropsAFailedVersion(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)
	global(t, ctx, worker, func(g store.GlobalTx) error {
		v := stage(t, g, "schedule")
		if err := g.CatalogFileAdd(v, "service", digest("f"), 5, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := g.CatalogRelease(v, false); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if got, err := hub.HubCatalogServed(ctx); err != nil || len(got.Files) != 1 {
		t.Fatalf("before: %+v %v", got, err)
	}
	if err := db.Exec(ctx, `UPDATE ctrlz.catalog_versions SET state = 'failed' WHERE state = 'current'`); err != nil {
		t.Skipf("a failed state is not set by hand here: %v", err)
	}
	got, err := hub.HubCatalogServed(ctx)
	if err != nil || len(got.Files) != 0 || got.Released != 0 {
		t.Fatalf("after: %+v %v", got, err)
	}
}

func (f *fixture) ruleRow(t *testing.T, node uuid.UUID, pos int, typ, value, group string, final bool) {
	t.Helper()
	var v any = value
	if value == "" {
		v = nil
	}
	if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.node_resolver_rules (node_id, position, match_type, match_value, target_group, final_default) VALUES ($1, $2, $3, $4, $5, $6)`,
		node, pos, typ, v, group, final); err != nil {
		t.Fatal(err)
	}
}

// p6-catalog 11.4: the config read gives the wire id of the service a geosite rule names, in the same snapshot, and 0 for every other rule. Two nodes with
// the same slug read their own rows: nothing crosses.
func TestHubConfigRulesCarryTheServiceWireOfAGeositeSlug(t *testing.T) {
	f := newFixture(t)
	hub := f.db.Store(f.ctx, t, store.RoleHub)
	var slug string
	var wire int64
	if err := f.db.Scan(f.ctx, `SELECT slug, wire_id FROM ctrlz.catalog_service ORDER BY wire_id LIMIT 1`, nil, &slug, &wire); err != nil {
		t.Fatal(err)
	}
	// A service that carries the slug "ir" (the check gate refuses one, N2-r1-4) must still not take geosite:ir over as its tag.
	if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.catalog_service (slug, wire_id, category_id, name_en, name_fa)
		SELECT 'ir', 65535, category_id, 'ir', 'ir' FROM ctrlz.catalog_service LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	f.ruleRow(t, p4bNode1, 1, "geosite", "geosite:"+slug, "world", false)
	f.ruleRow(t, p4bNode1, 2, "geosite", "geosite:ir", "ir", false)
	f.ruleRow(t, p4bNode1, 3, "geosite", "geosite:no-such-service", "ir", false)
	f.ruleRow(t, p4bNode1, 4, "domain", "geosite:"+slug, "ir", false) // not a geosite rule: the join must not touch it
	f.ruleRow(t, p4bNode1, 9, "domain", "", "world", true)
	f.ruleRow(t, p4bNode2, 1, "geosite", "geosite:"+slug, "ir", false)

	r, err := hub.HubConfigLoad(f.ctx, p4bNode1)
	if err != nil || !r.Found {
		t.Fatalf("load: %+v %v", r, err)
	}
	if len(r.Rules) != 5 {
		t.Fatalf("%d rules, want 5 (the join must neither lose nor multiply rows)", len(r.Rules))
	}
	for i, want := range []uint32{uint32(wire), 0, 0, 0, 0} {
		if r.Rules[i].ServiceWire != want {
			t.Errorf("rule %d: service wire %d, want %d", i, r.Rules[i].ServiceWire, want)
		}
	}
	if r2, err := hub.HubConfigLoad(f.ctx, p4bNode2); err != nil || len(r2.Rules) != 1 || r2.Rules[0].ServiceWire != uint32(wire) {
		t.Fatalf("the other node: %+v %v", r2.Rules, err)
	}
}

func (f *fixture) setCatalogVersion(t *testing.T, node uuid.UUID, v string) {
	t.Helper()
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET version_info = jsonb_build_object('catalog_version', $2::numeric) WHERE id = $1`, node, v); err != nil {
		t.Fatal(err)
	}
}

// p6-catalog 11.3: a node that reports no catalogue version is listed only while a version is current; a node on a version is never listed; an
// unknown node is not listed; a version number above bigint reads as a number.
func TestNodesWithoutCatalog(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	missing := func() []uuid.UUID {
		var out []uuid.UUID
		global(t, f.ctx, admin, func(g store.GlobalTx) error {
			var err error
			out, err = g.NodesWithoutCatalog(p4bNode1, p4bNode2, uuid.New())
			return err
		})
		return out
	}
	// No version is current: nobody lacks anything.
	if got := missing(); len(got) != 0 {
		t.Fatalf("no current version, yet %v", got)
	}
	global(t, f.ctx, worker, func(g store.GlobalTx) error {
		v := stage(t, g, "schedule")
		_, err := g.CatalogRelease(v, false)
		return err
	})
	f.setCatalogVersion(t, p4bNode2, "1700000000")
	f.setCatalogVersion(t, p4bNode1, "0")
	if got := missing(); len(got) != 1 || got[0] != p4bNode1 {
		t.Fatalf("missing %v, want node 1 only", got)
	}
	f.setCatalogVersion(t, p4bNode1, "99999999999999999999999")
	if got := missing(); len(got) != 0 {
		t.Fatalf("a key above bigint read as missing: %v", got)
	}
	// A node that never reported anything has no key at all.
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET version_info = '{}' WHERE id = $1`, p4bNode1); err != nil {
		t.Fatal(err)
	}
	if got := missing(); len(got) != 1 || got[0] != p4bNode1 {
		t.Fatalf("a node that never reported: %v", got)
	}
}
