package api

import "testing"

// D99: the list of a profile's services and the list of its filters say whether a service catalogue is current, so the panel can
// tell the tenant that what it saved acts on DNS only after the operator publishes one. The flag is global: it is the same for every
// tenant, and no row or count of another tenant is in it. Drop the CatalogPublished read of either handler and the flag is false
// with a catalogue current; read it per tenant and the second tenant disagrees with the first.
func TestProfileListsSayWhetherACatalogueIsCurrent(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := func() *client { return f.fresh(A.Tenant, A.User) }
	b := func() *client { return f.fresh(B.Tenant, B.User) }
	pa := a().mustProfile("Catalogue flag A", "custom")
	pb := b().mustProfile("Catalogue flag B", "custom")

	// No catalogue may be current when the test starts: the ones that are go to previous and come back afterwards. The table holds one previous
	// at most (migration 0121), so one that is there goes to retired first and returns last.
	var current, previous []int64
	f.env.Scan(t, `SELECT COALESCE(array_agg(version), '{}') FROM ctrlz.catalog_versions WHERE state = 'current'`, nil, &current)
	f.env.Scan(t, `SELECT COALESCE(array_agg(version), '{}') FROM ctrlz.catalog_versions WHERE state = 'previous'`, nil, &previous)
	f.env.Exec(t, `UPDATE ctrlz.catalog_versions SET state = 'retired' WHERE state = 'previous'`)
	f.env.Exec(t, `UPDATE ctrlz.catalog_versions SET state = 'previous' WHERE state = 'current'`)
	t.Cleanup(func() {
		f.env.Exec(t, `DELETE FROM ctrlz.catalog_versions WHERE version = 990001`)
		f.env.Exec(t, `UPDATE ctrlz.catalog_versions SET state = 'current' WHERE version = ANY($1)`, current)
		f.env.Exec(t, `UPDATE ctrlz.catalog_versions SET state = 'previous' WHERE version = ANY($1)`, previous)
	})

	type flag struct {
		CatalogPublished bool `json:"catalog_published"`
	}
	read := func(c func() *client, id string, what string) bool {
		t.Helper()
		var out flag
		c().get("/profiles/"+id+"/"+what).want(200, "").json(&out)
		return out.CatalogPublished
	}
	for _, what := range []string{"services", "filters"} {
		if read(a, pa.ID.String(), what) || read(b, pb.ID.String(), what) {
			t.Fatalf("%s: catalog_published is true while no catalogue is current", what)
		}
	}

	f.env.Exec(t, `INSERT INTO ctrlz.catalog_versions (version, key, sysnames_version, state) VALUES (990001, decode(repeat('04', 16), 'hex'), 1, 'current')`)
	for _, what := range []string{"services", "filters"} {
		if !read(a, pa.ID.String(), what) || !read(b, pb.ID.String(), what) {
			t.Fatalf("%s: catalog_published is false while a catalogue is current", what)
		}
	}
}
