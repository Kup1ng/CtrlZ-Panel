package importer

import (
	"reflect"
	"sort"
	"testing"
	"testing/fstest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// protectedRows reads catalog_protected_domains as the fake keeps it: pattern to origin. The release is the only writer, so this is what a node and the
// admin page would read after it.
func protectedRows(r *rig) map[string]string {
	out := map[string]string{}
	for p, row := range r.db.protected {
		out[p] = row.Origin
	}
	return out
}

// baseWithProtected is baseMap with its own protected.txt.
func baseWithProtected(text string) fstest.MapFS {
	f := baseMap()
	f[base.FileProtected] = &fstest.MapFile{Data: []byte(text)}
	return f
}

// T-157 (a), spec 6.3: a release fills catalog_protected_domains from the base protected.txt (origin base) and the admin's protected adds (origin admin),
// and removes a row that left the base but keeps the admin's. A name both hold takes the admin origin, so the base dropping it later does not unprotect a
// name the admin put there. Mutations that fail this: desiredList ignoring ProtectedAdd, or marking every row base; diffList not returning the removals;
// the release dropping the CatalogProtectedRemove call (the dropped base name would stay).
func TestReleaseFillsAndTrimsTheProtectedRowsWithTheirOrigins(t *testing.T) {
	r := newRig(t, baseWithProtected("shaparak.ir\nbank.example\nshared.example\n"))
	r.db.overrides = append(r.db.overrides,
		ov("protected", "admin-only.example", "add", nil),
		ov("protected", "shared.example", "add", nil))
	r.step()
	want := map[string]string{
		"shaparak.ir":        "base",
		"bank.example":       "base",
		"shared.example":     "admin",
		"admin-only.example": "admin",
	}
	if got := protectedRows(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("protected rows after the first release = %v, want %v", got, want)
	}

	// The next base lacks bank.example and shared.example. The first row must go; the admin's two must stay, whatever the base holds.
	dropBase(t, r, baseWithProtected("shaparak.ir\n"))
	want = map[string]string{
		"shaparak.ir":        "base",
		"shared.example":     "admin",
		"admin-only.example": "admin",
	}
	if got := protectedRows(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("protected rows after a base without bank.example = %v, want %v", got, want)
	}

	// The admin undoes both adds: admin-only.example goes, and shared.example is no longer in the base either, so it goes too.
	r.db.overrides = nil
	r.db.now = r.db.now.Add(2 * 3600e9)
	r.cat.lastHourly.Add(-2 * 3600 * 1e9)
	r.step()
	got := protectedRows(r)
	var names []string
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, []string{"shaparak.ir"}) || got["shaparak.ir"] != "base" {
		t.Fatalf("protected rows after the admin undid both adds = %v, want only shaparak.ir (base)", got)
	}
}

// T-157 (9.2): the admin can remove a base name from the protected list (override target `protected`, op `remove`). The loader of overrides.go maps the op
// to build.ProtectedRemove, and the release acts on it twice: the row leaves catalog_protected_domains, and the names the base protected stop being
// dropped from the filter tables. Only ApplyOverrides had a test of its own (build_test.go), so a loader that ignored `remove` would leave the removed
// base name in the table and keep dropping its entries, and every other test would pass.
//
// Base protects p1 and p2; the admin removes p2 and adds p3. The nocoin list carries p1, p2, a name under p2, an ordinary name and p3. Protected after:
// p1 (base) and p3 (admin); the table of crypto/standard keeps p2, the name under it and the ordinary name (3 of 5; with the remove ignored p2 and its
// child would be dropped as well, 1 of 5).
//
// Mutations: the `remove` case of the loader deleted (the row p2 stays and the table has 1 entry); the release ignoring ProtectedRemove (the row stays).
func TestAnAdminRemoveOfABaseProtectedNameTakesItOutOfTheRowsAndTheFilterDrops(t *testing.T) {
	r := newRig(t, baseWithProtected("p1.example\np2.example\n"))
	r.db.overrides = append(r.db.overrides,
		ov("protected", "p2.example", "remove", nil),
		ov("protected", "p3.example", "add", nil))
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0,
		"0.0.0.0 p1.example\n0.0.0.0 p2.example\n0.0.0.0 under.p2.example\n0.0.0.0 ordinary.example\n0.0.0.0 p3.example\n"))
	cur := currentOf(r.db)
	if cur == 0 {
		t.Fatalf("no version was released")
	}
	if got, want := protectedRows(r), (map[string]string{"p1.example": "base", "p3.example": "admin"}); !reflect.DeepEqual(got, want) {
		t.Fatalf("protected rows = %v, want %v", got, want)
	}
	var entries int64 = -1
	for _, tb := range r.db.tables[cur] {
		if tb.Filter == "crypto" && tb.Mode == "standard" {
			entries = tb.Entries
		}
	}
	if entries != 3 {
		t.Errorf("crypto/standard holds %d entries, want 3 (p1 and p3 dropped; p2, the name under it and the ordinary one kept)", entries)
	}
}
