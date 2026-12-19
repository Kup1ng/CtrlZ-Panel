package importer

import (
	"reflect"
	"sort"
	"testing"
	"testing/fstest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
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
