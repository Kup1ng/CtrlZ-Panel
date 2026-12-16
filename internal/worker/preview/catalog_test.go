package preview

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// tableFile writes a filter table of the given suffixes into the store and names it in a row of the version.
func tableFile(t *testing.T, arts *compiler.DirArtifacts, filterWire, modeWire uint16, domains ...string) (store.CatalogTableRow, int) {
	t.Helper()
	var es []gtable.Entry
	for _, d := range domains {
		n := names.MustString(d)
		es = append(es, gtable.Entry{Name: append([]byte(nil), n.Wire()...)})
	}
	data, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: 7, Key: testKey, Entries: es}).Build()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if err := arts.Put(sum[:], data); err != nil {
		t.Fatal(err)
	}
	return store.CatalogTableRow{FilterWire: filterWire, ModeWire: modeWire, Hash: sum[:]}, len(data)
}

// TestTheTablesOfAPreviewAreBoundedBeforeAnyIsRead: the sum of the files the job needs is judged from their sizes, a table no profile
// uses does not count, and a set over the bound is the end `too_large`, not a worker that the memory limit kills.
func TestTheTablesOfAPreviewAreBoundedBeforeAnyIsRead(t *testing.T) {
	arts, err := compiler.NewDirArtifacts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, na := tableFile(t, arts, 1, 1, "ads.example")
	b, nb := tableFile(t, arts, 1, 2, "ads.example", "track.example")
	c, _ := tableFile(t, arts, 2, 1, "unused.example")
	cur := store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{a, b, c}}
	wires := []uint32{policy.FilterWire(1, 1), policy.FilterWire(1, 2)}

	if _, err := (FileCatalog{Artifacts: arts, MaxBytes: int64(na + nb)}).Open(context.Background(), cur, wires); err != nil {
		t.Fatalf("a set at the bound does not open (the unused table must not count): %v", err)
	}
	_, err = FileCatalog{Artifacts: arts, MaxBytes: int64(na + nb - 1)}.Open(context.Background(), cur, wires)
	if !errors.Is(err, ErrCatalogTooLarge) {
		t.Fatalf("a set over the bound: %v", err)
	}
	if e := mapErr(context.Background(), err); e.status != store.PreviewFailed || e.code != ErrTooLarge {
		t.Fatalf("the end is %+v", e)
	}
	// A table with no file is a damaged catalog, not a large one.
	missing := store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{{FilterWire: 1, ModeWire: 1, Hash: make([]byte, 32)}}}
	if _, err := (FileCatalog{Artifacts: arts}).Open(context.Background(), missing, wires[:1]); !errors.Is(err, ErrCatalog) || errors.Is(err, ErrCatalogTooLarge) {
		t.Fatalf("a missing file: %v", err)
	}
}
