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
	// Mutation: the code of a result too large, whose text tells the user to try a shorter period.
	if e := mapErr(context.Background(), err); e.status != store.PreviewFailed || e.code != ErrCatalogTooBig {
		t.Fatalf("the end is %+v", e)
	}
	// A table with no file is a damaged catalog, not a large one.
	missing := store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{{FilterWire: 1, ModeWire: 1, Hash: make([]byte, 32)}}}
	if _, err := (FileCatalog{Artifacts: arts}).Open(context.Background(), missing, wires[:1]); !errors.Is(err, ErrCatalog) || errors.Is(err, ErrCatalogTooLarge) {
		t.Fatalf("a missing file: %v", err)
	}
}

func wireOf(s string) []byte {
	n := names.MustString(s)
	return append([]byte(nil), n.Wire()...)
}

// kindFile writes a service or never-proxied table into the store and names it in a file row of the version (the rows the importer writes
// for kinds 2 and 4, p6-catalog 3.2).
func kindFile(t *testing.T, arts *compiler.DirArtifacts, kind gtable.Kind, row string, version uint64, e gtable.Entry) (store.CatalogFile, int) {
	t.Helper()
	data, err := (&gtable.Builder{Kind: kind, CatalogVersion: version, Key: testKey, Entries: []gtable.Entry{e}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if err := arts.Put(sum[:], data); err != nil {
		t.Fatal(err)
	}
	return store.CatalogFile{Kind: row, Hash: sum[:], Size: int64(len(data)), Entries: 1}, len(data)
}

// TestThePreviewOpensTheServiceAndNeverProxiedTablesOfItsVersion is T-154 on the real tables: a version's service and never-proxied files
// are in the catalogue the job judges with (a Block Service rule and a Redirect that acts as Bypass depend on them), they count against
// the memory bound with the filter tables, the category file is left alone, and a table of another version, of the wrong kind or missing
// from the store is the end of a damaged catalogue.
func TestThePreviewOpensTheServiceAndNeverProxiedTablesOfItsVersion(t *testing.T) {
	arts, err := compiler.NewDirArtifacts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f, nf := tableFile(t, arts, 1, 1, "ads.example")
	svc, ns := kindFile(t, arts, gtable.KindService, "service", 7, gtable.Entry{Name: wireOf("video.example"), Wire: 5})
	nr, nn := kindFile(t, arts, gtable.KindNoRedirect, "no_redirect", 7, gtable.Entry{Name: wireOf("shop.example")})
	// A category file that is not in the store at all: it must never be asked for.
	cat := store.CatalogFile{Kind: "category", Hash: make([]byte, 32), Size: 1 << 30}
	cur := store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{f}, Files: []store.CatalogFile{cat, svc, nr}}
	wires := []uint32{policy.FilterWire(1, 1)}

	got, err := (FileCatalog{Artifacts: arts}).Open(context.Background(), cur, wires)
	if err != nil {
		t.Fatal(err)
	}
	if got.Cat.Services == nil || got.Cat.NoRedirect == nil || got.Cat.Category != nil {
		t.Fatalf("services %v, never-proxied %v, category %v", got.Cat.Services != nil, got.Cat.NoRedirect != nil, got.Cat.Category != nil)
	}
	// The never-proxied predicate is the list's own: the listed name and a name under it are Iranian, another name is not (a catalogue
	// with no list would answer true for every name).
	for name, want := range map[string]bool{"shop.example": true, "www.shop.example": true, "other.example": false} {
		if gotIR := neverProxied(got)(names.MustString(name)); gotIR != want {
			t.Errorf("never proxied %s = %v, want %v", name, gotIR, want)
		}
	}

	// The two files count against the bound with the filter table.
	if _, err := (FileCatalog{Artifacts: arts, MaxBytes: int64(nf + ns + nn)}).Open(context.Background(), cur, wires); err != nil {
		t.Fatalf("a catalogue at the bound does not open: %v", err)
	}
	if _, err := (FileCatalog{Artifacts: arts, MaxBytes: int64(nf + ns + nn - 1)}).Open(context.Background(), cur, wires); !errors.Is(err, ErrCatalogTooLarge) {
		t.Fatalf("a catalogue over the bound with the service and never-proxied files: %v", err)
	}

	// A file of another version, a file of the wrong kind and a file the store lacks are each a damaged catalogue, not a smaller one.
	other, _ := kindFile(t, arts, gtable.KindService, "service", 6, gtable.Entry{Name: wireOf("video.example"), Wire: 5})
	swapped := svc
	swapped.Kind = "no_redirect"
	for name, files := range map[string][]store.CatalogFile{
		"another version": {other},
		"wrong kind":      {swapped},
		"missing":         {{Kind: "service", Hash: make([]byte, 32), Size: 10}},
	} {
		bad := store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{f}, Files: files}
		if _, err := (FileCatalog{Artifacts: arts}).Open(context.Background(), bad, wires); !errors.Is(err, ErrCatalog) || errors.Is(err, ErrCatalogTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
