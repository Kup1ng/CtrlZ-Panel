//go:build linux

package preview

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// mapped counts the mappings of this process of files under dir, as the kernel lists them.
func mapped(t *testing.T, dir string) int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), dir+"/")
}

// TestAJobMapsItsTablesAndUnmapsThemOnEveryEnd: the tables of a job are mappings of the files while it judges, and none is left after
// it, whatever ended it. Catches: tables read into the heap, a mapping left behind by an end, and an unmap before the last read.
func TestAJobMapsItsTablesAndUnmapsThemOnEveryEnd(t *testing.T) {
	arts, dir := artsIn(t)
	cur, _ := adsVersion(t, arts)
	for name, end := range jobEnds() {
		runToEnd(t, end, func(where string) {
			if n := mapped(t, dir); n != 2 {
				t.Errorf("%s: %d tables mapped at %s", name, n, where)
			}
		}, FileCatalog{Artifacts: arts}, cur)
		if n := mapped(t, dir); n != 0 {
			t.Fatalf("%s: %d mappings left", name, n)
		}
	}
}

// TestARefusedOpenLeavesNothingMapped: the refusals that come after a table was already mapped end that mapping. Catches: an error
// path of Open that returns without unmapping what it mapped before.
func TestARefusedOpenLeavesNothingMapped(t *testing.T) {
	arts, dir := artsIn(t)
	cur, total := adsVersion(t, arts)
	wires := []uint32{policy.FilterWire(1, 1), policy.FilterWire(1, 2)}
	// Damaged behind a sound first table.
	damaged, _ := tableFile(t, arts, 3, 1, "damaged.example")
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(damaged.Hash)), []byte("not the table"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A list table with no entry: everything maps and checks, and the set is refused at the end.
	empty, err := (&gtable.Builder{Kind: gtable.KindNoRedirect, CatalogVersion: 7, Key: testKey}).Build()
	if err != nil {
		t.Fatal(err)
	}
	emptyHash := putBytes(t, arts, empty)
	wrongKind, _ := kindFile(t, arts, gtable.KindService, "no_redirect", 7, gtable.Entry{Name: wireOf("video.example"), Wire: 5})

	cases := map[string]struct {
		cur   store.CatalogVersionRow
		wires []uint32
		max   int64
	}{
		"a damaged second table": {store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{cur.Tables[0], damaged}},
			[]uint32{wires[0], policy.FilterWire(3, 1)}, 0},
		"another version": {store.CatalogVersionRow{Version: 8, Tables: cur.Tables}, wires, 0},
		"a missing file":  {store.CatalogVersionRow{Version: 7, Tables: cur.Tables, Files: []store.CatalogFile{{Kind: "service", Hash: make([]byte, 32)}}}, wires, 0},
		"over the bound":  {cur, wires, total - 1},
		"an empty list":   {store.CatalogVersionRow{Version: 7, Tables: cur.Tables, Files: []store.CatalogFile{{Kind: "no_redirect", Hash: emptyHash}}}, wires, 0},
		"a wrong kind":    {store.CatalogVersionRow{Version: 7, Tables: cur.Tables, Files: []store.CatalogFile{wrongKind}}, wires, 0},
	}
	for name, c := range cases {
		if _, err := openSet(t, FileCatalog{Artifacts: arts, MaxBytes: c.max}, c.cur, c.wires); err == nil {
			t.Fatalf("%s: opened", name)
		}
		if n := mapped(t, dir); n != 0 {
			t.Errorf("%s: %d mappings left", name, n)
		}
	}
	// The descriptors are closed as well, on success too: a mapping holds its file by itself.
	set, release, err := (FileCatalog{Artifacts: arts}).Open(context.Background(), cur, wires)
	if err != nil || set == nil {
		t.Fatal(err)
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if to, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil && strings.HasPrefix(to, dir+"/") {
			t.Errorf("a descriptor of a table is open after Open")
		}
	}
	release()
	release() // a second release finds nothing to end
	if n := mapped(t, dir); n != 0 {
		t.Errorf("%d mappings left after the release", n)
	}
}

// TestOpeningATableDoesNotGrowTheHeapByItsSize: the bytes of a table stay in the files' page cache. TotalAlloc only grows, so a
// collection in the middle cannot hide a buffer. The table is about 5 MB and Open itself allocates a few kilobytes, which leaves a
// margin no other work of the test process reaches. Catches: a table read whole into the heap, or copied out of its mapping.
func TestOpeningATableDoesNotGrowTheHeapByItsSize(t *testing.T) {
	const entries = 1 << 19
	arts, dir := artsIn(t)
	es := make([]gtable.Entry, entries)
	for i := range es {
		n := names.MustString(fmt.Sprintf("n%d.example", i))
		es[i] = gtable.Entry{Name: append([]byte(nil), n.Wire()...)}
	}
	data, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: 7, Key: testKey, Entries: es}).Build()
	if err != nil {
		t.Fatal(err)
	}
	size := uint64(len(data))
	cur := store.CatalogVersionRow{Version: 7, Tables: []store.CatalogTableRow{{FilterWire: 1, ModeWire: 1, Hash: putBytes(t, arts, data)}}}
	es, data = nil, nil
	runtime.GC()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	set, release, err := (FileCatalog{Artifacts: arts}).Open(context.Background(), cur, []uint32{policy.FilterWire(1, 1)})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if set.Cat.Filters[policy.FilterWire(1, 1)].Count() != entries || mapped(t, dir) != 1 {
		t.Fatalf("%d entries in %d mappings", set.Cat.Filters[policy.FilterWire(1, 1)].Count(), mapped(t, dir))
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > size/4 {
		t.Errorf("Open allocated %d bytes for a table of %d", grew, size)
	}
}

// TestATableTruncatedUnderAJobEndsTheJobNotTheProcess: no writer of the tree shortens a published file, and if one did, the job's
// next read of the mapping is a fault. It must be a panic, which Run ends as `internal`, and not a SIGBUS that ends the worker: then
// this test binary would die here. Catches: a job that reads a mapping without mmapfile.PanicOnFault, and a mapping left behind.
func TestATableTruncatedUnderAJobEndsTheJobNotTheProcess(t *testing.T) {
	arts, dir := artsIn(t)
	cur, _ := adsVersion(t, arts)
	cut := false
	panicked := runToEnd(t, func(*watchingReader) {}, func(where string) {
		// "names" is before the first name is judged.
		if where != "names" || cut {
			return
		}
		cut = true
		for _, row := range cur.Tables {
			if err := os.Truncate(filepath.Join(dir, hex.EncodeToString(row.Hash)), 0); err != nil {
				t.Fatal(err)
			}
		}
	}, FileCatalog{Artifacts: arts}, cur)
	if !cut || !panicked {
		t.Fatalf("truncated %v, panicked %v", cut, panicked)
	}
	if n := mapped(t, dir); n != 0 {
		t.Errorf("%d mappings left", n)
	}
	// Run is what recovers it.
	r := fileRunner(t, &fakeReader{acc: access()}, FileCatalog{Artifacts: arts})
	if _, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), cur); !errors.Is(err, ErrCatalog) {
		t.Fatalf("the files are empty now: %v", err)
	}
}
