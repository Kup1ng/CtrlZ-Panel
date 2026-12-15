package updates_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// Tests of the second review round of O3b: each plants the case the finding names and fails on the code before the fix.

// O3b-r2-4: an old geoip file whose row retention has not yet dropped comes again. It must not reach the importer, which would publish its
// content as the newest version.
func TestAnOldGeoipFileReplayedIsNotImportedAgain(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(202612041201)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	a := k.archive(signv1.Kind_KIND_GEOIP, 202612041201, map[string]string{"country.mmdb": "old"}, 4)
	k.put(a)
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the first import ran %d times", len(imp.calls))
	}
	// Publish made its own rows above the file's row, which stays staged.
	k.db.bundles = append(k.db.bundles, store.Bundle{ID: uuid.New(), Kind: "geoip", Version: 202612041202, State: "previous", SHA256: []byte("p")},
		store.Bundle{ID: uuid.New(), Kind: "geoip", Version: 202612041203, State: "active", SHA256: []byte("q")})
	k.put(a)
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the importer ran %d times: a replayed old file was sent to Publish", len(imp.calls))
	}
	if b, _ := k.db.bundle("geoip", 202612041203); b.State != "active" {
		t.Fatalf("row %+v: the active version moved", b)
	}
	if len(k.inboxNames()) != 0 {
		t.Fatal("the replayed file is left in the inbox")
	}
}

// The same file whose directory was lost is put back, and still not sent to the importer once a newer row exists.
func TestAnOldDataFileWhoseDirectoryWasLostIsRestoredNotImported(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(202612041201)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	a := k.archive(signv1.Kind_KIND_GEOIP, 202612041201, map[string]string{"country.mmdb": "old"}, 4)
	k.put(a)
	k.tick()
	k.db.bundles = append(k.db.bundles, store.Bundle{ID: uuid.New(), Kind: "geoip", Version: 202612041203, State: "active", SHA256: []byte("q")})
	for i := range k.db.bundles {
		if k.db.bundles[i].Version == 202612041201 {
			k.db.bundles[i].State, k.db.bundles[i].ErrorCode = "failed", "files_missing"
		}
	}
	k.put(a)
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the importer ran %d times: an old file restored from files_missing was sent to Publish", len(imp.calls))
	}
	if b, _ := k.db.bundle("geoip", 202612041201); b.State != "staged" || !k.exists("geoip/202612041201/country.mmdb") {
		t.Fatalf("row %+v: the file was not put back", b)
	}
}

// O3b-r2-4: a never-seen file below the highest version is still a rollback.
func TestAnOldGeoipFileWhoseRowIsGoneIsStillARollback(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(1)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.db.bundles = append(k.db.bundles, store.Bundle{ID: uuid.New(), Kind: "geoip", Version: 202612041203, State: "active", SHA256: []byte("q")})
	if err := os.MkdirAll(filepath.Join(k.bundles, "geoip", "202612041203"), 0o755); err != nil {
		t.Fatal(err)
	}
	k.put(k.archive(signv1.Kind_KIND_GEOIP, 202612041201, map[string]string{"country.mmdb": "old"}, 4))
	k.tick()
	if len(imp.calls) != 0 {
		t.Fatal("a file below the highest version of its kind reached the importer")
	}
}

// O3b-r2-3, r2-5: a tree that holds none of the versions the store names stops the worker for that pass. An import cannot write into it,
// so the next start cannot take it for the tree.
func TestAMissingTreeStopsTheWorkerAndNothingIsWrittenInIt(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = []store.Bundle{
		{ID: uuid.New(), Kind: "node", Version: 202612041100, State: "previous"},
		{ID: uuid.New(), Kind: "node", Version: 202612041200, State: "active"},
	}
	name := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "x"}, 0, 1))
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the pass over a tree that is not the tree reports nothing")
	}
	if _, ok := k.db.bundle("node", 202612041300); ok || k.exists("node") {
		t.Fatal("an import wrote into a directory that is not the tree")
	}
	if names := k.inboxNames(); len(names) != 1 || names[0] != name {
		t.Fatalf("inbox %v: the file was taken", names)
	}
	// The restart that follows, the mount still absent, fails nothing either.
	k.build(nil)
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the second start went on")
	}
	for _, b := range k.db.bundles {
		if b.State == "failed" {
			t.Fatalf("row %+v was failed", b)
		}
	}
	// The mount comes: the directories are there, the worker starts and the file is read.
	for _, v := range []string{"202612041100", "202612041200"} {
		if err := os.MkdirAll(filepath.Join(k.bundles, "node", v), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	k.tick()
	if _, ok := k.db.bundle("node", 202612041300); !ok {
		t.Fatal("the file was not read once the tree was there")
	}
	for _, b := range k.db.bundles {
		if b.State == "failed" {
			t.Fatalf("row %+v was failed", b)
		}
	}
}

// O3b-r2-1: an operator's fetch whose lease is lost while it runs is not answered import_failed and is not a failure of the class: the
// request stays open for the next holder.
func TestAFetchRequestCutByALostLeaseStaysOpen(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(7)}
	var k *kit
	k = newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(ctx context.Context, _ fetch.Getter, _ string) error {
			k.db.mu.Lock()
			k.db.stealLease = true // another worker took the lease
			k.db.mu.Unlock()
			<-ctx.Done() // the beat ends the step
			return ctx.Err()
		}}
		c.Catalog = &fakeGetter{}
	})
	updates.SetBeat(k.eng, 5*time.Millisecond)
	id := k.request("fetch", "", "filters", 0)
	_ = k.eng.Tick(t.Context())
	k.db.mu.Lock()
	k.db.stealLease = false
	k.db.mu.Unlock()
	if got := k.result(id); got != "open" {
		t.Fatalf("request answered %q: a lease lost under the fetch is not the source's failure", got)
	}
	if st := k.db.class("filters"); st.Failures != 0 || st.LastError != "" {
		t.Fatalf("class row %+v: a failure was recorded for a cut step", st)
	}
}
