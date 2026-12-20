package importer

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func gzBytes(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func svcJSON(slug string, wire int, cat string, iranian bool, domains ...string) string {
	var ds []string
	for _, d := range domains {
		ds = append(ds, fmt.Sprintf(`{"pattern":%q,"kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}`, d))
	}
	return fmt.Sprintf(`{"slug":%q,"wire_id":%d,"category":%q,"name_en":%q,"name_fa":"x","source":"own","license":"MIT","iranian":%v,"geosite":[],"single_reviewed":true,"domains":[%s]}`,
		slug, wire, cat, slug, iranian, strings.Join(ds, ","))
}

// baseMap is the smallest base 8.1 reads: four services, the lists, two rewrites.
func baseMap(extraService ...string) fstest.MapFS {
	svcs := append([]string{
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("gmail", 2, "tools", false, "gmail.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	}, extraService...)
	f := fstest.MapFS{}
	put := func(n, s string) { f[n] = &fstest.MapFile{Data: []byte(s)} }
	put(base.FileServices, "["+strings.Join(svcs, ",")+"]")
	put(base.FileNoRedirect, "domain example-bank.com filtered-in-iran\nhost api.example-pay.com\n")
	put(base.FileNoRedirectDeny, "sanctions.example\n")
	put(base.FileProtected, "shaparak.ir\nbank.example\n")
	put(base.FileSentinels, "sentinels:\n  - host: google.com\n    services: [google]\n  - host: whatsapp.net\n    services: []\n")
	put(base.FileDenylist, "cdn.example\n")
	put(base.FileParents, "google.com\n")
	put(base.FileRewrites, `[{"kind":"safe_search","name":"www.google.com","target":"forcesafesearch.google.com"},{"kind":"youtube","name":"www.youtube.com","target":"restrict.youtube.com"}]`)
	put(base.FileCommon, "apple.com\n")
	put(base.FileGovernment, "gov.example\n")
	put(base.FileClickbait, "clickbait.example\n")
	put(base.FileDrugs, "drugs.example\n")
	return f
}

type rig struct {
	t   *testing.T
	db  *fakeDB
	cat *Catalog
	reg *source.Registry
}

// newRig is a Catalog over the in-memory database and a temp directory, with the filters and modes the migration seeds.
func newRig(t *testing.T, baseFS fstest.MapFS) *rig { return newRigWith(t, baseFS, "nocoin") }

// newRigWith announces the named filter sources in the registry (testRegistryFor).
func newRigWith(t *testing.T, baseFS fstest.MapFS, ids ...string) *rig {
	t.Helper()
	reg := testRegistryFor(t, ids...)
	disk, err := OpenDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	db := newFakeDB(t0)
	seen := map[string]bool{}
	for i, m := range reg.Modes() {
		f := m.Key.Filter()
		if !seen[f] {
			seen[f] = true
			db.filters = append(db.filters, store.CatalogFilterInfo{ID: f, WireID: int64(len(seen)), Native: len(seen) <= 20, State: "available"})
		}
		db.modes = append(db.modes, store.CatalogModeRow{Filter: f, Mode: m.Key.Mode(), WireID: int64(i + 1)})
	}
	var dir fstest.MapFS
	cfg := Config{DB: db, Reg: reg, Disk: disk, Lab: true, Now: func() time.Time { return db.now }}
	if baseFS != nil {
		dir = baseFS
		cfg.BaseDir = dir
	}
	c, err := New(cfg)
	t.Cleanup(func() { _ = disk.Close() })
	if err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, db: db, cat: c, reg: reg}
}

func (r *rig) step() {
	r.t.Helper()
	if err := r.cat.Stepper().Step(context.Background()); err != nil {
		r.t.Fatalf("step: %v", err)
	}
}

func (r *rig) acceptedOf(id string) *fakeRev {
	for _, x := range r.db.revs {
		if x.SourceID == id && x.State == revAccepted {
			return x
		}
	}
	return nil
}

const testLicence = "MIT licence"

// testRegistry is the embedded registry with `nocoin` announced, because no source of the real one is yet (the fetch function skips an unannounced one,
// and so does the manifest reader). The licence hash is that of testLicence, so a first revision with that text passes the licence rule.
func testRegistry(t *testing.T) *source.Registry { return testRegistryFor(t, "nocoin") }

// testRegistryFor announces each of the named sources, all of the filters class, with the licence hash of testLicence.
func testRegistryFor(t *testing.T, ids ...string) *source.Registry {
	t.Helper()
	b, err := os.ReadFile("../source/sources.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(testLicence))
	patched := b
	for _, id := range ids {
		old := "  - id: " + id + "\n    class: filters\n"
		if !bytes.Contains(patched, []byte(old)) {
			// bootmortis is a source of the services class: announced the same way.
			old = "  - id: " + id + "\n    class: services\n"
		}
		if !bytes.Contains(patched, []byte(old)) {
			t.Fatalf("the registry has no %s entry in the expected shape", id)
		}
		patched = bytes.Replace(patched, []byte(old), []byte(old+"    announced: \"2026-11-01\"\n    licence_sha256: "+hex.EncodeToString(sum[:])+"\n"), 1)
	}
	reg, err := source.Parse(patched)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}
