package app_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// newDomainsRegistry is the shipped registry with New Domains announced and its floors lowered to what a test can write: the real list holds
// millions of names, and a first revision under its floor is held for a person.
func newDomainsRegistry(t *testing.T) *source.Registry {
	t.Helper()
	b, err := os.ReadFile("../catalog/source/sources.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(catalogTestLicence))
	old := "  - id: hagezi-nrd\n    class: filters\n"
	if !bytes.Contains(b, []byte(old)) {
		t.Fatal("the registry has no hagezi-nrd entry in the expected shape")
	}
	b = bytes.Replace(b, []byte(old), []byte(old+"    announced: \"2026-11-01\"\n    licence_sha256: "+hex.EncodeToString(sum[:])+"\n"), 1)
	reg, err := source.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	nrd, _ := reg.Get("hagezi-nrd")
	for mode, e := range nrd.ExpectModes { // the map is the registry's own
		e.Min = 1
		nrd.ExpectModes[mode] = e
	}
	return reg
}

// newDomainsBundle is a filters bundle of New Domains alone: its four files, each with the header of the upstream and the names given.
func newDomainsBundle(t *testing.T, files ...[]string) fstest.MapFS {
	t.Helper()
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	now := appclock.Now().UTC()
	at := now.Add(-time.Hour)
	head := fmt.Sprintf("# Last modified: %s\n# Version: %s.25\n", at.Format("2 Jan 2006 15:04 UTC"), at.Format("2006.0102.1504"))
	zero := strings.Repeat("0", 64) // the importer does not check the digests of a manifest: the bundle's own check did
	dir := fstest.MapFS{"hagezi-nrd/" + fetcher.LicenceFile: {Data: gz(catalogTestLicence)}}
	e := fetcher.Entry{ID: "hagezi-nrd", Result: fetcher.ResultOK, FetchedAt: now,
		Licence: &fetcher.Blob{Name: fetcher.LicenceFile, SHA256: zero, Size: int64(len(catalogTestLicence))}}
	for i, names := range files {
		body := head + strings.Join(names, "\n") + "\n"
		name := fmt.Sprintf("%d.gz", i)
		dir["hagezi-nrd/"+name] = &fstest.MapFile{Data: gz(body)}
		e.Files = append(e.Files, fetcher.Blob{Name: name, SHA256: zero, Size: int64(len(body))})
	}
	m, err := json.Marshal(fetcher.Manifest{Version: 1, Class: source.ClassFilters, Sources: []fetcher.Entry{e}})
	if err != nil {
		t.Fatal(err)
	}
	dir[fetcher.ManifestName] = &fstest.MapFile{Data: m}
	return dir
}

// T-522, p6-catalog 7 item 6 and 8.5, over real SQL: a release with New Domains sets reregistered_at on every service domain among last month's
// names that was first seen more than 35 days ago, far past the report's sample of 20, and the admin's "registered again" list then names those
// services. A host below a registrable name that is listed (cdn.brand.example below brand.example) is flagged with it. A domain seen for the first
// time today and a row of the never-proxied list that is no service domain stay unset.
//
// Mutations, one each: the release does not call the store; it reads the report's sample (the last services are not flagged); the watch runs after
// the drops (digikala.ir, which is dropped from the table as .ir, is not flagged); the store takes a hit on any pattern (gmail.com is flagged);
// the flag's read is of another column (the admin's list is empty); the watch holds no registrable names (cdn.brand.example is not flagged).
func TestCatalogReleaseFlagsEveryServiceDomainRegisteredAgain(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	reg := newDomainsRegistry(t)
	dropSeedPatternConflicts(t, ctx, d)

	var extra, hits, slugs []string
	for i := range 25 {
		slug, dom := fmt.Sprintf("hit%02d", i), fmt.Sprintf("hit%02d.example", i)
		extra = append(extra, catalogTestService(slug, 62100+i, "tools", false, dom))
		hits = append(hits, dom)
		slugs = append(slugs, slug)
	}
	extra = append(extra, catalogTestService("brand", 62140, "tools", false, "cdn.brand.example"))
	// The rows of the checks as they are once the domains have been known for a while. gmail.com is new today.
	old := append([]string{"google.com", "digikala.ir", "example-bank.com", "cdn.brand.example"}, hits...)
	if err := d.Exec(ctx, `INSERT INTO ctrlz.catalog_domain_check (pattern, first_seen_at) SELECT p, now() - interval '40 days' FROM unnest($1::text[]) p
		ON CONFLICT (pattern) DO UPDATE SET first_seen_at = EXCLUDED.first_seen_at`, old); err != nil {
		t.Fatalf("the old check rows: %v", err)
	}
	if err := d.Exec(ctx, `INSERT INTO ctrlz.catalog_domain_check (pattern) VALUES ('gmail.com') ON CONFLICT (pattern) DO NOTHING`); err != nil {
		t.Fatalf("the young check row: %v", err)
	}
	rig := newCatalogRig(t, ctx, d, st, reg, filepath.Join(t.TempDir(), "catalog"), catalogTestBase("p1.example\n", extra...))
	rig.step()
	v := rig.requireCurrent("the release from the base", 0)

	res, err := rig.cat.Importer(source.ClassFilters).Import(ctx, newDomainsBundle(t,
		append([]string{"fresh-one.example", "digikala.ir", "gmail.com", "brand.example"}, hits[:7]...),
		append([]string{"google.com", "example-bank.com"}, hits[7:14]...),
		append([]string{"fresh-two.example"}, hits[14:21]...),
		append([]string{"fresh-three.example"}, hits[21:]...),
	), nil, updates.OriginOnline)
	if err != nil || res.Outcome() != updates.OutcomeActivated {
		t.Fatalf("import of New Domains: %v %v %q: %s", err, res.Outcome(), res.Code(), rig.explain())
	}
	rig.requireCurrent("the release with New Domains", v)

	var flagged string
	if err := d.Scan(ctx, `SELECT coalesce(string_agg(pattern, ',' ORDER BY pattern COLLATE "C"), '') FROM ctrlz.catalog_domain_check WHERE reregistered_at IS NOT NULL`, nil, &flagged); err != nil {
		t.Fatalf("read the flagged patterns: %v", err)
	}
	want := append([]string{"cdn.brand.example", "digikala.ir", "google.com"}, hits...)
	slices.Sort(want)
	if flagged != strings.Join(want, ",") {
		t.Errorf("patterns with reregistered_at: %s\nwant: %s", flagged, strings.Join(want, ","))
	}

	var listed []string
	if err := d.Store(ctx, t, store.RoleAdmin).WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		services, err := g.CatalogAdminServices("", "", "", "registered_again", "", 200)
		for _, s := range services {
			listed = append(listed, s.Slug)
		}
		return err
	}); err != nil {
		t.Fatalf("the admin's list: %v", err)
	}
	wantSlugs := append([]string{"brand", "digikala", "google"}, slugs...)
	slices.Sort(listed)
	slices.Sort(wantSlugs)
	if !slices.Equal(listed, wantSlugs) {
		t.Errorf("the admin's registered-again services: %v\nwant: %v", listed, wantSlugs)
	}
}
