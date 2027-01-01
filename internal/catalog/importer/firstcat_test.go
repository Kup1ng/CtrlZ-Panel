package importer

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The first catalogue of the live servers is the base alone (D100, docs/runbooks/first-catalogue.md). This file takes a base the way the night
// does: the build machine's `fetch --base-only`, the panel's importer with the floors on over the rows a live database was seeded with, and the
// tables of the released version opened the way a node opens them. It is the one place where a fault of the whole never-proxied list is seen
// before it acts (D42): a name the base lists that the tables do not answer for would be proxied by every Redirect.

// firstCatalogueBaseVar names the directory of the base the first catalogue is built from. That base is private (D95), so nothing that is run
// over it prints a name of it: the failures below give counts, and an error whose text could quote a file is withheld.
const firstCatalogueBaseVar = "CTRLZ_FIRSTCAT_BASE"

// notListed is a name that no Iranian list holds. Without it a table that answered "never proxied" for every name would pass.
const notListed = "www.iana.org"

// TestFirstCatalogueTables runs over the real base and is skipped without it. It is the check of the night itself (runbook section 2, step 1a),
// with -run '^TestFirstCatalogueTables$': the answer it wants there is PASS and not SKIP.
//
// Mutations that fail it: those of TestAMadeBaseGoesThroughTheFirstCatalogueCheck, and a base of this date that the panel would hold or whose
// build it would refuse.
func TestFirstCatalogueTables(t *testing.T) {
	dir := os.Getenv(firstCatalogueBaseVar)
	if dir == "" {
		msg := firstCatalogueBaseVar + " names no base: the first catalogue's base is private and is not checked here"
		// GitHub has no copy of the base and its shards fail on a skip they do not know. The test with a made base holds the code there.
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Log(msg)
			return
		}
		t.Skip(msg)
	}
	firstCatalogueTables(t, os.DirFS(dir), true)
}

// The same steps over a made base with the real floors, so that GitHub runs what the night runs.
//
// Mutations that fail it: a base-only directory the importer does not take, or holds for a person; a build the floors of S11 or the 95 percent
// rule over the seeded rows refuse; a never-proxied table that drops rows, that loses the sub-names of a `domain` row, or that leaves out the
// domains of an Iranian service; a table that answers "never proxied" for every name.
func TestAMadeBaseGoesThroughTheFirstCatalogueCheck(t *testing.T) {
	firstCatalogueTables(t, madeFirstBase(t), false)
}

// firstCatalogueTables is the whole check. private says the base is the real one, so no text that could quote it is printed.
func firstCatalogueTables(t *testing.T, baseFS fs.FS, private bool) {
	t.Helper()
	ctx := context.Background()
	start := appclock.Now()
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	fail := func(step string, err error) {
		t.Helper()
		// "the base fails [ids]" holds line ids of the gate only; every other text may hold a line of a file.
		if private && !strings.HasPrefix(err.Error(), "offline: the base fails ") {
			t.Fatalf("%s failed; the error text is withheld because the base is private (`ctrlz catalog gate --base` names the lines)", step)
		}
		t.Fatalf("%s: %v", step, err)
	}

	in := filepath.Join(t.TempDir(), "in")
	rep, err := offline.Fetch{
		Check: offline.Check{Class: source.ClassServices, Registry: reg, Now: appclock.Now, BaseOnly: true},
		Out:   in, Base: baseFS,
	}.Run(ctx)
	if err != nil {
		fail("the build of the directory", err)
	}

	db := seededFakeDB(t, appclock.Now())
	disk, err := OpenDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })
	// No Lab: the worker's wiring has the floors on.
	c, err := New(Config{DB: db, Reg: reg, Disk: disk, Now: func() time.Time { return db.now }})
	if err != nil {
		t.Fatal(err)
	}
	seeded := len(db.noredir)
	released := appclock.Now()
	res, err := c.Importer(source.ClassServices).Import(ctx, os.DirFS(in), &signv1.Manifest{CreatedAt: db.now.Unix()}, updates.OriginCLI)
	if err != nil {
		fail("the import", err)
	}
	importTook := appclock.Now().Sub(released)
	if res.Outcome() != updates.OutcomeActivated {
		t.Fatalf("the import answered %v and not activated; failed lines of the gate: %v", res.Outcome(), failedLines(db))
	}
	cur := currentOf(db)
	if cur == 0 {
		t.Fatal("no catalogue version is current")
	}

	files, err := base.ReadFS(baseFS)
	if err != nil {
		fail("the base", err)
	}
	b, err := base.Parse(files)
	if err != nil {
		fail("the base", err)
	}
	// What the base lists: the rows of no-redirect.txt and the domains of its Iranian services (9.1 item 1). They are taken from the files and
	// not from the builder's own row set, which is what is under test.
	listed := append([]base.NoRedirectRow(nil), b.NoRedirect...)
	for _, s := range b.Services {
		if !s.Iranian {
			continue
		}
		for _, d := range s.Domains {
			sc := check.ScopeHost
			if d.Kind == check.KindDomain {
				sc = check.ScopeDomain
			}
			listed = append(listed, base.NoRedirectRow{Row: check.Row{Pattern: d.Pattern, Scope: sc}})
		}
	}
	// The set is the service table and the never-proxied table of the current version, swapped in as a node does.
	set := catalogSetOf(t, &rig{t: t, db: db, cat: c, reg: reg})
	var domains, hosts, underIR, asked, missed, missedSub, unreadable int
	for _, r := range listed {
		n, err := names.FromString(r.Row.Pattern)
		if err != nil {
			unreadable++
			continue
		}
		if check.UnderIR(r.Row.Pattern) {
			underIR++
		}
		asked++
		if !set.NeverProxied(n) {
			missed++
		}
		if r.Row.Scope != check.ScopeDomain {
			hosts++
			continue
		}
		domains++
		if sub, err := names.FromString("ctrlz-probe." + r.Row.Pattern); err == nil && !set.NeverProxied(sub) {
			missedSub++
		}
	}
	if asked == 0 || unreadable != 0 || missed != 0 || missedSub != 0 {
		t.Fatalf("of %d listed rows (%d asked, %d not a name): %d are not answered never proxied, and %d `domain` rows lose a name under them",
			len(listed), asked, unreadable, missed, missedSub)
	}
	if set.NeverProxied(names.MustString(notListed)) {
		t.Fatalf("%s, which is not listed, is answered never proxied", notListed)
	}

	var count, filtersAvailable int
	var size int64
	for _, f := range db.files[cur] {
		count, size = count+1, size+f.Size
	}
	for _, f := range db.tables[cur] {
		count, size = count+1, size+f.Size
	}
	for _, f := range db.filters {
		if f.State == "available" {
			filtersAvailable++
		}
	}
	// Counts and times only: this line is what the test says about a private base.
	t.Logf("base services %d, sources %d; listed rows asked %d (domain %d, host %d, under .ir %d); seeded never-proxied rows before %d, rows after %d; "+
		"tables %d of %d bytes, filters available %d of %d; import with build and release %s, whole check %s",
		rep.BaseServices, len(rep.Sources), asked, domains, hosts, underIR, seeded, len(db.noredir),
		count, size, filtersAvailable, len(db.filters), importTook.Round(time.Millisecond), appclock.Now().Sub(start).Round(time.Millisecond))
}

// failedLines is the ids of the gate's lines that failed, from the report of a version or from the sample of a held base. Ids only: the
// messages of a line quote the base.
func failedLines(db *fakeDB) []string {
	var out []string
	for _, v := range db.versions {
		var r build.Report
		if json.Unmarshal(v.Report, &r) == nil {
			for _, l := range r.Lines {
				if l.Failed() {
					out = append(out, l.ID)
				}
			}
		}
	}
	for _, r := range db.revs {
		var s struct {
			FailedLines []string `json:"failed_lines"`
		}
		if json.Unmarshal(r.Sample, &s) == nil {
			out = append(out, s.FailedLines...)
		}
	}
	return out
}

// seedRows reads one of migrations/seed, the files migration 0071 is generated from.
func seedRows(t *testing.T, table string) [][]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", "seed", table+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rows [][]any `json:"rows"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Rows) == 0 {
		t.Fatalf("the seed of %s: %d rows, %v", table, len(doc.Rows), err)
	}
	return doc.Rows
}

// seededFakeDB is the stand-in for the database of a panel before its first catalogue: no version, no revision, and the rows of the seed with
// the column defaults the later migrations give them (origin `base`, state `available`; a service that may not be redirected is Iranian).
func seededFakeDB(t *testing.T, now time.Time) *fakeDB {
	t.Helper()
	db := newFakeDB(now)
	str := func(v any) string { s, _ := v.(string); return s }
	num := func(v any) int64 { f, _ := v.(float64); return int64(f) }
	for _, r := range seedRows(t, "catalog_service") {
		var regions []string
		if list, ok := r[8].([]any); ok {
			for _, x := range list {
				regions = append(regions, str(x))
			}
		}
		risk, _ := r[7].(bool)
		redirect, _ := r[9].(bool)
		db.services[str(r[0])] = store.CatalogSvc{
			Slug: str(r[0]), WireID: num(r[1]), Category: str(r[2]), NameEN: str(r[3]), NameFA: str(r[4]), Source: str(r[5]), License: str(r[6]),
			Risk: risk, AllowedRegions: regions, Iranian: !redirect, Origin: "base", State: svcAvailable,
		}
	}
	for _, r := range seedRows(t, "catalog_service_domain") {
		db.domains[domainKey{str(r[0]), str(r[1])}] = store.CatalogServiceDomain{Slug: str(r[0]), Pattern: str(r[1]), Kind: str(r[2]), Origin: "base"}
	}
	for _, r := range seedRows(t, "catalog_no_redirect_domain") {
		db.noredir[str(r[0])] = store.CatalogNoRedirect{Pattern: str(r[0]), Scope: str(r[1]), Origin: "base"}
	}
	for _, r := range seedRows(t, "catalog_filter") {
		db.filters = append(db.filters, store.CatalogFilterInfo{ID: str(r[0]), WireID: num(r[1]), Native: str(r[2]) == "native", State: "available"})
	}
	for _, r := range seedRows(t, "catalog_filter_mode") {
		db.modes = append(db.modes, store.CatalogModeRow{Filter: str(r[0]), Mode: str(r[1]), WireID: num(r[2])})
	}
	return db
}

// madeFirstBase is a base of made names that meets the floors of S11 and keeps the seeded never-proxied rows, which a release must keep 95
// percent of. Its services take wire ids far above the seed's, so the seeded ones are dropped by it and kept by the panel.
func madeFirstBase(t *testing.T) fstest.MapFS {
	t.Helper()
	svc := func(slug string, wire int, cat string, iranian bool, domain string) string {
		date := appclock.Now().UTC().AddDate(0, 0, -5).Format("2006-01-02")
		return fmt.Sprintf(`{"slug":%q,"wire_id":%d,"category":%q,"name_en":%q,"name_fa":"نام","source":"own","license":"MIT","iranian":%v,"geosite":[],"single_reviewed":true,
"domains":[{"pattern":%q,"kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":%q}}]}`, slug, wire, cat, slug, iranian, domain, date)
	}
	var nr, prot, deny strings.Builder
	for i := 0; i < check.FloorNoRedirect+50; i++ {
		fmt.Fprintf(&nr, "domain nr%06d.example.org\n", i)
	}
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&nr, "host only%03d.example.com filtered-in-iran\n", i)
	}
	for _, r := range seedRows(t, "catalog_no_redirect_domain") {
		fmt.Fprintf(&nr, "%s %s\n", r[1], r[0])
	}
	for i := 0; i < check.FloorProtected+20; i++ {
		fmt.Fprintf(&prot, "pr%03d.example.net\n", i)
	}
	for i := 0; i < check.FloorDenylist+10; i++ {
		fmt.Fprintf(&deny, "cdn%02d.example.net\n", i)
	}
	services := "[" + svc("made-video", 60001, "video", false, "made-video.example.com") + "," +
		svc("made-shop", 60002, "shop", true, "made-shop.example.com") + "]"
	f := fstest.MapFS{}
	put := func(n, s string) { f[n] = &fstest.MapFile{Data: []byte(s)} }
	put(base.FileServices, services)
	put(base.FileLosses, "# none\n")
	put(base.FileNoRedirect, nr.String())
	put(base.FileNoRedirectDeny, "sanctions.example\n")
	put(base.FileProtected, prot.String())
	put(base.FileSentinels, "sentinels:\n  - host: made-video.example.com\n    services: [made-video]\n")
	put(base.FileDenylist, deny.String())
	put(base.FileParents, "example.com\n")
	put(base.FileRewrites, `[{"kind":"safe_search","name":"www.google.com","target":"forcesafesearch.google.com"},{"kind":"youtube","name":"www.youtube.com","target":"restrict.youtube.com"}]`)
	put(base.FileCommon, "captive.example.com\n")
	put(base.FileGovernment, "gov.example\n")
	put(base.FileClickbait, "clickbait.example\n")
	put(base.FileDrugs, "drugs.example\n")
	return f
}
