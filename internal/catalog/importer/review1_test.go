package importer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// Tests of the first review round of S2 (S2-r1-*). They run on the in-memory database of fakedb_test.go.

func shaOf(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// putFiles stores a revision's files under the directory of src, with a stand-in body: the tests here look at what stays on disk, not at what is in it.
func putFiles(t *testing.T, r *rig, src source.Source, sha []byte) {
	t.Helper()
	var files []RawFile
	for _, n := range r.cat.fileNamesOf(src) {
		files = append(files, RawFile{Name: n, Src: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("x")), nil }})
	}
	if err := r.cat.cfg.Disk.PutRaw(r.cat.filesDir(src), sha, files); err != nil {
		t.Fatal(err)
	}
}

func addRev(r *rig, id string, state string, sha []byte) *fakeRev {
	rev := &fakeRev{CatalogRevision: store.CatalogRevision{ID: uuid.New(), SourceID: id, SHA256: sha, State: state, FetchedAt: t0, Counts: []byte(`{}`)}}
	r.db.revs = append(r.db.revs, rev)
	return rev
}

// The export and its cuts keep their files in one directory under one hash. A directory goes only when no other row names the hash (S2-r1-1, S2-r1-12).
func TestSharedExportFilesStayWhileAnySourceNamesThem(t *testing.T) {
	r := newRig(t, baseMap())
	ctx := context.Background()
	parent, _ := r.reg.Get("geosite")
	cut, _ := r.reg.Get("geosite/category-ddns")
	sha := shaOf(7)
	putFiles(t, r, parent, sha)
	addRev(r, "geosite", revPrevious, sha)
	cutRow := addRev(r, "geosite/category-ddns", revAccepted, sha)

	r.cat.dropRaw(ctx, parent, sha)
	if !r.cat.hasFiles(parent, sha) {
		t.Fatalf("the files of the export were removed while a cut still has them accepted")
	}
	cutRow.State = revRejected
	// A rejected row names no files (6.3), and the parent's previous row still does.
	r.cat.dropRaw(ctx, cut, sha)
	if !r.cat.hasFiles(parent, sha) {
		t.Fatalf("the files were removed while the export's previous row names them")
	}
	for _, x := range r.db.revs {
		x.State = revRejected
	}
	r.cat.dropRaw(ctx, cut, sha)
	if r.cat.hasFiles(parent, sha) {
		t.Errorf("the files stayed although no row names them")
	}
}

// A person's reject of a held cut revision whose hash the export has accepted must not take the export's files.
func TestRejectOfAHeldCutKeepsTheExportsFiles(t *testing.T) {
	r := newRig(t, baseMap())
	ctx := context.Background()
	parent, _ := r.reg.Get("geosite")
	sha := shaOf(9)
	putFiles(t, r, parent, sha)
	addRev(r, "geosite", revAccepted, sha)
	held := addRev(r, "geosite/category-ddns", revHeld, sha)
	r.step()
	code, err := r.cat.decideRevision(ctx, ReqReject, held.ID, uuid.New())
	if err != nil || code != "" || held.State != revRejected {
		t.Fatalf("reject: %q %v, state %s", code, err, held.State)
	}
	if !r.cat.hasFiles(parent, sha) {
		t.Fatalf("the reject removed the files the export has accepted")
	}
}

// The owed restore puts the non-person sources back and rejects their newer revisions; category-ir stays on the bad export by design, and its files must
// stay with it (S2-r1-1, scenario 1).
func TestRestoreKeepsTheFilesOfASourceThatStaysOnTheBadExport(t *testing.T) {
	r := newRig(t, baseMap())
	ctx := context.Background()
	parent, _ := r.reg.Get("geosite")
	good, bad := shaOf(1), shaOf(2)
	putFiles(t, r, parent, good)
	putFiles(t, r, parent, bad)
	g := addRev(r, "geosite", revPrevious, good)
	b := addRev(r, "geosite", revAccepted, bad)
	ir := addRev(r, "geosite/category-ir", revAccepted, bad)
	revs := []restoreRev{{source: "geosite", good: g.CatalogRevision, bad: &b.CatalogRevision}}
	if err := r.cat.do(ctx, func(tx Tx) error { return putBackRows(tx, revs, uuid.Nil) }); err != nil {
		t.Fatal(err)
	}
	if b.State != revPrevious || !r.cat.hasFiles(parent, bad) {
		t.Fatalf("before the restore version is released the replaced revision must stay usable: %s", b.State)
	}
	r.cat.rejectReplaced(ctx, revs)
	if b.State != revRejected || g.State != revAccepted || ir.State != revAccepted {
		t.Fatalf("states: bad %s, good %s, category-ir %s", b.State, g.State, ir.State)
	}
	if !r.cat.hasFiles(parent, bad) {
		t.Fatalf("category-ir is accepted on the bad export and lost its files")
	}
	if !r.cat.hasFiles(parent, good) {
		t.Fatalf("the files of the revision that came back are gone")
	}
}

type flakyFS struct {
	fs.FS
	fail *bool
}

func (f flakyFS) Open(name string) (fs.File, error) {
	if *f.fail {
		return nil, errors.New("not ready")
	}
	return f.FS.Open(name)
}

// A base directory that cannot be read at the first beat is read again, and the first release is not lost until a restart (S2-r1-4, S2-r1-17).
func TestEnsureBaseTriesAgainAfterAFailure(t *testing.T) {
	r := newRig(t, nil)
	fail := true
	r.cat.cfg.BaseDir = flakyFS{FS: baseMap(), fail: &fail}
	r.step()
	if r.acceptedOf("base") != nil {
		t.Fatalf("a base was accepted from a directory that could not be read")
	}
	fail = false
	r.step() // inside the minute that follows a failure: not yet
	if r.acceptedOf("base") != nil {
		t.Fatalf("the directory was read again at once")
	}
	r.db.now = t0.Add(2 * time.Minute)
	r.step()
	if r.acceptedOf("base") == nil {
		t.Fatalf("the base was not taken after the directory came back")
	}
}

// A later base is never accepted by itself: it waits as held with the reason base and a sample, and a person's accept and restore keep the bodies of both
// (S2-r1-2, S2-r1-6, S2-r1-7, S2-r1-11, S2-r1-16).
func TestLaterBaseWaitsAndAPersonsRestoreKeepsBothBodies(t *testing.T) {
	r := newRig(t, baseMap())
	ctx := context.Background()
	r.step()
	b1 := r.acceptedOf("base")
	if b1 == nil {
		t.Fatalf("the first base was not accepted")
	}
	if _, err := r.cat.acceptBaseFS(ctx, baseMap(svcJSON("extra", 9, "tools", false, "extra.example")), originBundle, nil); err != nil {
		t.Fatal(err)
	}
	held := r.heldOf("base")
	if held == nil || len(held.Reasons) != 1 || held.Reasons[0] != reasonBase || r.acceptedOf("base").ID != b1.ID {
		t.Fatalf("held %+v, accepted %v", held, r.acceptedOf("base"))
	}
	if !strings.Contains(string(held.Sample), "added_services") || !strings.Contains(string(held.Sample), "extra") {
		t.Errorf("the sample of a held base: %s", held.Sample)
	}
	// Both numbers of a held base are written (6.8 item 6, R2-3). Mutation: counts.removed left out of a base hold, so the route answers removed_count null.
	if hc := parseCounts(held.Counts); hc.Added == nil || hc.Removed == nil {
		t.Errorf("a held base lacks counts.added or counts.removed: %s", held.Counts)
	}
	by := uuid.New()
	if code, err := r.cat.decideRevision(ctx, ReqAccept, held.ID, by); err != nil || code != "" {
		t.Fatalf("accept: %q %v", code, err)
	}
	if held.State != revAccepted || held.DecidedBy != by || b1.State != revPrevious {
		t.Fatalf("after the accept: new %s by %v, old %s", held.State, held.DecidedBy, b1.State)
	}
	if cn := parseCounts(b1.Counts); cn.Leaves == nil {
		t.Errorf("the base that became previous has no count of the names that leave if it comes back: %s", b1.Counts)
	}
	// A restore that names another revision than the accepted one is refused and changes nothing.
	if _, _, err := r.cat.restore(ctx, restoreParams{Source: "base", Replaces: uuid.NewString()}, by); !errors.Is(err, ErrRevisionState) {
		t.Fatalf("a wrong replaces: %v", err)
	}
	if held.State != revAccepted {
		t.Fatalf("a refused restore changed the accepted base")
	}
	res, _, err := r.cat.restore(ctx, restoreParams{Source: "base", Replaces: held.ID.String()}, by)
	if err != nil || res != builtReleased {
		t.Fatalf("restore: %v %v", res, err)
	}
	if b1.State != revAccepted || b1.DecidedBy != by || held.State != revPrevious || held.body == nil {
		t.Fatalf("after the restore: old %s by %v, replaced %s with body %v", b1.State, b1.DecidedBy, held.State, held.body != nil)
	}
	// The replaced base is still there to put back.
	if _, _, err := r.cat.restore(ctx, restoreParams{Source: "base", Replaces: b1.ID.String()}, by); err != nil || held.State != revAccepted {
		t.Fatalf("restoring the newer base again: %v, state %s", err, held.State)
	}
}

// plainNames is a list of plain names, one a line: the shape of the sources of format domains.
func plainNames(prefix string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(prefix + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + ".example\n")
	}
	return b.String()
}

func hageziBody(stamp, version string) string {
	return "# Title: test\n# Last modified: " + stamp + "\n# Version: " + version + "\n# Number of entries: 3\na.example\nb.example\nc.example\n"
}

// The date rule holds for a first revision too: a Last modified a year ahead of the clock fails the source and is not accepted, so the real revisions
// that follow are not all "older than the accepted" (S2-r1-3).
func TestFirstRevisionDatedAheadFailsTheSource(t *testing.T) {
	r := newRigWith(t, baseMap(), "nocoin", "hagezi/pro")
	// The same body with a date of today is taken in (held for its range, which is not what this test is about), so the fixture reads.
	r.importFilters(fetchOf(t, source.ClassFilters, "hagezi/pro", testLicence, t0, hageziBody("25 Nov 2026 07:34 UTC", "2026.1125.0734.25")))
	have := false
	for _, x := range r.db.revs {
		have = have || x.SourceID == "hagezi/pro"
	}
	if !have {
		t.Fatalf("the control body was not read: source state %q, error %v", r.db.sources["hagezi/pro"].State, r.db.sources["hagezi/pro"].LastError)
	}

	r2 := newRigWith(t, baseMap(), "nocoin", "hagezi/pro")
	r2.importFilters(fetchOf(t, source.ClassFilters, "hagezi/pro", testLicence, t0, hageziBody("25 Nov 2027 07:34 UTC", "2027.1125.0734.25")))
	for _, x := range r2.db.revs {
		if x.SourceID == "hagezi/pro" {
			t.Fatalf("a first revision dated a year ahead was stored as %s", x.State)
		}
	}
	if s := r2.db.sources["hagezi/pro"]; s.State != stateFailing {
		t.Errorf("the source state is %q, want failing", s.State)
	}
}

// An accepted revision whose files are gone is judged as a first one for `range` (6.3), so a body outside `expect` is held.
func TestRangeAppliesWhenTheAcceptedRevisionHasNoFiles(t *testing.T) {
	r := newRigWith(t, baseMap(), "nocoin", "hagezi/pro")
	ctx := context.Background()
	// hagezi/pro expects at least 10000 entries, so its first body is held for range; a person accepts it, which gives an accepted revision outside expect.
	r.importFilters(fetchOf(t, source.ClassFilters, "hagezi/pro", testLicence, t0, hageziBody("25 Nov 2026 07:34 UTC", "2026.1125.0734.25")))
	h := r.heldOf("hagezi/pro")
	if h == nil {
		t.Fatalf("setup: the first body was not held")
	}
	if code, err := r.cat.decideRevision(ctx, ReqAccept, h.ID, uuid.New()); err != nil || code != "" {
		t.Fatalf("accept: %q %v", code, err)
	}
	src, _ := r.reg.Get("hagezi/pro")
	if err := r.cat.cfg.Disk.RemoveRaw(src.Dir(), h.SHA256); err != nil {
		t.Fatal(err)
	}
	r.db.now = t0.Add(time.Hour)
	body := hageziBody("26 Nov 2026 07:34 UTC", "2026.1126.0734.25")
	body = strings.Replace(body, "Number of entries: 3", "Number of entries: 4", 1) + "d.example\n"
	r.importFilters(fetchOf(t, source.ClassFilters, "hagezi/pro", testLicence, t0.Add(time.Hour), body))
	nh := r.heldOf("hagezi/pro")
	if nh == nil {
		t.Fatalf("a body outside expect was accepted over a revision with no files")
	}
	if !slices.Contains(nh.Reasons, reasonRange) {
		t.Errorf("reasons %v, want range among them", nh.Reasons)
	}
}

func withETag(t *testing.T, dir fstest.MapFS, etag string) {
	t.Helper()
	var m fetcher.Manifest
	if err := json.Unmarshal(dir[fetcher.ManifestName].Data, &m); err != nil {
		t.Fatal(err)
	}
	m.Sources[0].ETag = etag
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	dir[fetcher.ManifestName].Data = b
}

// A bundle that brings other content ends the validator of the last online body, and an export's validator is held back for its caller (S2-r1-5).
func TestValidatorRules(t *testing.T) {
	r := newRig(t, baseMap())
	ctx := context.Background()
	d := fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60))
	withETag(t, d, "E1")
	r.importFilters(d)
	if e := r.db.sources["nocoin"].ETag; e == nil || *e != "E1" {
		t.Fatalf("the validator of an online body was not stored: %v", e)
	}
	// Held back: the row keeps what it had, and the outcome carries the new one.
	d2 := fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 58)+hosts("b", 2))
	withETag(t, d2, "E2")
	mf, err := fetcher.ReadManifest(d2, r.cat.cfg.Reg, source.ClassFilters)
	if err != nil {
		t.Fatal(err)
	}
	src, _ := r.reg.Get("nocoin")
	o, err := r.cat.acceptEntry(ctx, d2, src, mf.Sources[0], originOnline, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if e := r.db.sources["nocoin"].ETag; e == nil || *e != "E1" || o.pendingEtag == nil || *o.pendingEtag != "E2" {
		t.Fatalf("held back: row %v, pending %v", e, o.pendingEtag)
	}
	// A bundle with other content clears it.
	r.db.now = t0.Add(time.Hour)
	if _, err := r.cat.Importer(source.ClassFilters).Import(ctx, fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 55)+hosts("c", 5)), nil, updates.OriginUpload); err != nil {
		t.Fatal(err)
	}
	if e := r.db.sources["nocoin"].ETag; e != nil {
		t.Errorf("the validator survived a bundle with other content: %s", *e)
	}
}

// With two sources, a restore whose build cannot run (a file of an unrelated accepted source is gone) changes no row; once the file is back it restores in one
// step, with the admin as the decider (S2-r1-13, S2-r1-11).
func TestRestoreChangesNothingWhenItCannotBuild(t *testing.T) {
	r := newRigWith(t, baseMap(), "nocoin", "perflyst/smarttv")
	ctx := context.Background()
	by := uuid.New()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	a := r.acceptedOf("nocoin")
	r.importFilters(fetchOf(t, source.ClassFilters, "perflyst/smarttv", testLicence, t0, plainNames("p", 50)))
	pf := r.acceptedOf("perflyst/smarttv")
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 95)+hosts("b", 5)))
	b := r.acceptedOf("nocoin")
	if b == nil || b.ID == a.ID {
		t.Fatalf("setup: the second revision of nocoin was not accepted")
	}

	// Keep the bytes of the perflyst files, then take them away.
	smart, _ := r.reg.Get("perflyst/smarttv")
	var saved []RawFile
	for _, n := range r.cat.fileNamesOf(smart) {
		rc, err := r.cat.cfg.Disk.OpenRaw(smart.Dir(), pf.SHA256, n)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		saved = append(saved, RawFile{Name: n, Src: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }})
	}
	if err := r.cat.cfg.Disk.RemoveRaw(smart.Dir(), pf.SHA256); err != nil {
		t.Fatal(err)
	}
	versions := len(r.db.versions)
	res, _, err := r.cat.restore(ctx, restoreParams{}, by)
	if err != nil || res != builtFilesMissing {
		t.Fatalf("restore with a file missing: %v %v", res, err)
	}
	if a.State != revPrevious || b.State != revAccepted || len(r.db.versions) != versions {
		t.Fatalf("a restore that could not build changed rows: good %s, bad %s, versions %d -> %d", a.State, b.State, versions, len(r.db.versions))
	}
	if err := r.cat.cfg.Disk.PutRaw(smart.Dir(), pf.SHA256, saved); err != nil {
		t.Fatal(err)
	}
	res, v, err := r.cat.restore(ctx, restoreParams{}, by)
	if err != nil || res != builtReleased {
		t.Fatalf("restore: %v %v", res, err)
	}
	if a.State != revAccepted || a.DecidedBy != by || b.State != revRejected {
		t.Fatalf("after the restore: good %s by %v, bad %s", a.State, a.DecidedBy, b.State)
	}
	got := r.db.versions[v]
	if got == nil || got.Trigger != TriggerRestore {
		t.Fatalf("the released version: %+v", got)
	}
	// The update pages read this mark (p6-ops 6.2 item 5), and it is no input: the next build finds nothing changed. Mutations: pair not set;
	// Pair left in by withoutSwap.
	if !docOf(*got).Pair {
		t.Fatalf("a restore of the pair is not marked: %s", got.Inputs)
	}
	if res, _, err := r.cat.maybeBuild(ctx, buildPlan{trigger: TriggerSchedule}); err != nil || res != builtNothing {
		t.Fatalf("a build after the restore: %v %v", res, err)
	}
}

// A compensation that swapped the references raises catalog_restored even when no source can go back (S2-r1-9).
func TestRestoredAlertIsRaisedForASwapWithNothingToReturn(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60)))
	var badV, goodV int64
	for v, row := range r.db.versions {
		switch row.State {
		case "current":
			badV = v
		case "previous":
			goodV = v
		}
	}
	if badV == 0 || goodV == 0 {
		t.Fatalf("setup: versions %v", r.db.versions)
	}
	r.db.versions[badV].State = "failed"
	r.db.versions[goodV].State = "current"
	n := len(r.db.versions)
	r.db.now = t0.Add(2 * time.Hour)
	r.step()
	if !r.db.alertOpen(AlertRestored, closed.NewKey(scopeRelease)) {
		t.Errorf("catalog_restored was not raised")
	}
	if len(r.db.versions) != n {
		t.Errorf("a build ran although nothing could be restored")
	}
}

// After a run of failed builds the live pair is still found (S2-r1-14).
func TestVersionWindowKeepsTheLivePair(t *testing.T) {
	r := newRig(t, baseMap())
	for v := int64(1); v <= 12; v++ {
		st := "failed"
		switch v {
		case 1:
			st = "previous"
		case 2:
			st = "current"
		}
		r.db.versions[v] = &store.CatalogVersion{Version: v, State: st, Trigger: TriggerSchedule, Inputs: []byte(`{}`), Report: []byte(`{}`), CreatedAt: t0}
	}
	var vs []store.CatalogVersion
	if err := r.cat.do(context.Background(), func(tx Tx) (err error) { vs, err = versionWindow(tx, 5); return err }); err != nil {
		t.Fatal(err)
	}
	if currentVersion(vs) == nil || vs[0].Version != 12 {
		t.Fatalf("the window lost the current version: %+v", vs)
	}
}

// The public-sources prune keeps the row of the geoip source, which the geoip importer owns (S2-r1-18).
func TestReleaseKeepsTheGeoIPPublicSourceRow(t *testing.T) {
	r := newRig(t, baseMap())
	r.db.public["dbip"] = "2026-12"
	r.step()
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 60)))
	if _, ok := r.db.public["dbip"]; !ok {
		t.Errorf("a release deleted the DB-IP row")
	}
}

// 6.8 item 6: a held base writes counts.added as the never-proxied rows the new base has and the accepted one lacks, and counts.removed as the rows the
// accepted one has and the new one lacks, and the two agree with the sample's added_no_redirect and removed_no_redirect. The fixture makes the two
// numbers differ (2 and 1) so a swap or a copy of one into the other is seen.
//
// Mutations: the arguments of addedNoRedirect swapped (Added 1, Removed 2); Removed written as the same number as Added (2 and 2); the counts left out
// of the held row (the sample would still name them).
func TestAHeldBasesCountsAreItsNeverProxiedRowsEachWay(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	if r.acceptedOf("base") == nil {
		t.Fatal("the first base was not accepted")
	}
	next := baseMap()
	// The accepted base has example-bank.com and api.example-pay.com. This one keeps the first, drops the second and gives two new rows.
	next[base.FileNoRedirect] = &fstest.MapFile{Data: []byte("domain example-bank.com filtered-in-iran\ndomain other-bank.com filtered-in-iran\ndomain third-bank.com filtered-in-iran\n")}
	if _, err := r.cat.acceptBaseFS(context.Background(), next, originBundle, nil); err != nil {
		t.Fatal(err)
	}
	held := r.heldOf("base")
	if held == nil || len(held.Reasons) != 1 || held.Reasons[0] != reasonBase {
		t.Fatalf("held %+v", held)
	}
	var smp struct {
		Added   int `json:"added_no_redirect"`
		Removed int `json:"removed_no_redirect"`
	}
	if err := json.Unmarshal(held.Sample, &smp); err != nil {
		t.Fatalf("sample %s: %v", held.Sample, err)
	}
	hc := parseCounts(held.Counts)
	if hc.Added == nil || hc.Removed == nil {
		t.Fatalf("counts %s", held.Counts)
	}
	if *hc.Added != 2 || *hc.Removed != 1 {
		t.Errorf("counts added %d removed %d, want 2 and 1 (other-bank.com and third-bank.com come; api.example-pay.com goes)", *hc.Added, *hc.Removed)
	}
	if int(*hc.Added) != smp.Added || int(*hc.Removed) != smp.Removed {
		t.Errorf("the counts (%d, %d) and the sample (%d, %d) disagree", *hc.Added, *hc.Removed, smp.Added, smp.Removed)
	}
}
