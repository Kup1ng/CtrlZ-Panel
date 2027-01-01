package importer

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Tests of the second review round of S2 (S2-r2-*), on the in-memory database of fakedb_test.go.

// twoRevisionRig leaves nocoin with a previous revision a and an accepted revision b, and a current version built from b.
func twoRevisionRig(t *testing.T) (r *rig, a, b *fakeRev) {
	t.Helper()
	r = newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	a = r.acceptedOf("nocoin")
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 95)+hosts("b", 5)))
	b = r.acceptedOf("nocoin")
	if b == nil || b.ID == a.ID {
		t.Fatalf("setup: the second revision of nocoin was not accepted")
	}
	return r, a, b
}

// A restore whose build is refused must leave the replaced revision accepted, with its body and files: the version that stays current uses it, and every
// later build would otherwise include the revision that was just refused (S2-r2-5).
func TestRefusedRestoreLeavesTheCurrentVersionsRevisions(t *testing.T) {
	r, a, b := twoRevisionRig(t)
	ctx := context.Background()
	nocoin, _ := r.reg.Get("nocoin")
	r.cat.cfg.Lab = false // the floors of S11 refuse a base this small
	before := currentOf(r.db)
	res, _, err := r.cat.restore(ctx, restoreParams{}, uuid.New())
	if err != nil || res != builtFailed {
		t.Fatalf("restore: %v %v (the build was meant to be refused)", res, err)
	}
	if a.State != revPrevious || b.State != revAccepted {
		t.Fatalf("a refused restore changed the revisions: good %s, replaced %s", a.State, b.State)
	}
	if !r.cat.hasFiles(nocoin, b.SHA256) {
		t.Fatalf("a refused restore removed the files of the revision the current version uses")
	}
	if currentOf(r.db) != before {
		t.Fatalf("the current version changed: %d -> %d", before, currentOf(r.db))
	}
}

// A clean stop in the middle of a restore build puts the rows back too, so the hourly build does not release the restore by itself.
func TestStoppedRestoreLeavesTheCurrentVersionsRevisions(t *testing.T) {
	r, a, b := twoRevisionRig(t)
	nocoin, _ := r.reg.Get("nocoin")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := r.cat.restore(ctx, restoreParams{}, uuid.New()); err == nil {
		t.Fatalf("a restore under a stopped context did not say so")
	}
	if a.State != revPrevious || b.State != revAccepted || !r.cat.hasFiles(nocoin, b.SHA256) {
		t.Fatalf("a stopped restore changed the revisions: good %s, replaced %s", a.State, b.State)
	}
	for v, row := range r.db.versions {
		if row.State == stateStaged {
			t.Fatalf("version %d stayed staged", v)
		}
	}
}

// A later base that keeps every service but changes a rewrite and empties the protected list shows both in the sample of the held revision, rewrites
// first, and every row stays within the 4 KiB of its file (S2-r2-1).
func TestHeldBaseSampleShowsTheRewritesAndTheProtectedList(t *testing.T) {
	r := newRig(t, baseMap())
	ctx := context.Background()
	r.step()
	next := baseMap()
	next[base.FileRewrites] = &fstest.MapFile{Data: []byte(`[{"kind":"safe_search","name":"www.google.com","target":"evil.example"},{"kind":"youtube","name":"www.youtube.com","target":"restrict.youtube.com"}]`)}
	next[base.FileProtected] = &fstest.MapFile{Data: []byte("\n")}
	if _, err := r.cat.acceptBaseFS(ctx, next, originBundle, nil); err != nil {
		t.Fatal(err)
	}
	held := r.heldOf("base")
	if held == nil {
		t.Fatalf("a later base did not wait")
	}
	var smp struct {
		Files []fileSample `json:"files"`
	}
	if err := json.Unmarshal(held.Sample, &smp); err != nil {
		t.Fatalf("the sample does not read: %v: %s", err, held.Sample)
	}
	if len(smp.Files) != 2 || smp.Files[0].File != base.FileRewrites || smp.Files[1].File != base.FileProtected {
		t.Fatalf("files of the sample (rewrites first): %+v", smp.Files)
	}
	rw := smp.Files[0]
	if len(rw.Added) != 1 || !strings.Contains(rw.Added[0], "evil.example") || len(rw.Removed) != 1 || !strings.Contains(rw.Removed[0], "forcesafesearch.google.com") {
		t.Errorf("the changed rewrite: %+v", rw)
	}
	if pr := smp.Files[1]; pr.RemovedCount != 2 || len(pr.Removed) != 2 || pr.AddedCount != 0 {
		t.Errorf("the emptied protected list: %+v", pr)
	}
}

// One file with far more rows than fit is cut at 4 KiB, with the full counts and the mark.
func TestFileSampleIsCutAtItsBudget(t *testing.T) {
	var added []string
	for i := 0; i < 2000; i++ {
		added = append(added, strings.Repeat("x", 60)+strings.Repeat("y", i%3))
	}
	fs := cutFileSample("protected.txt", added, []string{"gone.example"})
	enc, _ := json.Marshal(fs.Added)
	if !fs.Truncated || fs.AddedCount != 2000 || fs.RemovedCount != 1 || len(enc) > fileSampleBytes || len(fs.Removed) != 1 {
		t.Fatalf("cut sample: truncated %v, counts %d/%d, %d bytes, %d removed", fs.Truncated, fs.AddedCount, fs.RemovedCount, len(enc), len(fs.Removed))
	}
}

// An export's validator is written only when none of its cuts failed on the body: otherwise the next poll is answered 304 and the failed cut is marked ok
// without being judged again (S2-r2-2).
func TestExportValidatorWaitsForItsCuts(t *testing.T) {
	for _, missing := range []bool{false, true} {
		r := newRigWith(t, baseMap(), "geosite")
		parent, _ := r.reg.Get("geosite")
		var text strings.Builder
		text.WriteString("lists:\n")
		skipped := false
		for _, cut := range r.cat.cutsOf(parent.ID) {
			if missing && !skipped {
				skipped = true // one cut has no list in this export
				continue
			}
			text.WriteString("  - name: " + cut.Cut.List + "\n    length: 1\n    rules:\n      - domain:" + strings.NewReplacer("!", "x", "_", "-").Replace(cut.Cut.List) + ".example\n")
		}
		d := fetchOf(t, source.ClassFilters, "geosite", testLicence, t0, text.String())
		withETag(t, d, "E1")
		r.importFilters(d)
		got := r.db.sources["geosite"].ETag
		if !missing && (got == nil || *got != "E1") {
			t.Fatalf("a clean pass did not store the validator: %v", got)
		}
		if missing && got != nil {
			t.Fatalf("the validator was stored although a cut failed: %s", *got)
		}
	}
}

// OPS's rollback of filters pays an owed restore first, and that restore is the undo it asks for (6.5, S2-r2-4): it must not run the restore of the pair
// after it, which would put the bad version back.
func TestRollbackPaysTheOwedRestoreFirst(t *testing.T) {
	r, a, b := twoRevisionRig(t)
	var badV, goodV int64
	for v, row := range r.db.versions {
		switch row.State {
		case stateCurrent:
			badV = v
		case statePrevious:
			goodV = v
		}
	}
	// What the compiler's failure does to the pair (C1): the bad version is failed, the previous one is current again.
	r.db.versions[badV].State = stateFailed
	r.db.versions[goodV].State = stateCurrent
	res, err := r.cat.Importer(source.ClassFilters).Rollback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cur := currentOf(r.db)
	if cur == 0 || r.db.versions[cur].Trigger != TriggerRestore || res.Version() != uint64(cur) {
		t.Fatalf("rollback answered %+v, current %d", res, cur)
	}
	if a.State != revAccepted || b.State != revRejected {
		t.Fatalf("after the rollback: good %s, bad %s", a.State, b.State)
	}
	// The update pages read this mark when the answer was never written (p6-ops 6.2 item 5). Mutations: Rollback asking for no mark; the mark
	// dropped for an owed build.
	if doc := docOf(*r.db.versions[cur]); !doc.Pair || len(doc.Swap) != 0 {
		t.Fatalf("the owed restore that a rollback paid: %s", r.db.versions[cur].Inputs)
	}
}

// scriptedResolver answers every name with no address, and panics on the first lookup when panicFirst is set.
type scriptedResolver struct {
	mu         sync.Mutex
	calls      int
	panicFirst bool
}

func (s *scriptedResolver) Lookup(context.Context, string) ([]netip.Addr, error) {
	s.mu.Lock()
	s.calls++
	n := s.calls
	s.mu.Unlock()
	if s.panicFirst && n == 1 {
		panic("a lookup that panics")
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

func (s *scriptedResolver) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// withLoop runs RunChecks of the rig until the test ends.
func withLoop(t *testing.T, r *rig) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	safego.Go(nil, unitChecks, func() {
		defer close(done)
		_ = r.cat.RunChecks(ctx)
	})
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// A check_domains request is done only when a run is under way: with no resolver, or with the lease held by another worker, it fails, so the page does not
// say the checks ran when they did not (S2-r2-3, S2-r2-6).
func TestCheckDomainsRequestAnswersFromTheRun(t *testing.T) {
	t.Run("no resolver", func(t *testing.T) {
		r := newRig(t, baseMap())
		q := r.ask(ReqCheckDomains, struct{}{})
		r.step()
		if q.State != "failed" || q.Error == nil || *q.Error != errInternal {
			t.Fatalf("request %s %v", q.State, q.Error)
		}
	})
	t.Run("the lease is another worker's", func(t *testing.T) {
		r := newRig(t, baseMap())
		res := &scriptedResolver{}
		r.cat.cfg.Resolver = res
		r.db.leaseHeldByOther = true
		withLoop(t, r)
		waitFor(t, "the first pass", func() bool { r.db.mu.Lock(); defer r.db.mu.Unlock(); return r.db.leaseCalls > 0 })
		q := r.ask(ReqCheckDomains, struct{}{})
		r.step()
		if q.State != "failed" || res.count() != 0 {
			t.Fatalf("request %s, lookups %d", q.State, res.count())
		}
		if r.cat.lastChecks.Load() != 0 {
			t.Errorf("a pass that did not get the lease was stamped as a run: the next try would wait a day")
		}
	})
	t.Run("a run begins", func(t *testing.T) {
		r := newRig(t, baseMap())
		r.cat.cfg.Resolver = &scriptedResolver{}
		withLoop(t, r)
		waitFor(t, "the first run", func() bool { return r.cat.lastChecks.Load() != 0 })
		q := r.ask(ReqCheckDomains, struct{}{})
		r.step()
		if q.State != "done" {
			t.Fatalf("request %s %v", q.State, q.Error)
		}
	})
}

// A panic in one pass of the loop costs that pass: the next ask is still served (S2-r2-7).
func TestChecksLoopSurvivesAPanickingPass(t *testing.T) {
	r := newRig(t, baseMap())
	res := &scriptedResolver{panicFirst: true}
	r.cat.cfg.Resolver = res
	r.db.dueRows = []store.CatalogDomainCheck{{Pattern: "a.example", State: domUnknown}}
	withLoop(t, r)
	waitFor(t, "the first lookup", func() bool { return res.count() >= 1 })
	// The pass that panicked answered nothing and stamped nothing; the loop is alive and takes the next ask.
	q := r.ask(ReqCheckDomains, struct{}{})
	r.step()
	if q.State != "done" {
		t.Fatalf("after a panic the request is %s %v", q.State, q.Error)
	}
	waitFor(t, "the lookup of the second pass", func() bool { return res.count() >= 2 })
}
