package importer

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

const zeroSHA = "0000000000000000000000000000000000000000000000000000000000000000"

// fetchOf writes the directory a fetch run leaves for one source of one data file: sources.json, the body and the licence.
func fetchOf(t *testing.T, class source.Class, id, licence string, at time.Time, body string) fstest.MapFS {
	t.Helper()
	dir := strings.ReplaceAll(id, "/", "~")
	e := fetcher.Entry{ID: id, Result: fetcher.ResultOK, FetchedAt: at,
		Licence: &fetcher.Blob{Name: fetcher.LicenceFile, SHA256: zeroSHA, Size: int64(len(licence))},
		Files:   []fetcher.Blob{{Name: "0.gz", SHA256: zeroSHA, Size: int64(len(body))}}}
	m, err := json.Marshal(fetcher.Manifest{Version: 1, Class: class, Sources: []fetcher.Entry{e}})
	if err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{
		fetcher.ManifestName:            {Data: m},
		dir + "/" + fetcher.LicenceFile: {Data: gzBytes(t, licence)},
		dir + "/0.gz":                   {Data: gzBytes(t, body)},
	}
}

func hosts(prefix string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "0.0.0.0 %s%d.example\n", prefix, i)
	}
	return b.String()
}

func (r *rig) importFilters(dir fstest.MapFS) updates.Result {
	r.t.Helper()
	res, err := r.cat.Importer(source.ClassFilters).Import(context.Background(), dir, nil, updates.OriginOnline)
	if err != nil {
		r.t.Fatalf("import: %v", err)
	}
	return res
}

func (r *rig) heldOf(id string) *fakeRev {
	for _, x := range r.db.revs {
		if x.SourceID == id && x.State == revHeld {
			return x
		}
	}
	return nil
}

func TestFirstRevisionIsAcceptedAndReleased(t *testing.T) {
	r := newRig(t, baseMap())
	res := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 50)))
	if res.Outcome() != updates.OutcomeActivated {
		t.Fatalf("outcome %v reason %q code %q lasterr %v", res.Outcome(), res.Reason(), res.Code(), r.db.sources["nocoin"].LastError)
	}
	if r.acceptedOf("nocoin") == nil {
		t.Fatalf("no accepted revision: %+v", r.db.revs)
	}
	if r.db.sources["nocoin"].LastSuccessAt == nil {
		t.Errorf("the source row did not record the success")
	}
}

// The churn rule of 6.3: more than 30 percent of the entries and more than 20 of them changed holds the revision, and the accepted one keeps serving.
func TestChurnHoldsTheNewRevision(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	first := r.acceptedOf("nocoin")
	cur := currentOf(r.db)

	r.db.now = t0.Add(time.Hour)
	res := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 50)+hosts("b", 50)))
	if res.Outcome() != updates.OutcomeHeld || res.Reason() != reasonChurn {
		t.Fatalf("outcome %v reason %q", res.Outcome(), res.Reason())
	}
	if h := r.heldOf("nocoin"); h == nil || len(h.Reasons) != 1 || h.Reasons[0] != reasonChurn {
		t.Fatalf("held row: %+v", h)
	}
	if got := r.acceptedOf("nocoin"); got == nil || got.ID != first.ID {
		t.Errorf("the accepted revision changed")
	}
	if currentOf(r.db) != cur {
		t.Errorf("a version was released for a held revision")
	}
}

// Below both thresholds a change is accepted, which is what makes the rule a floor and not a freeze.
func TestSmallChangeIsAccepted(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	r.db.now = t0.Add(time.Hour)
	res := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 95)+hosts("b", 5)))
	if res.Outcome() != updates.OutcomeActivated {
		t.Fatalf("outcome %v reason %q", res.Outcome(), res.Reason())
	}
	prev := 0
	for _, x := range r.db.revs {
		if x.SourceID == "nocoin" && x.State == revPrevious {
			prev++
		}
	}
	if prev != 1 {
		t.Errorf("previous revisions = %d, want 1", prev)
	}
}

func TestLicenceChangeHolds(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	r.db.now = t0.Add(time.Hour)
	res := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", "A different licence", t0.Add(time.Hour), hosts("a", 100)))
	if res.Outcome() != updates.OutcomeHeld || res.Reason() != reasonLicence {
		t.Fatalf("outcome %v reason %q", res.Outcome(), res.Reason())
	}
}

// A body above the range of a first revision is held, not accepted.
func TestFirstRevisionOutOfRangeHolds(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, "")) // expect min 1
	if r.acceptedOf("nocoin") != nil {
		t.Errorf("an empty body became the accepted revision")
	}
}

// The same bytes again are not a new revision: no second row, nothing held.
func TestSameBodyIsUnchanged(t *testing.T) {
	r := newRig(t, baseMap())
	d := fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60))
	r.importFilters(d)
	n := len(r.db.revs)
	r.db.now = t0.Add(time.Hour)
	res := r.importFilters(d)
	if res.Outcome() != updates.OutcomeUnchanged || len(r.db.revs) != n {
		t.Fatalf("outcome %v, rows %d -> %d", res.Outcome(), n, len(r.db.revs))
	}
}
