package importer

import (
	"context"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// importBundle is an upload whose manifest says it was made at created.
func (r *rig) importBundle(dir fstest.MapFS, created time.Time) updates.Result {
	r.t.Helper()
	res, err := r.cat.Importer(source.ClassFilters).Import(context.Background(), dir, &updates.Manifest{CreatedAt: created.Unix()}, updates.OriginUpload)
	if err != nil {
		r.t.Fatalf("import of a bundle: %v", err)
	}
	return res
}

// p6-catalog 13: a bundle made before the source's last good fetch takes nothing back. Content that the accepted revision replaced (here the
// `previous` one) is skipped, content equal to the accepted revision is read but leaves last_success_at where it was, and a bundle made after
// the last fetch is taken like any other.
func TestABundleOlderThanTheLastFetchTakesNoSourceBack(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	first := r.acceptedOf("nocoin")
	r.db.now = t0.Add(2 * time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(2*time.Hour), hosts("a", 95)+hosts("b", 5)))
	second := r.acceptedOf("nocoin")
	if first == nil || second == nil || first.ID == second.ID {
		t.Fatalf("setup: two accepted revisions expected, got %v and %v", first, second)
	}
	last := func() time.Time { return *r.db.sources["nocoin"].LastSuccessAt }
	if !last().Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("setup: last_success_at %v", last())
	}

	// The old content, in a bundle made an hour after the first fetch and an hour before the second.
	r.importBundle(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 100)), t0.Add(time.Hour))
	if got := r.acceptedOf("nocoin"); got == nil || got.ID != second.ID {
		t.Fatalf("an older bundle took the previous revision back: accepted is %v", got)
	}
	if first.State != revPrevious {
		t.Fatalf("the replaced revision is %q after the older bundle", first.State)
	}
	if !last().Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("last_success_at moved to %v", last())
	}

	// The accepted content again, in the same older bundle: nothing to take, and the date of the source does not go back.
	r.importBundle(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 95)+hosts("b", 5)), t0.Add(time.Hour))
	if got := r.acceptedOf("nocoin"); got == nil || got.ID != second.ID || !last().Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("accepted %v, last_success_at %v after the accepted content in an older bundle", got, last())
	}

	// A bundle made after the last fetch brings new content and is accepted.
	r.db.now = t0.Add(3 * time.Hour)
	r.importBundle(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(3*time.Hour), hosts("a", 90)+hosts("c", 10)), t0.Add(3*time.Hour))
	third := r.acceptedOf("nocoin")
	if third == nil || third.ID == second.ID {
		t.Fatalf("a newer bundle was not accepted: %v", third)
	}
	if !last().Equal(t0.Add(3 * time.Hour)) {
		t.Fatalf("last_success_at %v after the newer bundle", last())
	}
}

// The same old bundle is taken when the source has no accepted revision to protect (a first install after a failed fetch), so the rule never
// leaves a panel with nothing.
func TestAnOlderBundleIsTakenWhenTheSourceHasNothingAccepted(t *testing.T) {
	r := newRig(t, baseMap())
	r.db.now = t0.Add(3 * time.Hour)
	if err := r.cat.ensureSources(context.Background()); err != nil {
		t.Fatal(err)
	}
	late := t0.Add(2 * time.Hour)
	r.db.sources["nocoin"].LastSuccessAt = &late
	r.importBundle(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)), t0)
	if r.acceptedOf("nocoin") == nil {
		t.Fatal("a bundle for a source with nothing accepted was skipped")
	}
}
