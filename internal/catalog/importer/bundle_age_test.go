package importer

import (
	"context"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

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

// A source that has never had content pass has no last_success_at, so no bundle is "older" for it: the first install takes what it is given.
func TestAnOlderBundleIsTakenWhenTheSourceNeverSucceeded(t *testing.T) {
	r := newRig(t, baseMap())
	r.db.now = t0.Add(3 * time.Hour)
	if err := r.cat.ensureSources(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.importBundle(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)), t0)
	if r.acceptedOf("nocoin") == nil {
		t.Fatal("a bundle for a source that never succeeded was skipped")
	}
}

// CB1-r1-5 and r1-7: a source whose only revision is held has a last_success_at too. An older bundle with other content must not delete the
// held revision a person has yet to review, nor take last_success_at back.
func TestAnOlderBundleDoesNotReplaceAHeldFirstRevision(t *testing.T) {
	r := newRigWith(t, baseMap(), "nocoin", "hagezi/pro")
	r.importFilters(fetchOf(t, source.ClassFilters, "hagezi/pro", testLicence, t0, hageziBody("25 Nov 2026 07:34 UTC", "2026.1125.0734.25")))
	held := r.heldOf("hagezi/pro")
	if held == nil || r.acceptedOf("hagezi/pro") != nil {
		t.Fatalf("setup: want a held first revision and nothing accepted, got %v", held)
	}
	before := *r.db.sources["hagezi/pro"].LastSuccessAt
	older := t0.Add(-time.Hour)
	r.importBundle(fetchOf(t, source.ClassFilters, "hagezi/pro", testLicence, older, hageziBody("24 Nov 2026 07:34 UTC", "2026.1124.0734.24")+"d.example\n"), older)
	if got := r.heldOf("hagezi/pro"); got == nil || got.ID != held.ID {
		t.Fatalf("an older bundle replaced the held revision: %v", got)
	}
	if got := *r.db.sources["hagezi/pro"].LastSuccessAt; !got.Equal(before) {
		t.Fatalf("last_success_at moved from %v to %v", before, got)
	}
}

// CB1-r1-2: content whose own date is older than the accepted revision's is skipped when it comes in a bundle, even when the bundle itself is
// not older than the last fetch. It is no failure of the source.
func TestABundleWithAnOlderFileDateIsSkippedAndNoStrike(t *testing.T) {
	r := newRigWith(t, baseMap(), "nocoin", "hagezi/pro")
	ctx := context.Background()
	r.importFilters(fetchOf(t, source.ClassFilters, "hagezi/pro", testLicence, t0, hageziBody("25 Nov 2026 07:34 UTC", "2026.1125.0734.25")))
	h := r.heldOf("hagezi/pro")
	if h == nil {
		t.Fatal("setup: the first body was not held")
	}
	if code, err := r.cat.decideRevision(ctx, ReqAccept, h.ID, uuid.New()); err != nil || code != "" {
		t.Fatalf("accept: %q %v", code, err)
	}
	acc := r.acceptedOf("hagezi/pro")
	if acc == nil {
		t.Fatal("setup: nothing accepted")
	}
	r.importBundle(fetchOf(t, source.ClassFilters, "hagezi/pro", testLicence, t0, hageziBody("24 Nov 2026 07:34 UTC", "2026.1124.0734.24")), t0)
	if got := r.acceptedOf("hagezi/pro"); got == nil || got.ID != acc.ID {
		t.Fatalf("accepted revision is %v after a bundle with an older file date", got)
	}
	if s := r.db.sources["hagezi/pro"]; s.State == stateFailing || s.Failures != 0 {
		t.Fatalf("the source took a strike for a stale file in a bundle: state %q, failures %d", s.State, s.Failures)
	}
}

// CB1-r1-4: the base is a source too. The same base in an older bundle does not move its last_success_at back.
func TestTheSameBaseInAnOlderBundleLeavesItsLastSuccess(t *testing.T) {
	r := newRig(t, baseMap())
	ctx := context.Background()
	if err := r.cat.ensureSources(ctx); err != nil {
		t.Fatal(err)
	}
	late, early := t0.Add(2*time.Hour), t0.Add(time.Hour)
	if _, err := r.cat.acceptBaseFS(ctx, baseMap(), originBundle, &late); err != nil {
		t.Fatal(err)
	}
	if _, err := r.cat.acceptBaseFS(ctx, baseMap(), originBundle, &early); err != nil {
		t.Fatal(err)
	}
	if got := r.db.sources[sourceBase].LastSuccessAt; got == nil || !got.Equal(late) {
		t.Fatalf("base last_success_at %v, want %v", got, late)
	}
}
