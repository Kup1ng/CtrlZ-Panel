package updates_test

import (
	"slices"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-348 (a), p6-ops 6.1: the matrix of the ten classes, written out here from the table of the spec and not from classes.go, so that a change of an
// interval or of the age that makes a class stale has to change this test and the spec with it. The state test over the real SQL
// (TestAStaleGeoIPClassRaisesOneCriticalAlertAndAGoodMonthResolvesIt) checks one class at 59 and 61 days; this one fixes every class's number.
//
// Mutations, each failing the row beside it: StaleAfter of geoip or services lowered or raised (the table has 60 d for both, and the e2e test's 59 and
// 61 days sit on either side of it); the Xray row given an age (it is "none": a release hint is not a staleness); a swapped interval of dnsroot (12 h).
func TestTheMatrixOfClassesIsTheOneOfTheSpec(t *testing.T) {
	const day = 24 * time.Hour
	want := []struct {
		class                   updates.Class
		kind                    signv1.Kind
		interval, staleAfter    time.Duration
		data, published, mirror bool
	}{
		{updates.ClassFilters, signv1.Kind_KIND_FILTERS, day, 7 * day, true, false, false},
		{updates.ClassServices, signv1.Kind_KIND_SERVICES, 7 * day, 60 * day, true, false, false},
		{updates.ClassGeoIP, signv1.Kind_KIND_GEOIP, 7 * day, 60 * day, true, true, false},
		{updates.ClassDNSRoot, signv1.Kind_KIND_DNSROOT, 12 * time.Hour, 5 * day, true, true, false},
		{updates.ClassXray, signv1.Kind_KIND_XRAY, day, 0, false, false, true},
		{updates.ClassUnbound, signv1.Kind_KIND_UNBOUND, day, 120 * day, false, false, true},
		{updates.ClassNode, signv1.Kind_KIND_NODE, day, 180 * day, false, false, true},
		{updates.ClassPanel, signv1.Kind_KIND_PANEL, day, 180 * day, false, false, true},
		{updates.ClassOS, signv1.Kind_KIND_OS_DEBS, day, 45 * day, false, false, true},
		// The certificate class has no bundle, no interval and no age here: the issuer (5.4) owns its row.
		{updates.ClassCertificate, signv1.Kind_KIND_UNSPECIFIED, 0, 0, false, false, false},
	}
	var order []updates.Class
	for _, w := range want {
		order = append(order, w.class)
		got, ok := updates.SpecOf(w.class)
		if !ok {
			t.Errorf("%s: no matrix row", w.class)
			continue
		}
		if got.Kind != w.kind {
			t.Errorf("%s: kind %v, want %v", w.class, got.Kind, w.kind)
		}
		if got.Interval != w.interval {
			t.Errorf("%s: interval %v, want %v", w.class, got.Interval, w.interval)
		}
		if got.StaleAfter != w.staleAfter {
			t.Errorf("%s: stale after %v, want %v", w.class, got.StaleAfter, w.staleAfter)
		}
		if got.Data != w.data || got.Published != w.published || got.Release != w.mirror {
			t.Errorf("%s: data %v published %v release %v, want %v %v %v", w.class, got.Data, got.Published, got.Release, w.data, w.published, w.mirror)
		}
	}
	if got := updates.Classes(); !slices.Equal(got, order) {
		t.Errorf("classes %v, want the ten of 6.1 in its order %v", got, order)
	}
}
