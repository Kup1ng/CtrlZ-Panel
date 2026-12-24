package analytics

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The change figures and the Trending list compare a range with the equal period before it (spec p5-analytics 6.5). Where that
// period is partly past the retention, hidden by a Clear or lost, neither is made: a figure against a hole says nothing of the
// traffic.
func TestAPeriodBeforeThatIsNotAllThereIsNotComparedWith(t *testing.T) {
	gaps := func(n int) (out []time.Time) {
		for i := range n {
			out = append(out, testNow.Add(-36*time.Hour+time.Duration(i)*5*time.Minute))
		}
		return out
	}
	cleared := FloorTimes{All: testNow.Add(-36 * time.Hour)} // inside the day before the range
	for name, x := range map[string]struct {
		access func(a *Access)
		rng    Range
		filter Filters
		whole  bool
	}{
		"all there": {rng: day(), whole: true},
		// Mutation: the retention of the account is not looked at.
		"past the retention":   {access: func(a *Access) { a.AggMonths = 1 }, rng: Range{From: testNow.Add(-20 * 24 * time.Hour), To: testNow}},
		"cleared":              {access: func(a *Access) { a.Tenant = cleared }, rng: day()},
		"one Endpoint cleared": {access: func(a *Access) { a.Endpoints = map[uuid.UUID]FloorTimes{epB: cleared} }, rng: day()},
		// Mutation: the Clear of an Endpoint outside the filter hides the comparison of another.
		"another Endpoint cleared": {access: func(a *Access) { a.Endpoints = map[uuid.UUID]FloorTimes{epB: cleared} }, rng: day(), filter: Filters{EndpointID: epA}, whole: true},
		// A hundredth of a day is 14 minutes: two lost buckets are under it and three are over.
		"a little lost": {access: func(a *Access) { a.OwnGaps = gaps(2) }, rng: day(), whole: true},
		"lost":          {access: func(a *Access) { a.OwnGaps = gaps(3) }, rng: day()},
		// Mutation: a gap of the range itself takes the comparison away.
		"lost in the range only": {access: func(a *Access) {
			a.OwnGaps = []time.Time{testNow.Add(-time.Hour), testNow.Add(-2 * time.Hour), testNow.Add(-3 * time.Hour)}
		}, rng: day(), whole: true},
		// Mutation: the marks of every node count, so a node of another pair switches the comparison off.
		"lost by a node of another pair": {access: func(a *Access) { a.Gaps = gaps(3) }, rng: day(), whole: true},
	} {
		conn, dir := &fakeConn{}, newDir()
		if x.access != nil {
			x.access(&dir.access)
		}
		s := scopeFor(t, tenA, conn, dir)
		sum, err := s.Summary(context.Background(), x.rng, x.filter)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if (sum.Previous != nil) != x.whole {
			t.Errorf("%s: the earlier period of the summary is %v, want whole %v", name, sum.Previous, x.whole)
		}
		for _, by := range []By{ByEndpoint, ByClient} {
			conn.reset()
			top, err := s.Top(context.Background(), TopRequest{By: by, Sort: SortTrending, Limit: 10, Range: x.rng, Filters: x.filter})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			listed := false
			for _, r := range conn.seen {
				listed = listed || strings.Contains(r.sql, "AS k1")
			}
			// Mutation: the list is read and ordered by a change against the hole.
			if top.Comparable != x.whole || listed != x.whole || (!x.whole && len(top.Items) != 0) {
				t.Errorf("%s, trending by %s: comparable %v, list read %v, %d items", name, by, top.Comparable, listed, len(top.Items))
			}
		}
		// A list by count needs no earlier period.
		top, err := s.Top(context.Background(), TopRequest{By: ByEndpoint, Sort: SortDesc, Limit: 10, Range: x.rng, Filters: x.filter})
		if err != nil || !top.Comparable {
			t.Errorf("%s, by count: comparable %v, %v", name, top.Comparable, err)
		}
	}
}

// One account's Clear takes its own comparison away and nobody else's.
func TestTheClearOfOneTenantDoesNotTouchTheComparisonOfAnother(t *testing.T) {
	a, b := newDir(), newDir()
	a.access.Tenant = FloorTimes{All: testNow.Add(-36 * time.Hour)}
	for tenant, x := range map[uuid.UUID]struct {
		dir   *fakeDir
		whole bool
	}{tenA: {a, false}, tenB: {b, true}} {
		sum, err := scopeFor(t, tenant, &fakeConn{}, x.dir).Summary(context.Background(), day(), Filters{})
		if err != nil || (sum.Previous != nil) != x.whole {
			t.Errorf("tenant %v: previous %v, %v", tenant, sum.Previous, err)
		}
	}
}

// The edge: an earlier period that begins at the first kept time is whole, and one bucket earlier is not.
func TestTheEarlierPeriodMayBeginAtTheFirstKeptTime(t *testing.T) {
	s := scopeFor(t, tenA, &fakeConn{}, newDir())
	first := s.acc.retentionStart(TableCounts)
	if !s.previousWhole(TableCounts, first, first.Add(24*time.Hour), uuid.Nil) {
		t.Error("a period that begins with the retention") // Mutation: the edge itself counts as missing.
	}
	if s.previousWhole(TableCounts, first.Add(-30*time.Minute), first.Add(24*time.Hour), uuid.Nil) {
		t.Error("a period that begins before the retention")
	}
}

// A day on which the log was cut holds only part of the rows, so a figure read from them is not compared with it: it would call the
// traffic new. A filter outside the counters' key is what sends the change figure and the Trending list to the raw log. The counters
// are never cut, the mark of one account is not the other's, and a cut of the range itself is what Partial Data is for.
func TestALogCutTakesTheComparisonOfRawFedFiguresFromItsOwnTenant(t *testing.T) {
	midnight := func(at time.Time) time.Time { return at.UTC().Truncate(24 * time.Hour) }
	before := midnight(testNow.Add(-48 * time.Hour)) // a day that touches the period before and not the range
	raw := Filters{Domain: "ads.example.com"}
	for name, x := range map[string]struct {
		cut   LogCut
		whole bool
	}{
		// Mutation: previousWhole does not look at the cuts.
		"the plan, the day before": {cut: LogCut{Day: before, Reason: CutPlan}},
		// Mutation: only the cuts of the plan count.
		"the disk, the day before": {cut: LogCut{Day: before, Reason: CutDisk}},
		// Mutation: any cut of the account takes the comparison, wherever it lies.
		"the range itself": {cut: LogCut{Day: midnight(testNow), Reason: CutPlan}, whole: true},
	} {
		a, b := newDir(), newDir()
		a.access.LogCuts = []LogCut{x.cut}
		for tenant, y := range map[uuid.UUID]struct {
			dir   *fakeDir
			whole bool
		}{tenA: {a, x.whole}, tenB: {b, true}} {
			s := scopeFor(t, tenant, &fakeConn{}, y.dir)
			top, err := s.Top(context.Background(), TopRequest{By: ByClient, Sort: SortTrending, Limit: 10, Range: day(), Filters: raw})
			if err != nil || top.Comparable != y.whole {
				t.Errorf("%s, tenant %v: trending clients of one name comparable %v, %v, want %v", name, tenant, top.Comparable, err, y.whole)
			}
			sum, err := s.Summary(context.Background(), day(), raw)
			if err != nil || (sum.Previous != nil) != y.whole {
				t.Errorf("%s, tenant %v: the earlier period of one name is %v, %v, want whole %v", name, tenant, sum.Previous, err, y.whole)
			}
			// Mutation: the cuts are asked of a counter table too, which the ceiling never touches.
			sum, err = s.Summary(context.Background(), day(), Filters{})
			if err != nil || sum.Previous == nil {
				t.Errorf("%s, tenant %v: the counters lost their earlier period: %v", name, tenant, err)
			}
		}
	}
}
