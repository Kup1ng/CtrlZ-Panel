package analytics

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// P5 5.6 and 6.5: a day on which the hub refused rows of the account is named in the coverage of every widget fed by raw rows whose
// range touches it, instead of `shed`. A has a day the plan cut, B a day the disk cut, and each reads only its own.
//
// Mutations: coverage() that never asks cutIn (no `capped`, `shed` instead); cutIn that swaps the two reasons; `shed` added beside a
// named day; a day outside the range that is still named; a counter widget that is given a reason of the log.
func TestCoverageNamesTheCutDaysOfTheAccount(t *testing.T) {
	midnight := testNow.Truncate(24 * time.Hour)
	// Half of the counted queries are in the raw log, so without a named day the reason would be `shed`.
	halfRaw := func() *fakeConn {
		return scripted(func(r recorded) [][]any {
			if strings.Contains(r.sql, "AS n") {
				if strings.Contains(r.sql, "FROM ctrlz.agg_reason") {
					return [][]any{{50}}
				}
				return [][]any{{100}}
			}
			return nil
		})
	}
	reasons := func(tenant uuid.UUID, cuts ...LogCut) (top, series string) {
		t.Helper()
		dir := newDir()
		dir.access.LogCuts = cuts
		s := scopeFor(t, tenant, halfRaw(), dir)
		got, err := s.Top(context.Background(), TopRequest{By: ByFilter, Sort: SortDesc, Limit: 5, Range: day()})
		if err != nil {
			t.Fatal(err)
		}
		counters, err := s.Series(context.Background(), day(), Filters{})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(got.Coverage.Reasons, ","), strings.Join(counters.Coverage.Reasons, ",")
	}
	for _, c := range []struct {
		name   string
		tenant uuid.UUID
		cuts   []LogCut
		want   string
	}{
		{"no cut day", tenA, nil, ReasonShed},
		{"A, today cut by the plan", tenA, []LogCut{{Day: midnight, Reason: CutPlan}}, ReasonCapped},
		{"B, yesterday cut by the disk", tenB, []LogCut{{Day: midnight.Add(-24 * time.Hour), Reason: CutDisk}}, ReasonDiskLow},
		{"both reasons", tenA, []LogCut{{Day: midnight, Reason: CutDisk}, {Day: midnight, Reason: CutPlan}}, ReasonCapped + "," + ReasonDiskLow},
		{"a day before the range", tenB, []LogCut{{Day: midnight.Add(-10 * 24 * time.Hour), Reason: CutPlan}}, ReasonShed},
	} {
		top, series := reasons(c.tenant, c.cuts...)
		if top != c.want {
			t.Errorf("%s: a widget of raw rows names %q, want %q", c.name, top, c.want)
		}
		if strings.Contains(series, ReasonCapped) || strings.Contains(series, ReasonDiskLow) || strings.Contains(series, ReasonShed) {
			t.Errorf("%s: a widget of counters names %q: the counters are whole", c.name, series)
		}
	}
}

// A row past the account's split budget reaches agg_reason as a rule decision with no rule (5.6, migration 0004), so a list of rules
// leaves it out, the rows and their total alike; a list of filters has no such rows to leave out.
//
// Mutations: the empty reference listed as a rule nobody can name; the condition on the rows and not on the total (the shares no longer
// add up); the condition put on every dimension.
func TestARuleListLeavesOutDecisionsKeptWithoutTheirRule(t *testing.T) {
	const cond = "decision_ref != ''"
	for _, c := range []struct {
		by   By
		want bool
	}{{ByRule, true}, {ByFilter, false}, {ByService, false}} {
		var listed, totals []bool
		conn := scripted(func(r recorded) [][]any {
			switch {
			case strings.Contains(r.sql, "AS total"):
				totals = append(totals, strings.Contains(r.sql, cond))
				return [][]any{{0}}
			case strings.Contains(r.sql, "AS k1"):
				listed = append(listed, strings.Contains(r.sql, cond))
			}
			return nil
		})
		s := scopeFor(t, tenA, conn, newDir())
		if _, err := s.Top(context.Background(), TopRequest{By: c.by, Sort: SortDesc, Limit: 5, Range: day()}); err != nil {
			t.Fatal(err)
		}
		if len(listed) != 1 || len(totals) != 1 || listed[0] != c.want || totals[0] != c.want {
			t.Errorf("%v: the list %v and the total %v carry the condition, want %v for both", c.by, listed, totals, c.want)
		}
	}
}
