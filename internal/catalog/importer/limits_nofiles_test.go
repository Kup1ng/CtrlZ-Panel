package importer

import (
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// T-157, p6-catalog 6.3 and 17.4, the judge called directly (as TestRevisionThatCouldOverflowTheNeverProxiedListIsHeld does): the tighter limits of
// bootmortis (removed 5%, added 10%), the 20-entry floor under them, the `uncompared` reason of the two import sources that have no files to compare,
// and the size rule judged from stored counts alone for any other source. Every comparison is strict, so the edge passes and one more is held.
//
// Mutations and the part each fails:
//   - the Limits branch of judge deleted (so bootmortis falls to the 30% rule): "removes 51 of 1000" and "adds 101 of 1000" pass where churn is expected;
//   - `changeMin` dropped from the Limits test: "removes 20 of 300" and "adds 20 of 100" are held;
//   - the `uncompared` case deleted: bootmortis and category-ir with no files give no reason;
//   - the size rule on stored counts deleted (`len(next.modes) == 0 && sizeChanged`): "grows 131 of 100" is not held;
//   - the no-files case made to diff against nothing: the no-files cases give churn, and the "size alone" cases are not alone;
//   - the range check of the no-files case deleted: "past the range with no files" gives nothing.
func TestTheTighterLimitsAndTheNoFilesPathOfTheJudge(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	c := &Catalog{}
	yesterday := parse.Stamps{Version: t0.Add(-48 * 3600e9), Modified: t0.Add(-48 * 3600e9)}
	today := parse.Stamps{Version: t0.Add(-3600e9), Modified: t0.Add(-3600e9)}

	// judge builds the accepted revision of `have` entries (keys 1..have), with its files when withFiles, and a new one of `have` entries minus the
	// first `removed` plus `added` new keys. The counts the accepted row stores are `have`.
	judge := func(t *testing.T, id string, have, removed, added int, withFiles bool) []string {
		t.Helper()
		src, ok := reg.Get(id)
		if !ok {
			t.Fatalf("no source %s", id)
		}
		old := seqKeys(1, uint64(have))
		next := &scanned{keys: append(slices.Clone(old[removed:]), seqKeys(1_000_000, uint64(added))...), stamps: today, same: true}
		acc := loaded{has: true, files: withFiles, stamp: yesterday, c: counts{Entries: int64(have)}}
		var cmp *scanned
		if withFiles {
			acc.keys = old
			cmp = &scanned{keys: old, stamps: yesterday}
		}
		got, err := c.judge(decideIn{src: src}, next, acc, cmp, t0)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(got)
		return got
	}

	t.Run("limits and floor with files", func(t *testing.T) {
		for _, tc := range []struct {
			name                 string
			have, removed, added int
			want                 []string
		}{
			// 5% of 1000 is 50: removing 50 passes (and would pass the 30% rule too), 51 is churn and nothing else (5.1% is far from the 30% of size).
			{"removes 50 of 1000", 1000, 50, 0, nil},
			{"removes 51 of 1000", 1000, 51, 0, []string{reasonChurn}},
			// 10% of 1000 is 100.
			{"adds 100 of 1000", 1000, 0, 100, nil},
			{"adds 101 of 1000", 1000, 0, 101, []string{reasonChurn}},
			// The floor: 20 of 300 is 6.7%, over the 5%, but the 20 names are not more than 20. The 21st is.
			{"removes 20 of 300", 300, 20, 0, nil},
			{"removes 21 of 300", 300, 21, 0, []string{reasonChurn}},
			// The same floor for the added side: 20 of 100 is 20%, over the 10%.
			{"adds 20 of 100", 100, 0, 20, nil},
			{"adds 21 of 100", 100, 0, 21, []string{reasonChurn}},
		} {
			for _, id := range []string{sourceBootmortis, sourceCategoryIR} {
				if got := judge(t, id, tc.have, tc.removed, tc.added, true); !slices.Equal(got, tc.want) {
					t.Errorf("%s %s: reasons %v, want %v", id, tc.name, got, tc.want)
				}
			}
		}
	})

	t.Run("an accepted revision with no files is uncompared", func(t *testing.T) {
		// The new revision equals the stored count, so no size reason hides behind the one under test.
		for _, id := range []string{sourceBootmortis, sourceCategoryIR} {
			if got := judge(t, id, 1000, 0, 0, false); !slices.Equal(got, []string{reasonUncompared}) {
				t.Errorf("%s with no files: reasons %v, want [uncompared]", id, got)
			}
		}
		// The control: an ordinary source with no files is not uncompared, and is not held for churn it cannot compute.
		if got := judge(t, "nocoin", 100, 0, 0, false); len(got) != 0 {
			t.Errorf("nocoin with no files and no change: reasons %v, want none", got)
		}
	})

	t.Run("an ordinary source with no files is judged by size on the stored counts", func(t *testing.T) {
		for _, tc := range []struct {
			name                 string
			have, removed, added int
			want                 []string
		}{
			// 30% of 100 is 30: 130 entries pass, 131 is size and, with nothing to compare, nothing else.
			{"grows to 130 of 100", 100, 0, 30, nil},
			{"grows to 131 of 100", 100, 0, 31, []string{reasonSize}},
			{"shrinks to 70 of 100", 100, 30, 0, nil},
			{"shrinks to 69 of 100", 100, 31, 0, []string{reasonSize}},
			// The floor of 20 names under the size rule: 20 of 50 is 40% and passes, 21 is held.
			{"grows by 20 of 50", 50, 0, 20, nil},
			{"grows by 21 of 50", 50, 0, 21, []string{reasonSize}},
			// A swap moves names and not the count, which this path cannot see (it has no files): the count alone speaks.
			{"swaps 90 of 100", 100, 90, 90, nil},
		} {
			if got := judge(t, "nocoin", tc.have, tc.removed, tc.added, false); !slices.Equal(got, tc.want) {
				t.Errorf("nocoin %s: reasons %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("past the range with no files", func(t *testing.T) {
		// nocoin expects 1..100000. 99,999 stored and 100,001 now is a 0.002% size change, so only the range rule of a source with no files to compare speaks.
		src, _ := reg.Get("nocoin")
		if src.Expect.Max != 100000 {
			t.Fatalf("the registry changed: nocoin expects up to %d, update this test", src.Expect.Max)
		}
		if got := judge(t, "nocoin", 99999, 0, 2, false); !slices.Equal(got, []string{reasonRange}) {
			t.Errorf("reasons %v, want [range]", got)
		}
		if got := judge(t, "nocoin", 99999, 0, 1, false); len(got) != 0 {
			t.Errorf("exactly at the range: reasons %v, want none", got)
		}
	})
}

// T-157, p6-catalog 6.3 uncompared bullet, second half, over Import with the accepted revision's raw files really gone (Disk.RemoveRaw): an ordinary
// source is judged by `size` on the stored counts, and never by `churn`, which has nothing to compare. TestTheTighterLimitsAndTheNoFilesPathOfTheJudge
// proves the judge with a hand-built loaded{files:false}; this one proves the wiring in decide, where the stored counts and the files flag are made.
//
// Mutations: the stored counts parsed only inside the `if files` branch: old.Entries is 0 and "grows to 131" is not held for size; the no-files path
// made to diff against nothing: the swap of 90 of 100 names is held for churn; `size` made to need files: "grows to 131" is accepted.
func TestAnOrdinarySourceWithNoFilesIsJudgedBySizeAloneOverImport(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string // nil: accepted
	}{
		{"grows past 30%", hosts("a", 131), []string{reasonSize}},
		{"grows to the edge", hosts("a", 130), nil},
		{"swaps 90 of 100 names", hosts("a", 10) + hosts("b", 90), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, baseMap())
			r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
			first := r.acceptedOf("nocoin")
			if first == nil {
				t.Fatal("setup: the 100 names were not accepted")
			}
			r.removeAcceptedFiles("nocoin")
			r.db.now = t0.Add(time.Hour)
			r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), tc.body))
			h := r.heldOf("nocoin")
			if tc.want == nil {
				if h != nil {
					t.Fatalf("held %v, want accepted", h.Reasons)
				}
				if a := r.acceptedOf("nocoin"); a == nil || a.ID == first.ID {
					t.Fatalf("the body was not accepted over the first")
				}
				return
			}
			if h == nil || !slices.Equal(h.Reasons, tc.want) {
				t.Fatalf("held %+v, want exactly %v (no uncompared and no churn)", h, tc.want)
			}
		})
	}
}
