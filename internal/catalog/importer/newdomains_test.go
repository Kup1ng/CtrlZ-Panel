package importer

import (
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// seqKeys are n distinct 8-byte keys from first on, standing for n names.
func seqKeys(first, n uint64) []uint64 {
	out := make([]uint64, n)
	for i := range out {
		out[i] = first + uint64(i)
	}
	return out
}

// TestNewDomainsIsHeldBySizeAndNotByMembers is T-520 (6.3, 7 item 3): about a third of the names of New Domains change every day, so
// its 30% rule runs on the size of each mode's whole list. A day that replaces 60% of the members at the same size is accepted, a mode
// 31% larger or smaller is held for `size`, 29% is not, and the 20-entry floor stands. The control is an ordinary list with the same
// swap, which `churn` does hold: without it the first half of the test could pass for any rule that never fires.
func TestNewDomainsIsHeldBySizeAndNotByMembers(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	nrd, ok := reg.Get("hagezi-nrd")
	if !ok || len(nrd.ExpectModes) == 0 {
		t.Fatalf("hagezi-nrd is not a source with modes: %v", ok)
	}
	c := &Catalog{}
	now := t0
	yesterday := parse.Stamps{Version: now.Add(-24 * time.Hour), Modified: now.Add(-24 * time.Hour)}
	today := parse.Stamps{Version: now.Add(-time.Hour), Modified: now.Add(-time.Hour)}

	// Yesterday: 1,000 names in Last Week, 7,000 in Last Month. Today: the first 600 members of Last Week are new names.
	accKeys := seqKeys(1, 7000)
	acc := loaded{has: true, files: true, keys: accKeys, stamp: yesterday,
		c: counts{Entries: 7000, Modes: map[string]int64{"last_week": 1000, "last_month": 7000}}}
	judge := func(weekSize, monthSize int64, nextKeys []uint64) []string {
		t.Helper()
		next := &scanned{keys: nextKeys, stamps: today, same: true, modes: map[string]int64{"last_week": weekSize, "last_month": monthSize}}
		cmp := &scanned{keys: accKeys, stamps: yesterday}
		got, err := c.judge(decideIn{src: nrd}, next, acc, cmp, now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	swapped := append(seqKeys(1, 400), seqKeys(100000, 6600)...) // 6,600 of 7,000 names are new, the size is 7,000
	if got := judge(1000, 7000, swapped); len(got) != 0 {
		t.Fatalf("a day that replaces most of the members at the same size is held for %v", got)
	}
	if got := judge(1310, 7000, swapped); !slices.Equal(got, []string{reasonSize}) {
		t.Fatalf("Last Week 31%% larger: %v, want size", got)
	}
	if got := judge(690, 7000, swapped); !slices.Equal(got, []string{reasonSize}) {
		t.Fatalf("Last Week 31%% smaller: %v, want size", got)
	}
	if got := judge(1000, 9170, swapped); !slices.Equal(got, []string{reasonSize}) {
		t.Fatalf("Last Month 31%% larger: %v, want size", got)
	}
	if got := judge(1290, 9030, swapped); len(got) != 0 {
		t.Fatalf("both modes 29%% larger are held for %v", got)
	}

	// The floor: a mode of 40 names that grows to 60 is 50% larger and only 20 names, which is not more than 20.
	small := loaded{has: true, files: true, keys: accKeys, stamp: yesterday,
		c: counts{Entries: 7000, Modes: map[string]int64{"last_week": 40, "last_month": 7000}}}
	next := &scanned{keys: swapped, stamps: today, same: true, modes: map[string]int64{"last_week": 60, "last_month": 7000}}
	if got, err := c.judge(decideIn{src: nrd}, next, small, &scanned{keys: accKeys, stamps: yesterday}, now); err != nil || len(got) != 0 {
		t.Fatalf("a change of 20 entries: %v %v", got, err)
	}
	next.modes["last_week"] = 61
	if got, err := c.judge(decideIn{src: nrd}, next, small, &scanned{keys: accKeys, stamps: yesterday}, now); err != nil || !slices.Equal(got, []string{reasonSize}) {
		t.Fatalf("a change of 21 entries: %v %v", got, err)
	}

	// The control: an ordinary list that swaps the same share of its members is held for churn.
	plain, ok := reg.Get("nocoin")
	if !ok || len(plain.ExpectModes) != 0 {
		t.Fatalf("nocoin is not an ordinary list: %v", ok)
	}
	plainAcc := loaded{has: true, files: true, keys: seqKeys(1, 1000), stamp: yesterday, c: counts{Entries: 1000}}
	plainNext := &scanned{keys: append(seqKeys(1, 400), seqKeys(100000, 600)...), stamps: today, same: true}
	got, err := c.judge(decideIn{src: plain}, plainNext, plainAcc, &scanned{keys: plainAcc.keys, stamps: yesterday}, now)
	if err != nil || !slices.Equal(got, []string{reasonChurn}) {
		t.Fatalf("an ordinary list with the same swap: %v %v, want churn", got, err)
	}
}
