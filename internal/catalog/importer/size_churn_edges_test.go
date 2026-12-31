package importer

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// span lists the hosts prefix<from> .. prefix<to-1>, so a test can say exactly which names leave and which arrive.
func span(prefix string, from, to int) string {
	var b strings.Builder
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, "0.0.0.0 %s%d.example\n", prefix, i)
	}
	return b.String()
}

// T-157, p6-catalog 6.3 and 17.4: each rule at both sides of its edge, on an ordinary list (nocoin has no per-mode counts and no tighter limits). The
// size rule asks for more than 30% and more than 20 entries; the churn rule asks the same of the names added and removed together. Both are
// strict, so the edge itself passes and one more fails; and both need the 20, so a small list whose change is a large share passes until it
// crosses 20 names.
//
// A change that is "size" is always "churn" as well on a list that has files to compare (the entries that moved are at least the difference
// in their number), so those cases hold both reasons; the churn-only cases move as many names as they bring.
func TestSizeAndChurnRulesAtBothSidesOfTheirEdges(t *testing.T) {
	cases := []struct {
		name  string
		base  int    // entries of the accepted revision: a0 .. a<base-1>
		next  string // the body of the new revision
		holds []string
	}{
		// size, 30% of 100 is 30: growing by 30 passes, by 31 is held.
		{"grows by 30 of 100", 100, span("a", 0, 130), nil},
		{"grows by 31 of 100", 100, span("a", 0, 131), []string{"churn", "size"}},
		{"shrinks by 30 of 100", 100, span("a", 0, 70), nil},
		{"shrinks by 31 of 100", 100, span("a", 0, 69), []string{"churn", "size"}},
		// churn, 30 names moved of 100 passes and 31 is held, with the number of entries nearly the same, so only churn speaks.
		{"swaps 15 of 100", 100, span("a", 15, 100) + span("b", 0, 15), nil},
		{"drops 16 and adds 15 of 100", 100, span("a", 16, 100) + span("b", 0, 15), []string{"churn"}},
		// The floor of 20 names. 20 of 50 is 40%, over the 30%, and still passes; the 21st name holds the revision.
		{"swaps 10 of 50, 20 names over 40%", 50, span("a", 10, 50) + span("b", 0, 10), nil},
		{"drops 11 and adds 10 of 50, 21 names over 42%", 50, span("a", 11, 50) + span("b", 0, 10), []string{"churn"}},
		{"grows by 20 of 50, 40%", 50, span("a", 0, 70), nil},
		{"grows by 21 of 50, 42%", 50, span("a", 0, 71), []string{"churn", "size"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, baseMap())
			r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, span("a", 0, c.base)))
			first := r.acceptedOf("nocoin")
			if first == nil {
				t.Fatalf("the first revision was not accepted")
			}
			r.db.now = t0.Add(time.Hour)
			res := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), c.next))
			if c.holds == nil {
				if res.Outcome() != updates.OutcomeActivated {
					t.Fatalf("outcome %v reason %q: a change inside the rule must be accepted", res.Outcome(), res.Reason())
				}
				if got := r.acceptedOf("nocoin"); got == nil || got.ID == first.ID {
					t.Errorf("the new revision did not become the accepted one")
				}
				return
			}
			if res.Outcome() != updates.OutcomeHeld {
				t.Fatalf("outcome %v reason %q: a change past the rule must be held", res.Outcome(), res.Reason())
			}
			h := r.heldOf("nocoin")
			if h == nil {
				t.Fatalf("no held revision")
			}
			got := slices.Clone(h.Reasons)
			slices.Sort(got)
			if !slices.Equal(got, c.holds) {
				t.Errorf("reasons %v, want %v", got, c.holds)
			}
			if a := r.acceptedOf("nocoin"); a == nil || a.ID != first.ID {
				t.Errorf("a held revision replaced the accepted one")
			}
		})
	}
}
