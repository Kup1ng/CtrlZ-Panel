package rehearse

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// A point restore stops where the base is consistent, a little before the end the operator names, so check 5 asks only for the heads written
// before the base began. Mutation: the target used for a point, and a head written while the backup ran fails a healthy copy.
func TestCheck5OfAPointRestoreJudgesHeadsUpToTheStartOfTheBase(t *testing.T) {
	end := time.Date(2026, 12, 4, 1, 40, 0, 0, time.UTC)
	start := end.Add(-10 * time.Minute)
	r := &RealRig{Target: end, Plan: restore.Plan{Base: catalog.Line{StartTime: start.Format(catalog.TimeLayout)}}}
	if got := r.headsUpTo(); !got.Equal(end) {
		t.Errorf("a timed restore judges heads up to its target: %s", got)
	}
	r.Plan.Point = true
	if got := r.headsUpTo(); !got.Equal(start) {
		t.Errorf("a point restore: %s, want the start of the base %s", got, start)
	}
}
