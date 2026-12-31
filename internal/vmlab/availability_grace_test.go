package vmlab

import "testing"

// A hub that withdraws the dead primary inside F1's limit (here at 80 of 90 seconds) is followed by the prober one cycle
// later, so probes stamped up to about 20 seconds past the limit still went to the dead node. The availability verdict must
// not call that a failure (P6O15-r2-2); a probe long after the cycle still must.
func TestAvailabilityGraceHoldsOneProberCycleAfterF1(t *testing.T) {
	const off, on, failover, want = 1000, 1180, 90, "192.0.2.1"
	series := func(lastBadAt int64) []probe {
		var pr []probe
		for at := int64(off); at < on+40; at += 10 {
			p := probe{At: at, Proto: "plain", Rcode: "NOERROR", Answer: want}
			if at >= off && at <= lastBadAt {
				p.Rcode, p.Answer = "TIMEOUT", "-"
			}
			pr = append(pr, p)
		}
		return pr
	}
	if got := judgeAvailability("power-primary", series(off+failover+20), off, on, availabilityGrace(failover), 30, 120, want); len(got) != 0 {
		t.Fatalf("a probe on the dead primary one cycle after F1's limit was held against the product: %v", got)
	}
	if got := judgeAvailability("power-primary", series(off+failover+20), off, on, failover, 30, 120, want); len(got) == 0 {
		t.Fatal("the series is not one the old grace rejects, so this test no longer guards the fix")
	}
	if got := judgeAvailability("power-primary", series(off+failover+probeCycleSlack+20), off, on, availabilityGrace(failover), 30, 120, want); len(got) == 0 {
		t.Fatal("a primary still answering nothing long after the prober cycle passed the verdict")
	}
}
