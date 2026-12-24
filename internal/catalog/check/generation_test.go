package check

import (
	"testing"
	"time"
)

// The four files of New Domains are of one build when their Versions are at most two hours apart, over all of them, whatever the
// date. Catches: a rule of equal versions or of one date (upstream's files are minutes apart and can straddle midnight), an edge
// off by one, and a spread measured from the first file only, which lets two files be twice the bound apart.
func TestOneGeneration(t *testing.T) {
	at := time.Date(2026, 12, 24, 23, 0, 0, 0, time.UTC)
	of := func(d ...time.Duration) []time.Time {
		var v []time.Time
		for _, x := range d {
			v = append(v, at.Add(x))
		}
		return v
	}
	for _, c := range []struct {
		name string
		v    []time.Time
		one  bool
	}{
		{"none", nil, true},
		{"minutes apart", of(0, time.Minute, 3*time.Minute, 5*time.Minute), true},
		{"across midnight", of(0, 70*time.Minute), true},
		{"exactly the bound", of(0, 0, NRDVersionSpread, 0), true},
		{"past the bound", of(0, 0, NRDVersionSpread+time.Minute, 0), false},
		{"both sides of the first", of(0, -90*time.Minute, 90*time.Minute), false},
		{"the build before", of(0, 0, 0, -24*time.Hour), false},
	} {
		if got := OneGeneration(c.v); got != c.one {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if NRDVersionSpread != 2*time.Hour {
		t.Errorf("the bound is %s", NRDVersionSpread)
	}
}
