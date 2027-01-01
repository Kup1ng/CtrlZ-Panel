package geoip

import (
	"math"
	"testing"
)

func irFile(t *testing.T, nets ...netRec) *Space {
	t.Helper()
	sp, err := IRSpace(openBytes(t, dbSpec{typ: "DBIP-Country-Lite", nets: nets}.bytes(t)))
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

// 10.1: IPv4 is counted in addresses and IPv6 in /64s, only for the country IR, and a prefix longer than /64 is left out.
func TestIRSpaceCountsAddressesAndSixtyFours(t *testing.T) {
	sp := irFile(t,
		netRec{"91.99.0.0/16", countryRec("IR")},       // 65,536
		netRec{"5.200.0.0/24", countryRec("IR")},       // 256, touches the next
		netRec{"5.200.1.0/24", countryRec("IR")},       // 256 (one span with the one before)
		netRec{"8.8.8.0/24", countryRec("US")},         // not Iranian
		netRec{"2a01:5ec0::/32", countryRec("IR")},     // 2^32 /64s
		netRec{"2a02:1000::/48", countryRec("IR")},     // 2^16 /64s
		netRec{"2a03:1000::/80", countryRec("IR")},     // longer than /64: left out
		netRec{"2a04:1000::/32", countryRec("US")},     // not Iranian
		netRec{"2a05:1000::/64", countryRec("IR")},     // exactly one /64
		netRec{"2a05:1000:0:1::/64", countryRec("IR")}, // the next one, which joins it
	)
	v4, v6 := sp.Counts()
	if v4 != 65536+512 {
		t.Errorf("IPv4 addresses = %d", v4)
	}
	if want := uint64(1)<<32 + 1<<16 + 2; v6 != want {
		t.Errorf("IPv6 /64s = %d, want %d", v6, want)
	}
	if len(sp.v4) != 2 {
		t.Errorf("the two touching /24s are %d spans", len(sp.v4))
	}
}

func TestIRSpaceOfAFileWithNoIranianNetworkIsEmptyAndNilIsRefused(t *testing.T) {
	sp := irFile(t, netRec{"8.8.8.0/24", countryRec("US")})
	if a, b := sp.Counts(); a != 0 || b != 0 {
		t.Errorf("counts %d %d", a, b)
	}
	if _, err := IRSpace(nil); err == nil {
		t.Error("a nil reader was accepted")
	}
	if a, b := (*Space)(nil).Counts(); a != 0 || b != 0 {
		t.Error("a nil Space has a count")
	}
}

func spaceOf(v4, v6 []span) *Space {
	s := &Space{}
	s.v4, s.n4, _ = merge(v4)
	s.v6, s.n6, _ = merge(v6)
	return s
}

// The rule of 10.1 at its edges, for each family apart: exactly 90% kept passes and one address fewer is held; exactly 10% added passes
// and one more is held. The two families are judged apart, so one that is fine cannot cover for the other.
func TestCheckCoverageEdges(t *testing.T) {
	const o = 1000
	active := spaceOf([]span{{0, o - 1}}, []span{{0, o - 1}})
	cases := []struct {
		name   string
		v4, v6 []span
		ok     bool
	}{
		{"same", []span{{0, o - 1}}, []span{{0, o - 1}}, true},
		{"exactly 90% kept", []span{{0, 899}}, []span{{0, o - 1}}, true},
		{"one address under 90%", []span{{0, 898}}, []span{{0, o - 1}}, false},
		{"exactly 10% added", []span{{0, o - 1}, {5000, 5099}}, []span{{0, o - 1}}, true},
		{"one address over 10% added", []span{{0, o - 1}, {5000, 5100}}, []span{{0, o - 1}}, false},
		{"v6 lost", []span{{0, o - 1}}, []span{{0, 100}}, false},
		{"v6 grew", []span{{0, o - 1}}, []span{{0, o - 1}, {5000, 5200}}, false},
		{"v4 moved away entirely", []span{{5000, 5999}}, []span{{0, o - 1}}, false},
		{"nothing at all", nil, nil, false},
	}
	for _, c := range cases {
		err := CheckCoverage(active, spaceOf(c.v4, c.v6))
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok {
			wantReason(t, err, ReasonCoverage)
		}
	}
	// 5% lost and 5% added together are inside both bounds.
	if err := CheckCoverage(active, spaceOf([]span{{50, o - 1}, {5000, 5049}}, []span{{0, o - 1}})); err != nil {
		t.Errorf("a small move was held: %v", err)
	}
}

func TestCheckCoverageLeavesAFamilyThatTheActiveFileLacks(t *testing.T) {
	active := spaceOf([]span{{0, 99}}, nil)
	if err := CheckCoverage(active, spaceOf([]span{{0, 99}}, []span{{0, 5}})); err != nil {
		t.Errorf("no IPv6 in the active file, nothing to compare: %v", err)
	}
	wantReason(t, CheckCoverage(nil, active), ReasonCoverage)
	wantReason(t, CheckCoverage(active, nil), ReasonCoverage)
}

// The products of the rule overflow 64 bits at the sizes of the whole IPv6 space; they must not wrap into a pass.
func TestCheckCoverageDoesNotOverflow(t *testing.T) {
	big := uint64(math.MaxUint64 / 50)
	active := spaceOf(nil, []span{{0, big - 1}})
	if err := CheckCoverage(active, active); err != nil {
		t.Fatalf("the same huge space was held: %v", err)
	}
	wantReason(t, CheckCoverage(active, spaceOf(nil, []span{{0, big / 2}})), ReasonCoverage)
}

// End to end on two files: what is held is decided from the files, not from hand-built spans.
func TestCheckCoverageOnTwoFiles(t *testing.T) {
	old := irFile(t, netRec{"91.99.0.0/16", countryRec("IR")}, netRec{"2a01:5ec0::/32", countryRec("IR")})
	same := irFile(t, netRec{"91.99.0.0/16", countryRec("IR")}, netRec{"2a01:5ec0::/32", countryRec("IR")})
	if err := CheckCoverage(old, same); err != nil {
		t.Fatal(err)
	}
	moved := irFile(t, netRec{"91.100.0.0/16", countryRec("IR")}, netRec{"2a01:5ec0::/32", countryRec("IR")})
	wantReason(t, CheckCoverage(old, moved), ReasonCoverage)
}

func TestCheckRange(t *testing.T) {
	s := spaceOf([]span{{0, 99}}, []span{{0, 9}})
	if err := CheckRange(s, 100, 100, 10, 10); err != nil {
		t.Errorf("exact edges: %v", err)
	}
	for name, a := range map[string][4]int64{
		"v4 under": {101, 200, 1, 20}, "v4 over": {1, 99, 1, 20}, "v6 under": {1, 200, 11, 20}, "v6 over": {1, 200, 1, 9},
	} {
		wantReason(t, CheckRange(s, a[0], a[1], a[2], a[3]), ReasonRange)
		_ = name
	}
	wantReason(t, CheckRange(nil, 0, 10, 0, 10), ReasonRange)
}
