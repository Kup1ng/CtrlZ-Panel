package geoip

import (
	"math/bits"
	"sort"

	"github.com/oschwald/maxminddb-golang/v2"
)

// The Iranian address space of a Country file, as 10.1 counts it for the coverage rule: IPv4 in addresses and, apart from them, IPv6 in
// /64s (a longer prefix is left out, because a /64 is the smallest block an operator is given). Both are kept as sorted disjoint
// spans, so two files are compared by walking the two lists side by side and no address is visited one at a time.

// span is a closed range of addresses (IPv4) or of /64 indexes (IPv6).
type span struct{ lo, hi uint64 }

// maxSpans bounds one family's list. A real Country file has some tens of thousands of Iranian networks; the walk of a hostile one is
// already bounded by walkRecords, and this keeps the list that follows a candidate's decision to a fixed size as well.
const maxSpans = 2_000_000

// Space is the Iranian space of one Country file.
type Space struct {
	v4, v6 []span
	n4, n6 uint64
}

// Counts are the two totals: IPv4 addresses and IPv6 /64s.
func (s *Space) Counts() (v4, v6 uint64) {
	if s == nil {
		return 0, 0
	}
	return s.n4, s.n6
}

// IRSpace walks a Country file and collects the networks whose country is IR. It runs under the fault guard of every read of a mapped
// file, so a file truncated under the walk is a refusal and not a crash.
func IRSpace(r *maxminddb.Reader) (sp *Space, err error) {
	if r == nil {
		return nil, refuse(KindCountry, ReasonOpen)
	}
	if runKept(func() { sp, err = irSpace(r) }) {
		return nil, refuse(KindCountry, ReasonVerify)
	}
	return sp, err
}

func irSpace(r *maxminddb.Reader) (*Space, error) {
	var v4, v6 []span
	ir := map[uintptr]bool{} // by record offset: a country is decoded once, not once per network
	// The same bound as the walk of 10.1: four times the node count is more than any tree without sharing can yield.
	limit := 4 * (uint64(r.Metadata.NodeCount) + 1)
	var leaves uint64
	for res := range r.Networks() {
		if res.Err() != nil {
			return nil, refuse(KindCountry, ReasonRecord)
		}
		leaves++
		if leaves > limit {
			return nil, refuse(KindCountry, ReasonRecord)
		}
		off := res.Offset()
		isIR, seen := ir[off]
		if !seen {
			var rec countryRecord
			isIR = res.Decode(&rec) == nil && rec.Country.Code == "IR"
			ir[off] = isIR
		}
		if !isIR {
			continue
		}
		p := res.Prefix()
		if !p.IsValid() {
			return nil, refuse(KindCountry, ReasonRecord)
		}
		a, n := p.Addr(), p.Bits()
		if a.Is4() {
			b := a.As4()
			lo := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
			v4 = append(v4, span{lo, lo + 1<<(32-n) - 1})
		} else {
			if n == 0 {
				// The whole of IPv6 cannot be Iranian, and 2^64 /64s do not fit a count.
				return nil, refuse(KindCountry, ReasonRecord)
			}
			if n > 64 {
				continue
			}
			b := a.As16()
			var lo uint64
			for _, c := range b[:8] {
				lo = lo<<8 | uint64(c)
			}
			v6 = append(v6, span{lo, lo + 1<<(64-n) - 1})
		}
		if len(v4) > maxSpans || len(v6) > maxSpans {
			return nil, refuse(KindCountry, ReasonRecord)
		}
	}
	sp := &Space{}
	var ok4, ok6 bool
	if sp.v4, sp.n4, ok4 = merge(v4); !ok4 {
		return nil, refuse(KindCountry, ReasonRecord)
	}
	if sp.v6, sp.n6, ok6 = merge(v6); !ok6 {
		return nil, refuse(KindCountry, ReasonRecord)
	}
	return sp, nil
}

// merge sorts spans, joins those that touch or overlap, and totals them; ok is false when the total does not fit a uint64.
func merge(in []span) (out []span, total uint64, ok bool) {
	sort.Slice(in, func(i, j int) bool { return in[i].lo < in[j].lo })
	for _, s := range in {
		if n := len(out); n > 0 && s.lo <= out[n-1].hi+1 {
			if s.hi > out[n-1].hi {
				out[n-1].hi = s.hi
			}
			continue
		}
		out = append(out, s)
	}
	for _, s := range out {
		var carry uint64
		total, carry = bits.Add64(total, s.hi-s.lo+1, 0)
		if carry != 0 {
			return nil, 0, false
		}
	}
	return out, total, true
}

// overlap totals the space two sorted disjoint lists share.
func overlap(a, b []span) (n uint64) {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		lo, hi := max(a[i].lo, b[j].lo), min(a[i].hi, b[j].hi)
		if lo <= hi {
			n += hi - lo + 1
		}
		if a[i].hi < b[j].hi {
			i++
		} else {
			j++
		}
	}
	return n
}

// atLeast reports x*xn >= y*yn without overflow (128-bit products).
func atLeast(x, xn, y, yn uint64) bool {
	xh, xl := bits.Mul64(x, xn)
	yh, yl := bits.Mul64(y, yn)
	return xh > yh || (xh == yh && xl >= yl)
}

// CheckCoverage is the coverage rule of 10.1: for IPv4 addresses and, apart from them, for IPv6 /64s, at least 90% of the active file's
// Iranian space is Iranian in the new one, and what the new one adds is at most 10% of the active file's. A family in which the active
// file holds none has nothing to compare, and is left to the registry's expect (CheckRange) when the first file came.
func CheckCoverage(active, next *Space) error {
	if active == nil || next == nil {
		return refuse(KindCountry, ReasonCoverage)
	}
	for _, f := range [2]struct {
		a, n []span
		at   uint64
		nt   uint64
	}{{active.v4, next.v4, active.n4, next.n4}, {active.v6, next.v6, active.n6, next.n6}} {
		if f.at == 0 {
			continue
		}
		both := overlap(f.a, f.n)
		added := f.nt - both
		if !atLeast(both, 100, f.at, 90) || !atLeast(f.at, 10, added, 100) {
			return refuse(KindCountry, ReasonCoverage)
		}
	}
	return nil
}

// CheckRange is the rule for the first file: both totals within the registry's expect (ir_ipv4 and ir_ipv6_64s).
func CheckRange(s *Space, v4Min, v4Max, v6Min, v6Max int64) error {
	if s == nil {
		return refuse(KindCountry, ReasonRange)
	}
	in := func(n uint64, lo, hi int64) bool { return lo >= 0 && n >= uint64(lo) && (hi < 0 || n <= uint64(hi)) }
	if !in(s.n4, v4Min, v4Max) || !in(s.n6, v6Min, v6Max) {
		return refuse(KindCountry, ReasonRange)
	}
	return nil
}
