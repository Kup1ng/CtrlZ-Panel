package keyops

import (
	"slices"
	"time"
)

// Record is what the host remembers about a domain between runs, in /var/lib/ctrlz-ops/keys-<domain>.json. It holds key numbers
// and times only. The key files and the database stay the truth: a record that no longer fits them is set aside.
type Record struct {
	// InUse is when the containers were last started with each number as the newest one. The wait before an old key may go
	// counts from the moment the next one took over, and nothing else on the host says when that was.
	InUse map[uint16]time.Time `json:"in_use,omitempty"`
	// Run is the rotation that is not finished: a second `rekey` carries it on.
	Run *Run `json:"run,omitempty"`
	// Lost is the number a `declare-lost` of several transactions is giving up, so that a run that stopped half way shows.
	Lost uint16 `json:"lost,omitempty"`
	// Recorded is when declare-lost recorded each number whose loss changes nothing stored, so that `keys status` does not ask
	// for it again while the rows still name it.
	Recorded map[uint16]time.Time `json:"recorded,omitempty"`
	// File is the write time of the key file the InUse times were noted for.
	File time.Time `json:"file,omitzero"`
}

// bound is the record as it holds for a key file written at written. A file written by anything but a `rekey` (a restore, a
// copy from a backup, a hand edit) may have had the containers on other lines since the times were noted, so they are
// dropped: a kept one would let a key go at once although values were made under it a moment ago. The run then recreates the
// services and the waits start again, which only ever keeps a key longer.
func (r Record) bound(written time.Time) Record {
	if !r.File.Equal(written) {
		r.InUse = nil
	}
	r.File = written
	return r
}

// Run is one rotation from its new key to the removal of the older ones.
type Run struct {
	// To is the number of the key this run makes. It is written before the key is, so a stop in between makes that number and
	// not one after it.
	To uint16 `json:"to"`
	// NewKey is set on a run that --new-key asked for, so that running the same command again after a stop makes no second one.
	NewKey bool `json:"new_key,omitempty"`
	// Ended is set once every step was done and only an older line that something still holds is left.
	Ended bool `json:"ended,omitempty"`
	// Removing is set before older lines are taken out of the file, so that the containers are recreated afterwards even when
	// the run stopped between the two.
	Removing []uint16 `json:"removing,omitempty"`
}

// Hold says why an older key line stays.
type Hold int

const (
	// Free: nothing uses the line.
	Free Hold = iota
	// HeldByRows: stored values name it. No flag takes it out, apart from claim links with --end-claim-links.
	HeldByRows
	// HeldByTime: values that no table counts may still be in use under it.
	HeldByTime
)

// Line is one key line older than the newest, judged.
type Line struct {
	N    uint16
	Rows int64
	// Links are the claim links among Rows.
	Links int64
	Hold  Hold
	// Until is when HeldByTime ends; zero when the next key has not been put in use by a `rekey`, so the wait has not started.
	Until time.Time
}

// supersededAt is when number n stopped encrypting: when the first later number this tool knows of was put in use. That is never
// earlier than the real moment, so a wait counted from it is never too short.
func supersededAt(n uint16, inUse map[uint16]time.Time) time.Time {
	var next uint16
	for m := range inUse {
		if m > n && (next == 0 || m < next) {
			next = m
		}
	}
	return inUse[next]
}

// judge says of every line below the newest whether it may be removed (AUTH 8.4 step 5). early is the operator's word that the
// values no table counts may end; it never takes a line that stored values name. endLinks is the operator's typed word that the
// claim links of an older line may end, which frees a line that nothing but claim links names: a link holds no value of its own
// (its copy is sealed under doh_token), and a leaked auth_mac line must not stay for as long as one tenant keeps an old link.
func judge(p Profile, numbers []uint16, rows Rows, inUse map[uint16]time.Time, now time.Time, early, endLinks bool) []Line {
	var out []Line
	for i := 0; i+1 < len(numbers); i++ {
		l := Line{N: numbers[i], Rows: rows.Under(p.Domain, numbers[i]), Links: rows.ClaimLinks(p.Domain, numbers[i])}
		switch {
		case l.Rows > 0 && !(endLinks && l.Rows == l.Links):
			l.Hold = HeldByRows
		case p.Wait > 0 && !early:
			since := supersededAt(l.N, inUse)
			if since.IsZero() {
				l.Hold = HeldByTime
			} else if until := since.Add(p.Wait); now.Before(until) {
				l.Hold, l.Until = HeldByTime, until
			}
		}
		out = append(out, l)
	}
	return out
}

func numbersOf(lines []Line, h Hold) []uint16 {
	var out []uint16
	for _, l := range lines {
		if l.Hold == h {
			out = append(out, l.N)
		}
	}
	return out
}

func anyOf(numbers, of []uint16) bool {
	return slices.ContainsFunc(numbers, func(n uint16) bool { return slices.Contains(of, n) })
}
