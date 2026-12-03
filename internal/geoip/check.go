package geoip

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
)

// Reason is why a file was refused, a closed set: the importer maps it to the reason of a held
// version (10.1) and a log line can say it.
type Reason string

// The reasons.
const (
	ReasonOpen      Reason = "open"       // not a readable regular mmdb file
	ReasonVerify    Reason = "verify"     // the library's structural check failed
	ReasonType      Reason = "type"       // DatabaseType is not DBIP- plus the kind
	ReasonIPVersion Reason = "ip_version" // not an IPv6 database
	ReasonEpoch     Reason = "epoch"      // BuildEpoch is not newer than the active file's
	ReasonFuture    Reason = "future"     // BuildEpoch is after now
	ReasonRecord    Reason = "record"     // a record is out of bounds or holds a bad name or code
	ReasonSize      Reason = "size"       // node count more than 30% from the active file's
)

// Valid reports membership.
func (r Reason) Valid() bool {
	switch r {
	case ReasonOpen, ReasonVerify, ReasonType, ReasonIPVersion, ReasonEpoch, ReasonFuture, ReasonRecord, ReasonSize:
		return true
	}
	return false
}

// CheckError is a refusal. It carries the closed reason and no value from the file, because a
// message is logged and a file is hostile.
type CheckError struct {
	Kind   Kind
	Reason Reason
}

func (e *CheckError) Error() string {
	return fmt.Sprintf("geoip: %s file refused: %s", e.Kind, e.Reason)
}

func refuse(k Kind, r Reason) error { return &CheckError{Kind: k, Reason: r} }

// Bounds of a record (10.1, D31).
const (
	maxRecordValues = 64 // values in one distinct record, every map entry and array element counted
	maxRecordDepth  = 8  // nesting; a real record is three deep
	// maxDataOffset is the largest data offset the walk remembers, the cap of a file (256 MiB).
	// The set of seen records is one bit per byte of it, 32 MiB at most.
	maxDataOffset = maxFileSize
)

// CheckParams are what a candidate is compared with.
type CheckParams struct {
	// ActiveEpoch is BuildEpoch of the file in use, zero when there is none (the first file).
	ActiveEpoch uint
	// Now is the clock of the check; the zero value reads the application clock.
	Now time.Time
}

// Check runs the checks of 10.1 that need only the file itself and its predecessor's epoch, in
// the order of their cost: DatabaseType begins with "DBIP-" and has the kind, IPVersion 6,
// BuildEpoch newer than the active one and not in the future, Verify, and then a walk over every
// distinct record (the walk stops at the first that fails): at most 64 values, a country code, if any,
// of two ASCII capital letters, names of valid UTF-8 of at most 256 bytes, an AS number in range.
// A panic in the library on a hostile file is a refusal, not a crash. The node count, the known
// addresses and the IR coverage of 10.1 compare against other files and tables, and are the importer's
// (CheckNodeCount is the first of them).
func Check(r *maxminddb.Reader, k Kind, p CheckParams) (err error) {
	if !k.Valid() || r == nil {
		return refuse(k, ReasonOpen)
	}
	if runKept(func() { err = check(r, k, p) }) {
		return refuse(k, ReasonVerify)
	}
	return err
}

// typeOK is the part of the check that a reader makes every time it opens a file (10.1, and the
// node 10.1): DatabaseType begins with "DBIP-" and has the kind, IPVersion is 6. The dates and the
// records were judged by the importer before it named the file in active.json.
func typeOK(r *maxminddb.Reader, k Kind) error {
	md := r.Metadata
	if !strings.HasPrefix(md.DatabaseType, "DBIP-") || !strings.Contains(md.DatabaseType, string(k)) {
		return refuse(k, ReasonType)
	}
	if md.IPVersion != 6 {
		return refuse(k, ReasonIPVersion)
	}
	return nil
}

func check(r *maxminddb.Reader, k Kind, p CheckParams) error {
	if err := typeOK(r, k); err != nil {
		return err
	}
	md := r.Metadata
	now := p.Now
	if now.IsZero() {
		now = appclock.Now()
	}
	if p.ActiveEpoch != 0 && md.BuildEpoch <= p.ActiveEpoch {
		return refuse(k, ReasonEpoch)
	}
	if md.BuildEpoch == 0 || md.BuildEpoch > uint(math.MaxInt64) || int64(md.BuildEpoch) > now.Unix() {
		return refuse(k, ReasonFuture)
	}
	if err := r.Verify(); err != nil {
		return refuse(k, ReasonVerify)
	}
	return walkRecords(r, k)
}

// CheckNodeCount is the size rule of 10.1: the node count within 30% of the active file's. A
// zero active count (the first file) passes; the importer compares the first file with the
// registry's expect instead.
func CheckNodeCount(k Kind, active, next uint) error {
	if active == 0 {
		return nil
	}
	lo, hi := active*70/100, active*130/100
	if next < lo || next > hi {
		return refuse(k, ReasonSize)
	}
	return nil
}

// OpenChecked opens the file name of dir through the same root rules as the readers and runs
// Check on it. It is what the importer calls on a decompressed candidate; the caller closes the
// reader when err is nil, and an error leaves nothing open.
func OpenChecked(dir, name string, k Kind, p CheckParams) (*Mapped, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, refuse(k, ReasonOpen)
	}
	defer root.Close()
	rd, err := openMMDB(root, dir, name)
	if err != nil {
		return nil, refuse(k, ReasonOpen)
	}
	if err := Check(rd.Reader, k, p); err != nil {
		_ = rd.Close()
		return nil, err
	}
	return rd, nil
}

// walkRecords decodes each distinct record of the file once, in the generic form, which the
// library limits to 32,768 children and 2 MiB of strings, and judges it.
//
// The walk is bounded in time by counting what the iterator yields. Verify accepts a node that two
// parents share (it rejects only a cycle) and the iterator follows every path, so a file of 100
// levels of two nodes each has 2^100 paths. Two options make every path end in something counted:
// IncludeNetworksWithoutData yields an empty leaf, and IncludeAliasedNetworks stops the iterator
// from dropping, unseen, a path that ends at the IPv4 start node outside ::/96, which a hostile
// file can make 2^100 paths end at. Then the work is at most a few steps for each yield, and the
// walk stops at the limit. A real file reaches its IPv4 subtree once more for each alias
// (::ffff:0:0/96 and 2002::/16), so the limit is four times the leaf count of a tree without
// sharing, and not that count.
func walkRecords(r *maxminddb.Reader, k Kind) error {
	var seen bitset
	limit := 4 * (uint64(r.Metadata.NodeCount) + 1)
	var leaves uint64
	for res := range r.Networks(maxminddb.IncludeNetworksWithoutData(), maxminddb.IncludeAliasedNetworks()) {
		if res.Err() != nil {
			return refuse(k, ReasonRecord)
		}
		leaves++
		if leaves > limit {
			return refuse(k, ReasonRecord)
		}
		if !res.Found() {
			continue
		}
		off := uint64(res.Offset())
		if off >= maxDataOffset {
			return refuse(k, ReasonRecord)
		}
		if seen.has(off) {
			continue
		}
		seen.add(off)
		var v any
		if res.Decode(&v) != nil || !recordOK(k, v) {
			return refuse(k, ReasonRecord)
		}
	}
	return nil
}

// bitset is one bit per data offset, grown as the walk meets larger offsets.
type bitset []uint64

func (b bitset) has(i uint64) bool {
	w := i >> 6
	return w < uint64(len(b)) && b[w]&(1<<(i&63)) != 0
}

func (b *bitset) add(i uint64) {
	w := i >> 6
	if w >= uint64(len(*b)) {
		grown := make(bitset, w+1+w/4)
		copy(grown, *b)
		*b = grown
	}
	(*b)[w] |= 1 << (i & 63)
}

// recordOK judges one decoded record.
func recordOK(k Kind, v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	values := 0
	if !walkValue(m, 0, &values) {
		return false
	}
	switch k {
	case KindASN:
		if n, present := m["autonomous_system_number"]; present && !asnInRange(n) {
			return false
		}
	case KindCity, KindCountry:
		for _, key := range []string{"country", "registered_country", "represented_country"} {
			c, present := m[key].(map[string]any)
			if !present {
				continue
			}
			if code, has := c["iso_code"]; has && !capitalCode(code) {
				return false
			}
		}
	}
	return true
}

// walkValue visits every value under v and counts each map entry and array element, containers
// too: an empty map is a value, so a record of thousands of empty ones is not under the bound. It
// refuses a string that is not valid UTF-8 or is over 256 bytes (a map key included), nesting
// beyond the depth bound and more than 64 values.
func walkValue(v any, depth int, values *int) bool {
	if depth > maxRecordDepth {
		return false
	}
	switch t := v.(type) {
	case map[string]any:
		for key, e := range t {
			*values++
			if *values > maxRecordValues || !shortUTF8(key) || !walkValue(e, depth+1, values) {
				return false
			}
		}
	case []any:
		for _, e := range t {
			*values++
			if *values > maxRecordValues || !walkValue(e, depth+1, values) {
				return false
			}
		}
	case string:
		if !shortUTF8(t) {
			return false
		}
	}
	return true
}

func shortUTF8(s string) bool { return len(s) <= maxDecodedName && utf8.ValidString(s) }

// capitalCode is a country code: two ASCII capital letters.
func capitalCode(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// asnInRange accepts an unsigned integer of 32 bits, whatever width the file stored it in.
func asnInRange(v any) bool {
	switch n := v.(type) {
	case uint64:
		return n <= math.MaxUint32
	case uint32, uint16, uint8:
		return true
	case int:
		return n >= 0 && int64(n) <= math.MaxUint32
	case int32:
		return n >= 0
	}
	return false
}
