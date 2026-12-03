package geoip

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// The encoder below writes just enough of the MaxMind DB format to build a search tree that no
// writer would make: one where two parents share a node. mmdbwriter cannot produce it.

func mmdbCtrl(typ, size int) []byte {
	if typ <= 7 {
		return []byte{byte(typ<<5 | size)}
	}
	return []byte{byte(size), byte(typ - 7)}
}

func mmdbStr(s string) []byte { return append(mmdbCtrl(2, len(s)), s...) }

func mmdbUint(typ int, n uint64) []byte {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], n)
	i := 0
	for i < 8 && raw[i] == 0 {
		i++
	}
	return append(mmdbCtrl(typ, 8-i), raw[i:]...)
}

func mmdbMap(pairs ...[]byte) []byte {
	out := mmdbCtrl(7, len(pairs)/2)
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

// dagDB is a valid-looking IPv6 file of 24-bit records with `levels` levels of two nodes each: A_i
// points to A_{i+1} and B_{i+1}, B_i points to B_{i+1} twice, and the last level points at one
// empty record. The number of paths from the root is about 2^levels, the node count 2*levels.
func dagDB(levels int, epoch int64) []byte {
	nodeCount := 2 * levels
	dataPtr := uint32(nodeCount + 16)
	var tree []byte
	rec := func(v uint32) { tree = append(tree, byte(v>>16), byte(v>>8), byte(v)) }
	for i := 0; i < levels; i++ {
		if i == levels-1 {
			rec(dataPtr)
			rec(dataPtr)
			rec(dataPtr)
			rec(dataPtr)
			continue
		}
		a, b := uint32(2*(i+1)), uint32(2*(i+1)+1)
		rec(a) // A_i left
		rec(b) // A_i right
		rec(b) // B_i left
		rec(b) // B_i right
	}
	return mmdbFile(tree, nodeCount, epoch)
}

// mmdbFile wraps a search tree of 24-bit records in a data section of one empty map and the
// metadata of an IPv6 country file.
func mmdbFile(tree []byte, nodeCount int, epoch int64) []byte {
	return mmdbFileData(tree, mmdbCtrl(7, 0), nodeCount, epoch) // the one data record: an empty map
}

// mmdbFileData is mmdbFile with a data section of the caller's.
func mmdbFileData(tree, data []byte, nodeCount int, epoch int64) []byte {
	out := append([]byte{}, tree...)
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	out = append(out, "\xab\xcd\xefMaxMind.com"...)
	out = append(out, mmdbMap(
		mmdbStr("binary_format_major_version"), mmdbUint(5, 2),
		mmdbStr("binary_format_minor_version"), mmdbUint(5, 0),
		mmdbStr("build_epoch"), mmdbUint(9, uint64(epoch)),
		mmdbStr("database_type"), mmdbStr("DBIP-Country-Lite"),
		mmdbStr("description"), mmdbMap(mmdbStr("en"), mmdbStr("hand made")),
		mmdbStr("ip_version"), mmdbUint(5, 6),
		mmdbStr("languages"), append(mmdbCtrl(11, 1), mmdbStr("en")...),
		mmdbStr("node_count"), mmdbUint(6, uint64(nodeCount)),
		mmdbStr("record_size"), mmdbUint(5, 24),
	)...)
	return out
}

// aliasDagDB is a valid-looking IPv6 file whose paths all end at the IPv4 start node, outside
// ::/96, where the library's iterator drops the path without yielding anything. Nodes 0 to 95 are
// a chain of left pointers, so node 96 is the IPv4 start (it points at the one data record, which Verify wants reached); the right side of the root leads to
// `levels` levels of two nodes each (the shape of dagDB), and the last level points at node 96.
// Verify accepts it, and the number of paths from the root is about 2^levels.
func aliasDagDB(levels int, epoch int64) []byte {
	const ipv4Start = 96
	first := ipv4Start + 1 // node of the first level
	nodeCount := first + 2*levels
	var tree []byte
	rec := func(v int) { tree = append(tree, byte(v>>16), byte(v>>8), byte(v)) }
	for i := 0; i < ipv4Start; i++ { // the chain: left goes down, right is empty (or the DAG at the root)
		rec(i + 1)
		if i == 0 {
			rec(first)
		} else {
			rec(nodeCount)
		}
	}
	rec(nodeCount + 16) // the IPv4 start: the one data record on the left, empty on the right
	rec(nodeCount)
	for i := 0; i < levels; i++ {
		a, b := first+2*i, first+2*i+1
		if i == levels-1 {
			rec(ipv4Start)
			rec(ipv4Start)
			rec(ipv4Start)
			rec(ipv4Start)
			continue
		}
		rec(a + 2) // A_i left
		rec(b + 2) // A_i right
		rec(b + 2) // B_i left
		rec(b + 2) // B_i right
	}
	return mmdbFile(tree, nodeCount, epoch)
}

// within fails the test when f does not return in d: a hostile file must never hang a check.
func within(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	safego.Go(nil, unitOpen, func() {
		defer close(done)
		f()
	})
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("no answer in %v: the check hangs on this file", d)
	}
}

func TestCheckRefusesASearchTreeWithSharedNodesInTime(t *testing.T) {
	b := dagDB(100, time.Now().Add(-48*time.Hour).Unix())
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		t.Fatalf("the hand made file does not open: %v", err)
	}
	// The premise of the finding: the library's own check accepts the file.
	if err := r.Verify(); err != nil {
		t.Fatalf("Verify refuses the file, so it does not show the hang: %v", err)
	}
	var got error
	within(t, 10*time.Second, func() { got = Check(r, KindCountry, CheckParams{}) })
	wantReason(t, got, ReasonRecord)
}

func TestCheckRefusesASearchTreeWhosePathsEndAtTheIPv4AliasInTime(t *testing.T) {
	b := aliasDagDB(100, time.Now().Add(-48*time.Hour).Unix())
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		t.Fatalf("the hand made file does not open: %v", err)
	}
	if err := r.Verify(); err != nil {
		t.Fatalf("Verify refuses the file, so it does not show the hang: %v", err)
	}
	var got error
	within(t, 10*time.Second, func() { got = Check(r, KindCountry, CheckParams{}) })
	wantReason(t, got, ReasonRecord)
}

func TestCheckCountsEmptyContainersAsValues(t *testing.T) {
	empties := mmdbtype.Map{}
	for i := 0; i < 100; i++ {
		empties[mmdbtype.String(string(rune('a'+i%26))+string(rune('a'+i/26)))] = mmdbtype.Map{}
	}
	var slice mmdbtype.Slice
	for i := 0; i < 100; i++ {
		slice = append(slice, mmdbtype.Slice{})
	}
	for name, rec := range map[string]mmdbtype.DataType{
		"empty maps":   empties,
		"empty arrays": mmdbtype.Map{"x": slice},
	} {
		b := dbSpec{typ: "DBIP-City-Lite", nets: []netRec{{"8.8.8.0/24", rec}}}.bytes(t)
		wantReason(t, checkBytes(t, b, KindCity, CheckParams{}), ReasonRecord)
		t.Log(name)
	}
}

// mmdbPtr is a two-byte pointer, for data offsets under 2048.
func mmdbPtr(off int) []byte { return []byte{0x20 | byte(off>>8), byte(off)} }

// mmdbMapHeader is the control bytes of a map of n entries, with the size forms of the format: in
// the control byte under 29, one more byte up to 284, two more up to 65820.
func mmdbMapHeader(n int) []byte {
	switch {
	case n < 29:
		return []byte{byte(7<<5 | n)}
	case n < 285:
		return []byte{byte(7<<5 | 29), byte(n - 29)}
	}
	n -= 285
	return []byte{byte(7<<5 | 30), byte(n >> 8), byte(n)}
}

// completeTreeDB is a valid-looking IPv6 file whose search tree is complete: len(leafOffsets) leaves
// (a power of two), the i-th of them reaching the data record at leafOffsets[i], an offset into the
// data section. A record that no leaf reaches makes Verify refuse the file, so every top-level
// value of data must have a leaf.
func completeTreeDB(data []byte, leafOffsets []int, epoch int64) []byte {
	leaves := len(leafOffsets)
	nodeCount := leaves - 1
	var tree []byte
	rec := func(v int) { tree = append(tree, byte(v>>16), byte(v>>8), byte(v)) }
	for node := 0; node < nodeCount; node++ {
		for _, child := range []int{2*node + 1, 2*node + 2} {
			if child < nodeCount {
				rec(child)
			} else {
				rec(nodeCount + 16 + leafOffsets[child-nodeCount])
			}
		}
	}
	return mmdbFileData(tree, data, nodeCount, epoch)
}

// sharedPointerDB is a valid-looking IPv6 file for the walk of G0-r3-1. Its data section holds an
// empty map S, one shared map B of bigEntries entries (each key an inline string, each value a
// pointer to S) and 2^depth-2 records A_i, each a map of one entry whose value is a pointer to B.
// Every record has a leaf of its own, B at the last (Verify wants every record reached by the
// tree, so B cannot be hidden), which makes a generic decode of an A_i build all of B: the sum over
// the records is the size of B times their number, from a file of a few hundred kilobytes, and the
// refusal of B itself comes only at the end of the walk.
func sharedPointerDB(depth, bigEntries int, epoch int64) []byte {
	data := mmdbCtrl(7, 0) // S at offset 0
	bOff := len(data)
	data = append(data, mmdbMapHeader(bigEntries)...)
	for i := 0; i < bigEntries; i++ {
		data = append(data, mmdbStr(fmt.Sprintf("k%05d", i))...)
		data = append(data, mmdbPtr(0)...)
	}
	leaves := 1 << depth
	aOff := len(data)
	const aSize = 1 + 2 + 2
	for i := 0; i < leaves-2; i++ {
		data = append(data, mmdbCtrl(7, 1)...)
		data = append(data, mmdbStr("a")...)
		data = append(data, mmdbPtr(bOff)...)
	}
	offs := make([]int, leaves)
	for i := range offs {
		offs[i] = aOff + i*aSize
	}
	offs[leaves-2], offs[leaves-1] = 0, bOff
	return completeTreeDB(data, offs, epoch)
}

// Many small records that point at one large shared value are judged by their own 64 values, not
// by what they point at: the check refuses the first of them at once.
func TestCheckRefusesRecordsThatAllPointAtOneLargeSharedValueInTime(t *testing.T) {
	b := sharedPointerDB(14, 8000, time.Now().Add(-48*time.Hour).Unix())
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		t.Fatalf("the hand made file does not open: %v", err)
	}
	// Verify of the library is not called here: it decodes every record in full and takes minutes
	// on this file, which is why Check judges the records first.
	var got error
	within(t, 3*time.Second, func() { got = Check(r, KindCountry, CheckParams{}) })
	wantReason(t, got, ReasonRecord)
}

// The total bound of G0-r1-3: records that each pass the 64 values of a record (B of 63 entries and
// the one of the record itself) still cost the file their sum, and the walk, which runs before
// Verify, refuses the file when that sum passes the budget. The file has 262142 records of 64 values,
// about 16.8 million; the real budget accepts it, the 4 million one refuses it after a fraction of
// a second, where a walk without a total bound and then Verify take about ten seconds on it.
func TestCheckRefusesManyRecordsThatTogetherPassTheValueBudgetInTime(t *testing.T) {
	b := sharedPointerDB(18, 63, time.Now().Add(-48*time.Hour).Unix())
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		t.Fatalf("the hand made file does not open: %v", err)
	}
	var got error
	within(t, 3*time.Second, func() { got = Check(r, KindCountry, CheckParams{valueBudget: 1 << 22}) })
	wantReason(t, got, ReasonRecord)
}

// The same shape with the records few enough for the budget is accepted, so the refusal above is
// the budget and not the shape, and Verify then runs on the file and agrees with it.
func TestCheckAcceptsSharedPointerRecordsUnderTheValueBudget(t *testing.T) {
	b := sharedPointerDB(10, 60, time.Now().Add(-48*time.Hour).Unix())
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		t.Fatalf("the hand made file does not open: %v", err)
	}
	var got error
	within(t, 5*time.Second, func() { got = Check(r, KindCountry, CheckParams{valueBudget: 1 << 20}) })
	if got != nil {
		t.Fatalf("refused: %v", got)
	}
}

// The count of a record runs over its siblings: two maps of 40 entries each fit the 64 alone and
// not together.
func TestCheckCountsSiblingContainersTogether(t *testing.T) {
	forty := func() mmdbtype.Map {
		m := mmdbtype.Map{}
		for i := 0; i < 40; i++ {
			m[mmdbtype.String(fmt.Sprintf("k%02d", i))] = mmdbtype.String("v")
		}
		return m
	}
	one := dbSpec{typ: "DBIP-City-Lite", nets: []netRec{{"8.8.8.0/24", mmdbtype.Map{"a": forty()}}}}.bytes(t)
	if err := checkBytes(t, one, KindCity, CheckParams{}); err != nil {
		t.Fatalf("one map of 40 entries was refused: %v", err)
	}
	two := dbSpec{typ: "DBIP-City-Lite", nets: []netRec{{"8.8.8.0/24", mmdbtype.Map{"a": forty(), "b": forty()}}}}.bytes(t)
	wantReason(t, checkBytes(t, two, KindCity, CheckParams{}), ReasonRecord)
}

// A string or a byte string of 256 bytes is a name that fits, one of 257 does not, even when it
// is the one value that many records share.
func TestCheckHoldsStringsAndBytesToTheSizeOfAName(t *testing.T) {
	for _, c := range []struct {
		n  int
		ok bool
	}{{256, true}, {257, false}} {
		rec := mmdbtype.Map{"s": mmdbtype.String(strings.Repeat("a", c.n)), "b": mmdbtype.Bytes(make([]byte, c.n))}
		b := dbSpec{typ: "DBIP-City-Lite", nets: []netRec{{"8.8.8.0/24", rec}}}.bytes(t)
		err := checkBytes(t, b, KindCity, CheckParams{})
		if c.ok && err != nil {
			t.Errorf("%d bytes refused: %v", c.n, err)
		}
		if !c.ok {
			wantReason(t, err, ReasonRecord)
		}
	}
}

// What a real City file holds and the generic fixtures do not: an array of maps (subdivisions), a
// float pair (location), one map that two records and two places in a record share by pointer, and
// the integer widths of an AS number. All of it must pass the cursor judge, so that a later change
// to its successor handling cannot refuse every real file unseen.
func TestCheckAcceptsTheShapesOfARealFile(t *testing.T) {
	str := mmdbStr
	// Offsets into the data section: the shared names map N, then three records.
	data := append(mmdbMapHeader(1), str("en")...)
	data = append(data, str("Dublin")...) // N at 0
	f64 := func() []byte { return append(mmdbCtrl(3, 8), 0x40, 0x4a, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66) }
	country := func() []byte { // names first, so an entry follows the pointer to a container
		c := append(mmdbMapHeader(2), str("names")...)
		c = append(c, mmdbPtr(0)...)
		c = append(c, str("iso_code")...)
		return append(c, str("IE")...)
	}
	r1 := append(mmdbMapHeader(2), str("country")...)
	r1 = append(r1, country()...)
	r1 = append(r1, str("registered_country")...)
	r1 = append(r1, country()...)
	r2 := append(mmdbMapHeader(3), str("subdivisions")...)
	r2 = append(r2, mmdbCtrl(11, 2)...)
	for i := 0; i < 2; i++ {
		r2 = append(r2, mmdbMapHeader(2)...)
		r2 = append(r2, str("names")...)
		r2 = append(r2, mmdbPtr(0)...)
		r2 = append(r2, str("iso_code")...)
		r2 = append(r2, str("L")...)
	}
	r2 = append(r2, str("location")...)
	r2 = append(r2, mmdbMapHeader(2)...)
	r2 = append(r2, str("latitude")...)
	r2 = append(r2, f64()...)
	r2 = append(r2, str("longitude")...)
	r2 = append(r2, f64()...)
	r2 = append(r2, str("city")...)
	r2 = append(r2, mmdbMapHeader(1)...)
	r2 = append(r2, str("names")...)
	r2 = append(r2, mmdbPtr(0)...)
	offs := []int{0, len(data), len(data) + len(r1), 0} // N is reached by two leaves
	data = append(data, r1...)
	data = append(data, r2...)
	b := completeTreeDB(data, offs, time.Now().Add(-48*time.Hour).Unix())
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		t.Fatalf("the hand made file does not open: %v", err)
	}
	if err := Check(r, KindCountry, CheckParams{}); err != nil {
		t.Fatalf("a real-shaped record was refused: %v", err)
	}
}

// The AS number may be written as any unsigned width or as a positive int32.
func TestCheckAcceptsEveryIntegerWidthOfAnASNumber(t *testing.T) {
	for name, n := range map[string]mmdbtype.DataType{
		"uint16": mmdbtype.Uint16(4242),
		"uint32": mmdbtype.Uint32(15169),
		"uint64": mmdbtype.Uint64(15169),
		"int32":  mmdbtype.Int32(15169),
	} {
		b := dbSpec{typ: "DBIP-ASN-Lite", nets: []netRec{{"8.8.8.0/24", mmdbtype.Map{"autonomous_system_number": n}}}}.bytes(t)
		if err := checkBytes(t, b, KindASN, CheckParams{}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	b := dbSpec{typ: "DBIP-ASN-Lite", nets: []netRec{{"8.8.8.0/24", mmdbtype.Map{"autonomous_system_number": mmdbtype.Int32(-5)}}}}.bytes(t)
	wantReason(t, checkBytes(t, b, KindASN, CheckParams{}), ReasonRecord)
}
