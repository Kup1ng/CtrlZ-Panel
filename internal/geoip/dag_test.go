package geoip

import (
	"encoding/binary"
	"fmt"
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

// sharedPointerDB is a valid-looking IPv6 file for the walk of G0-r3-1. Its data section holds an
// empty map S, one shared map B of bigEntries entries (each key an inline string, each value a
// pointer to S) and 2^depth-2 records A_i, each a map of one entry whose value is a pointer to B.
// Every record has a leaf of its own, B at the last (Verify wants every record reached by the
// tree, so B cannot be hidden), which makes a generic decode of an A_i build all of B: the sum over
// the records is the size of B times their number, from a file of a few hundred kilobytes, and the
// refusal of B itself comes only at the end of the walk.
func sharedPointerDB(depth, bigEntries int, epoch int64) []byte {
	ptr := func(off int) []byte { return []byte{0x20 | byte(off>>8), byte(off)} } // a two-byte pointer, offsets under 2048
	data := mmdbCtrl(7, 0)                                                        // S at offset 0
	bOff := len(data)
	n := bigEntries - 285 // the size of a map of 285 entries or more is 285 plus two bytes
	data = append(data, byte(7<<5|30), byte(n>>8), byte(n))
	for i := 0; i < bigEntries; i++ {
		data = append(data, mmdbStr(fmt.Sprintf("k%05d", i))...)
		data = append(data, ptr(0)...)
	}
	leaves := 1 << depth
	aOff := len(data)
	for i := 0; i < leaves-2; i++ {
		data = append(data, mmdbCtrl(7, 1)...)
		data = append(data, mmdbStr("a")...)
		data = append(data, ptr(bOff)...)
	}
	const aSize = 1 + 2 + 2
	nodeCount := leaves - 1
	var tree []byte
	rec := func(v int) { tree = append(tree, byte(v>>16), byte(v>>8), byte(v)) }
	leafOff := func(i int) int {
		switch i {
		case leaves - 2:
			return 0
		case leaves - 1:
			return bOff
		}
		return aOff + i*aSize
	}
	for node := 0; node < nodeCount; node++ {
		for _, child := range []int{2*node + 1, 2*node + 2} {
			if child < nodeCount {
				rec(child)
			} else {
				rec(nodeCount + 16 + leafOff(child-nodeCount))
			}
		}
	}
	return mmdbFileData(tree, data, nodeCount, epoch)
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
