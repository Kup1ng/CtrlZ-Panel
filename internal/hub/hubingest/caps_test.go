package hubingest

import (
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/google/uuid"
)

func TestTheMemoryTableAddsUpUnderTheCeilingAndMatchesTheCode(t *testing.T) {
	sum := BodiesBytes + PiecesBytes + OpenedBytes + DomainBytes + CeilingBytes + MapsBytes + CutsBytes
	if sum > HubIngestBytes {
		t.Fatalf("the parts add up to %d MiB, over HubIngestBytes %d MiB", sum>>20, HubIngestBytes>>20)
	}
	// The two parts that are made of constants of this package are checked against them.
	if got := DomainArrays * domainSlots * 8 * sizingDays * sizingNodes; got > DomainBytes {
		t.Errorf("the domain arrays are %d MiB, DomainBytes says %d", got>>20, DomainBytes>>20)
	}
	slots := sizingTenants * sizingNodes * daySlots * int(unsafe.Sizeof(slot{}))
	shares := (MaxEndpointShares+MaxSharedShares)*int(unsafe.Sizeof(endKey{})+unsafe.Sizeof(uint32(0))) +
		MaxEndpointShares*int(unsafe.Sizeof(slotKey{})+unsafe.Sizeof(uint16(0)))
	if got := slots + shares; got > CeilingBytes {
		t.Errorf("the ceiling slots and the Endpoints' shares are %d MiB, CeilingBytes says %d", got>>20, CeilingBytes>>20)
	}
	// A slot is three uint32 and a tenant has 32 of them: 384 bytes, which 5.4 names.
	var s [daySlots]slot
	if n := int(unsafe.Sizeof(s)); n != 384 {
		t.Fatalf("a tenant's slots are %d bytes", n)
	}
}

func TestAKeyAtItsCeilingStaysThereAndUDPMeetsHalf(t *testing.T) {
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	day := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC).Unix() / dayLen
	n, t1 := id(1), id(0xa)
	for i := 0; i < testLogCeiling/1000; i++ {
		if _, refused := logCharge(c, n, t1, day, 1000, false, false); refused {
			t.Fatalf("refused at %d", i*1000)
		}
	}
	if _, refused := logCharge(c, n, t1, day, 1, false, false); !refused {
		t.Fatal("a key at 3,000,000 still takes rows")
	}
	if _, refused := logCharge(c, n, id(2), day, 1, false, false); refused {
		t.Fatal("another node's key shares a ceiling")
	}
	if _, refused := logCharge(c, n, id(0xb), day, 1, false, false); refused {
		t.Fatal("another tenant's key shares a ceiling")
	}
	// A udp row meets half of it, and a tenth while the disk is low.
	udp := id(3)
	for i := 0; i < testLogCeiling/2/1000; i++ {
		logCharge(c, udp, t1, day, 1000, true, false)
	}
	if _, refused := logCharge(c, udp, t1, day, 1, true, false); !refused {
		t.Fatal("udp passes 1,500,000")
	}
	if _, refused := logCharge(c, udp, t1, day, 1, false, false); refused {
		t.Fatal("the other transports keep the rest of the ceiling")
	}
	lowN := id(4)
	for i := 0; i < testLogCeiling/10/1000; i++ {
		logCharge(c, lowN, t1, day, 1000, false, true)
	}
	if _, refused := logCharge(c, lowN, t1, day, 1, false, true); !refused {
		t.Fatal("a tenth of the ceiling while the disk is low")
	}
	// It survives a restart.
	path := filepath.Join(t.TempDir(), "caps.bin")
	if err := c.save(path, false); err != nil {
		t.Fatal(err)
	}
	c2 := newCaps(time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC))
	if err := c2.load(path, time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, refused := logCharge(c2, n, t1, day, 1, false, false); !refused {
		t.Fatal("a key at its ceiling came back empty from a restart")
	}
	// Until its day leaves: a hub that wakes 32 days later has the slot free.
	c3 := newCaps(time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC))
	if err := c3.load(path, time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, refused := logCharge(c3, n, t1, time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC).Unix()/dayLen, 1, false, false); refused {
		t.Fatal("the slot of a day 32 days back is still charged")
	}
}

func TestTheDayRollZeroesTodaysSlotAndFreesOldArrays(t *testing.T) {
	c := newCaps(time.Date(2026, 12, 3, 23, 0, 0, 0, time.UTC))
	day := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC).Unix() / dayLen
	n, ten := id(1), id(2)
	logCharge(c, n, ten, day, 5, false, false)
	inDomains(c, n, ten, day, DomainFirstCost, "a.example", false)
	if len(c.doms) != 1 {
		t.Fatal("no array for the key past its first cost")
	}
	c.Roll(time.Date(2026, 12, 4, 0, 1, 0, 0, time.UTC))
	if len(c.doms) != 1 {
		t.Fatal("yesterday's array must stay one more day")
	}
	c.Roll(time.Date(2026, 12, 5, 0, 1, 0, 0, time.UTC))
	if len(c.doms) != 0 {
		t.Fatal("an array of a day that is neither today nor yesterday is freed")
	}
	// The slot of today is zeroed when its day begins: 32 days on, the same slot is free.
	c.Roll(time.Date(2027, 1, 5, 0, 1, 0, 0, time.UTC))
	if _, refused := logCharge(c, n, ten, time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC).Unix()/dayLen, 1, false, false); refused {
		t.Fatal("a slot was not zeroed")
	}
}

func TestTheDomainRollupTakesTheFirstCostThenTheNextTenThousandNames(t *testing.T) {
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	day := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC).Unix() / dayLen
	n, ten := id(1), id(2)
	if !inDomains(c, n, ten, day, DomainFirstCost-1, "first.example", false) {
		t.Fatal("a row inside the first 300,000 of cost takes part")
	}
	if len(c.doms) != 0 {
		t.Fatal("the first rows add no name to an array")
	}
	names := func(i int) string {
		return "n" + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676%26)) + ".example"
	}
	in := 0
	for i := 0; i < DomainNextNames+500; i++ {
		if inDomains(c, n, ten, day, DomainFirstCost, names(i), false) {
			in++
		}
	}
	if in != DomainNextNames {
		t.Fatalf("%d names took part, want the next %d", in, DomainNextNames)
	}
	if !inDomains(c, n, ten, day, DomainFirstCost, names(0), false) {
		t.Fatal("a name already in the array keeps taking part")
	}
	if inDomains(c, n, ten, day, DomainFirstCost, "other.example", false) {
		t.Fatal("a name past the 10,000 is the other row")
	}
	// A udp row: the first limit is half, and it adds no name to an array that holds 5,000.
	if !inDomains(c, n, ten, day, DomainFirstCost/2-1, "u.example", true) || inDomains(c, n, ten, day, DomainFirstCost/2, "new-udp.example", true) {
		t.Fatal("the first limit of a udp row is 150,000, and the array holds 10,000 names, past the 5,000 udp may add")
	}
	// 25 arrays for a node and a day, and no more: a key past them has none.
	m := id(9)
	for i := 0; i < DomainArrays+3; i++ {
		inDomains(c, m, uuid.UUID{byte(i), 1}, day, DomainFirstCost, "x.example", false)
	}
	count := 0
	for k := range c.doms {
		if k.node == m {
			count++
		}
	}
	if count != DomainArrays {
		t.Fatalf("%d arrays for one node and day, want %d", count, DomainArrays)
	}
	// A day older than yesterday has none.
	if inDomains(c, n, ten, day-2, DomainFirstCost, "old.example", false) {
		t.Fatal("a key of an old day got an array")
	}
}

func TestCountersFoldPastTheCeilingsAndEveryRowFoldsWhenTheDiskIsAlmostFull(t *testing.T) {
	c := newCaps(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	day := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC).Unix() / dayLen
	n, ten := id(1), id(2)
	for i := 0; i < TenantDayCounterRows; i++ {
		if counterCharge(c, n, ten, day, false, false) {
			t.Fatalf("folded at %d", i)
		}
	}
	if !counterCharge(c, n, ten, day, false, false) {
		t.Fatal("row 1,000,001 of a key is not folded")
	}
	if counterCharge(c, n, id(3), day, false, false) {
		t.Fatal("another tenant's key folds with this one's")
	}
	if !counterCharge(c, n, id(4), day, false, true) {
		t.Fatal("below 12 percent every counter row is folded")
	}
}

// The three charging calls take the delta of a piece; these run one call as a piece of its own and apply it at once, so the tests above read
// the ceilings of the caps alone.
func logCharge(c *caps, node, tenant uuid.UUID, day int64, cost uint32, udp, low bool) (uint32, bool) {
	return logChargeAt(c, node, tenant, day, testLogCeiling, cost, udp, low)
}

func logChargeAt(c *caps, node, tenant uuid.UUID, day int64, ceiling, cost uint32, udp, low bool) (uint32, bool) {
	d := newCapsDelta()
	v := c.logCharge(d, logAsk{node: node, tenant: tenant, day: day, ceiling: ceiling, cost: cost, udp: udp, low: low})
	c.apply(d)
	return v.before, v.refused
}

func inDomains(c *caps, node, tenant uuid.UUID, day int64, before uint32, name string, udp bool) bool {
	d := newCapsDelta()
	ok := c.inDomains(d, node, tenant, day, before, name, udp)
	c.apply(d)
	return ok
}

func counterCharge(c *caps, node, tenant uuid.UUID, day int64, low, foldAll bool) bool {
	d := newCapsDelta()
	fold := c.counterCharge(d, node, tenant, day, low, foldAll)
	c.apply(d)
	return fold
}
