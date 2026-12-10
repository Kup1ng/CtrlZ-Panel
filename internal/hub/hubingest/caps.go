package hubingest

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
)

// The numbers of 5.1 and 5.4 (D31, provisional until the load test of 11.6).
const (
	// TenantDayLogCost is the ceiling of LogRowCost of one (node, tenant, UTC day of ts); past it a row is refused.
	TenantDayLogCost = 3_000_000
	// TenantDayCounterRows is the counter and category rows of one (node, tenant, UTC day of bucket_start) before the split by client and
	// profile stops: past it a row is folded.
	TenantDayCounterRows = 1_000_000
	// NodeDayCounterRows is the same for one node and one UTC day of the hub, over every tenant.
	NodeDayCounterRows = 200_000_000
	// DomainFirstCost is the cost of a (node, tenant, day) whose rows all take part in the domain rollup; DomainNextNames are the further
	// distinct names that do. A udp row meets half of each, and a udp row adds a name only while the array holds fewer than DomainUDPNames.
	DomainFirstCost = 300_000
	DomainNextNames = 10_000
	DomainUDPNames  = 5_000
	// DomainArrays is the arrays one node may hold for one day: a key past it, or of a day older than yesterday, has none.
	DomainArrays = 25
	// NodeDayLogRows and NodeDayLogBytes are what one node may send in a UTC day of the hub; a tenth while the ClickHouse disk is low.
	NodeDayLogRows  = 1_000_000_000
	NodeDayLogBytes = 64 << 30

	daySlots = 32 // ts spans 31 days, so a slot is free again by the time its day comes round
	dayLen   = 86400
	// domainSlots is 128 KiB of 64-bit hashes: 10,000 names fill it to under two thirds.
	domainSlots = 16384
)

// slot is what one (node, tenant, day) has been charged: cost of log rows and count of counter rows.
type slot struct{ log, ctr uint32 }

type nodeCaps struct {
	tenants map[uuid.UUID]*[daySlots]slot
	// The three counts of the node's own UTC day of the hub (the intake's budget of 5.1 and the ceiling of the counter rows).
	logRows, logBytes, ctrRows uint64
	// refused is set when the day budget turned a log batch away and cleared when the day rolls: the end of node_log_budget is the new day,
	// not a small batch that happens to fit the rest of an overspent one.
	refused bool
}

// caps holds the ceilings of 5.4: for each node a table of day slots for each tenant of the maps (256 bytes each: 32 slots of two
// uint32), the day counts of the node, and the arrays of the domain rollup. It grows with the tenants, which no node can make, so it has
// no full state; a slot is zeroed when its day begins, and a tenant that left the maps gives its row back.
type caps struct {
	mu    sync.Mutex
	day   int64 // the UTC day of the hub the slots were last rolled for
	nodes map[uuid.UUID]*nodeCaps
	// rolled holds the nodes whose refusal a day roll ended, until budgetEnded hands them to the alerter.
	rolled []uuid.UUID
	doms   map[domKey]*domArray
	seed   uint64
}

type domKey struct {
	node, tenant uuid.UUID
	day          int64
}

func newCaps(now time.Time) *caps {
	var s [8]byte
	_, _ = rand.Read(s[:])
	return &caps{day: now.Unix() / dayLen, nodes: map[uuid.UUID]*nodeCaps{}, doms: map[domKey]*domArray{}, seed: binary.LittleEndian.Uint64(s[:])}
}

func (c *caps) node(n uuid.UUID) *nodeCaps {
	nc := c.nodes[n]
	if nc == nil {
		nc = &nodeCaps{tenants: map[uuid.UUID]*[daySlots]slot{}}
		c.nodes[n] = nc
	}
	return nc
}

// roll moves to the hub's day: the slot of today is zeroed (it held the day 32 days ago), the node counts restart, and the domain arrays of a
// day that is neither today nor yesterday are freed. The caller holds mu.
func (c *caps) roll(now time.Time) {
	day := now.Unix() / dayLen
	if day == c.day {
		return
	}
	// Every slot between the last roll and today is zeroed, so a hub that was down for several days frees what they held.
	for d := max(c.day+1, day-daySlots+1); d <= day; d++ {
		for _, nc := range c.nodes {
			for _, t := range nc.tenants {
				t[d%daySlots] = slot{}
			}
		}
	}
	for n, nc := range c.nodes {
		nc.logRows, nc.logBytes, nc.ctrRows = 0, 0, 0
		if nc.refused {
			nc.refused = false
			c.rolled = append(c.rolled, n)
		}
	}
	for k := range c.doms {
		if k.day < day-1 {
			delete(c.doms, k)
		}
	}
	c.day = day
}

// Roll is roll under the lock; the writer calls it when it starts a piece.
func (c *caps) Roll(now time.Time) {
	c.mu.Lock()
	c.roll(now)
	c.mu.Unlock()
}

// Prune gives back the rows of tenants that left the maps.
func (c *caps) Prune(tenants map[uuid.UUID]TenantInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, nc := range c.nodes {
		for t := range nc.tenants {
			if _, ok := tenants[t]; !ok {
				delete(nc.tenants, t)
			}
		}
	}
}

func (nc *nodeCaps) slot(tenant uuid.UUID, day int64) *slot {
	t := nc.tenants[tenant]
	if t == nil {
		t = new([daySlots]slot)
		nc.tenants[tenant] = t
	}
	return &t[((day%daySlots)+daySlots)%daySlots]
}

// capsDelta is what judging one piece has charged to the ceilings, held beside the caps and not in them. The ceilings are spent on rows
// that are stored, so the charges of a piece reach the caps only when the checkpoint names the piece (apply): a pass that fails or panics
// after judging, and is judged again, then charges nothing twice (B2-r2-1). While the piece is built the rules read the caps and the
// delta together, so the rule within one piece is the rule of the caps alone.
type capsDelta struct {
	log     map[slotKey]uint32
	ctr     map[slotKey]uint32
	nodeCtr map[uuid.UUID]uint64
	names   map[domKey]map[uint64]struct{}
	// day is the hub day apply made the charges on, so unapply leaves the node counts alone once a roll has restarted them.
	day int64
}

type slotKey struct {
	node, tenant uuid.UUID
	day          int64
}

func newCapsDelta() *capsDelta {
	return &capsDelta{
		log: map[slotKey]uint32{}, ctr: map[slotKey]uint32{}, nodeCtr: map[uuid.UUID]uint64{}, names: map[domKey]map[uint64]struct{}{},
	}
}

func satAdd(a, b uint32) uint32 {
	if a > ^uint32(0)-b {
		return ^uint32(0)
	}
	return a + b
}

// peek is the slot of a key without making one: judging reads the caps and creates nothing in them. The caller holds mu.
func (c *caps) peek(node, tenant uuid.UUID, day int64) slot {
	nc := c.nodes[node]
	if nc == nil {
		return slot{}
	}
	t := nc.tenants[tenant]
	if t == nil {
		return slot{}
	}
	return t[((day%daySlots)+daySlots)%daySlots]
}

// logCharge charges cost to the (node, tenant, day) key, in the delta of the piece. It says the cost the key held before (in the caps and
// in the piece so far), and whether the row is refused because the key was already at its ceiling (half of it for udp).
func (c *caps) logCharge(d *capsDelta, node, tenant uuid.UUID, day int64, cost uint32, udp, low bool) (before uint32, refused bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := slotKey{node, tenant, day}
	held := satAdd(c.peek(node, tenant, day).log, d.log[k])
	limit := uint32(TenantDayLogCost)
	if udp {
		limit /= 2
	}
	if low {
		limit /= 10 // below 20 percent free every ceiling is a tenth (5.4)
	}
	if held >= limit {
		return held, true
	}
	d.log[k] = satAdd(d.log[k], cost)
	return held, false
}

// counterCharge counts one counter or category row against the two ceilings of 5.4, in the delta of the piece, and says whether it is to be
// folded.
func (c *caps) counterCharge(d *capsDelta, node, tenant uuid.UUID, day int64, low, foldAll bool) (fold bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := slotKey{node, tenant, day}
	tenantMax, nodeMax := uint32(TenantDayCounterRows), uint64(NodeDayCounterRows)
	if low {
		tenantMax, nodeMax = tenantMax/10, nodeMax/10
	}
	nodeRows := d.nodeCtr[node]
	if nc := c.nodes[node]; nc != nil {
		nodeRows += nc.ctrRows
	}
	fold = foldAll || satAdd(c.peek(node, tenant, day).ctr, d.ctr[k]) >= tenantMax || nodeRows >= nodeMax
	d.ctr[k] = satAdd(d.ctr[k], 1)
	d.nodeCtr[node]++
	return fold
}

// apply adds the charges of a piece to the caps. The writer calls it when the checkpoint names the piece (or, for a piece with no rows to
// store, when its positions move), so a charge is made once however often the piece was judged.
func (c *caps) apply(d *capsDelta) {
	if d == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	d.day = c.day
	for k, v := range d.log {
		s := c.node(k.node).slot(k.tenant, k.day)
		s.log = satAdd(s.log, v)
	}
	for k, v := range d.ctr {
		s := c.node(k.node).slot(k.tenant, k.day)
		s.ctr = satAdd(s.ctr, v)
	}
	for n, v := range d.nodeCtr {
		c.node(n).ctrRows += v
	}
	for k, hs := range d.names {
		if k.day < c.day-1 || k.day > c.day {
			continue // the day left while the piece was in flight: its array is gone, as a roll would have freed it
		}
		arr := c.doms[k]
		if arr == nil {
			arr = new(domArray)
			c.doms[k] = arr
		}
		for h := range hs {
			if !arr.has(h) {
				arr.add(h)
			}
		}
	}
}

// unapply takes back what apply charged, for a piece whose records are judged again because its file was lost. It makes no row (a pruned
// tenant stays pruned) and stops at zero, because a roll may have freed a slot in between. Domain names are not taken back: a hash array
// cannot drop one, and a name that is in it is let through when the rows are judged again, as it was the first time.
func (c *caps) unapply(d *capsDelta) {
	if d == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sub := func(a *uint32, v uint32) { *a -= min(*a, v) }
	for k, v := range d.log {
		if nc := c.nodes[k.node]; nc != nil && nc.tenants[k.tenant] != nil {
			sub(&nc.slot(k.tenant, k.day).log, v)
		}
	}
	for k, v := range d.ctr {
		if nc := c.nodes[k.node]; nc != nil && nc.tenants[k.tenant] != nil {
			sub(&nc.slot(k.tenant, k.day).ctr, v)
		}
	}
	if d.day != c.day {
		return
	}
	for n, v := range d.nodeCtr {
		if nc := c.nodes[n]; nc != nil {
			nc.ctrRows -= min(nc.ctrRows, v)
		}
	}
}

// intakeBudget charges a log batch to the node's day (5.1): rows and sealed bytes, a tenth of the numbers while the disk is low. It
// says whether the batch is over the budget; an over-budget batch charges nothing.
func (c *caps) intakeBudget(node uuid.UUID, now time.Time, rows int, bytes int, low bool) (ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll(now)
	nc := c.node(node)
	maxRows, maxBytes := uint64(NodeDayLogRows), uint64(NodeDayLogBytes)
	if low {
		maxRows, maxBytes = maxRows/10, maxBytes/10
	}
	if nc.logRows+uint64(rows) > maxRows || nc.logBytes+uint64(bytes) > maxBytes {
		nc.refused = true
		return false
	}
	nc.logRows += uint64(rows)
	nc.logBytes += uint64(bytes)
	return true
}

// budgetRefused says whether the node has been turned away on the day budget today.
func (c *caps) budgetRefused(node uuid.UUID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	nc := c.nodes[node]
	return nc != nil && nc.refused
}

// budgetEnded rolls to now's day and returns the nodes whose refusal that day roll ended, once each. A node that has gone quiet is
// reported here too, which a look at its next batch would not do.
func (c *caps) budgetEnded(now time.Time) []uuid.UUID {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll(now)
	out := c.rolled
	c.rolled = nil
	return out
}

// refund gives back what intakeBudget charged for a batch the WAL then refused, so a full disk does not spend a node's day.
func (c *caps) refund(node uuid.UUID, rows, bytes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	nc := c.node(node)
	nc.logRows -= min(nc.logRows, uint64(rows))
	nc.logBytes -= min(nc.logBytes, uint64(bytes))
}

// domArray is an open-addressing set of 64-bit name hashes, 128 KiB.
type domArray struct {
	set [domainSlots]uint64
	n   int
}

func (a *domArray) has(h uint64) bool {
	for i := h % domainSlots; ; i = (i + 1) % domainSlots {
		switch a.set[i] {
		case 0:
			return false
		case h:
			return true
		}
	}
}

func (a *domArray) add(h uint64) {
	i := h % domainSlots
	for a.set[i] != 0 {
		i = (i + 1) % domainSlots
	}
	a.set[i] = h
	a.n++
}

// nameHash is FNV-1a mixed with the process's random seed: a hostile node cannot choose names that collide with a victim's.
func (c *caps) nameHash(name string) uint64 {
	h := uint64(14695981039346656037) ^ c.seed
	for i := 0; i < len(name); i++ {
		h = (h ^ uint64(name[i])) * 1099511628211
	}
	if h == 0 {
		h = 1
	}
	return h
}

// inDomains decides the in_domains flag of a row whose key held `before` cost before it (5.4, Domain rollup). days is the key's day;
// the arrays of the hub's today and yesterday only exist. The names it accepts are held in the delta of the piece until apply.
func (c *caps) inDomains(d *capsDelta, node, tenant uuid.UUID, day int64, before uint32, name string, udp bool) bool {
	first, names := uint32(DomainFirstCost), DomainNextNames
	if udp {
		first, names = first/2, DomainUDPNames
	}
	if before < first {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if day < c.day-1 || day > c.day {
		return false
	}
	k := domKey{node, tenant, day}
	arr := c.doms[k]
	pend := d.names[k]
	h := c.nameHash(name)
	if arr == nil && pend == nil {
		used := 0
		for dk := range c.doms {
			if dk.node == node && dk.day == day {
				used++
			}
		}
		for dk := range d.names {
			if _, held := c.doms[dk]; !held && dk.node == node && dk.day == day {
				used++
			}
		}
		if used >= DomainArrays {
			return false // an array never starts again for this key
		}
	}
	if arr != nil && arr.has(h) {
		return true
	}
	if _, ok := pend[h]; ok {
		return true
	}
	have := len(pend)
	if arr != nil {
		have += arr.n
	}
	if have < names {
		if pend == nil {
			pend = map[uint64]struct{}{}
			d.names[k] = pend
		}
		pend[h] = struct{}{}
		return true
	}
	return false
}

// The caps.bin file (5.4): the day, and for each node its day counts and its non-empty tenant slots, so a key at its ceiling stays there
// through a restart and every day change until its day leaves.
const capsMagic = "CZCAP1\n"

func (c *caps) save(path string, fsync bool) error {
	c.mu.Lock()
	var buf []byte
	buf = append(buf, capsMagic...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(c.day))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(c.nodes)))
	for id, nc := range c.nodes {
		buf = append(buf, id[:]...)
		buf = binary.BigEndian.AppendUint64(buf, nc.logRows)
		buf = binary.BigEndian.AppendUint64(buf, nc.logBytes)
		buf = binary.BigEndian.AppendUint64(buf, nc.ctrRows)
		var live []uuid.UUID
		for t, slots := range nc.tenants {
			for _, s := range slots {
				if s != (slot{}) {
					live = append(live, t)
					break
				}
			}
		}
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(live)))
		for _, t := range live {
			buf = append(buf, t[:]...)
			for _, s := range nc.tenants[t] {
				buf = binary.BigEndian.AppendUint32(buf, s.log)
				buf = binary.BigEndian.AppendUint32(buf, s.ctr)
			}
		}
	}
	c.mu.Unlock()
	return writeFileAtomic(path, buf, fsync)
}

var errCaps = errors.New("hubingest: caps.bin is not readable")

// load reads caps.bin. A missing or damaged file starts from nothing: the ceilings are a bound and a restart that forgets a day's count
// only lets one more day's worth through, which the intake budget and the WAL quota still bound.
func (c *caps) load(path string, now time.Time) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rd := bufio.NewReader(bytes.NewReader(raw))
	magic := make([]byte, len(capsMagic))
	if _, err := io.ReadFull(rd, magic); err != nil || string(magic) != capsMagic {
		return errCaps
	}
	var u64 [8]byte
	var u32 [4]byte
	get64 := func() uint64 { _, _ = io.ReadFull(rd, u64[:]); return binary.BigEndian.Uint64(u64[:]) }
	get32 := func() uint32 { _, _ = io.ReadFull(rd, u32[:]); return binary.BigEndian.Uint32(u32[:]) }
	nodes := map[uuid.UUID]*nodeCaps{}
	day := int64(get64())
	nn := get32()
	for i := uint32(0); i < nn; i++ {
		var id uuid.UUID
		if _, err := io.ReadFull(rd, id[:]); err != nil {
			return errCaps
		}
		nc := &nodeCaps{tenants: map[uuid.UUID]*[daySlots]slot{}, logRows: get64(), logBytes: get64(), ctrRows: get64()}
		nt := get32()
		for j := uint32(0); j < nt; j++ {
			var t uuid.UUID
			if _, err := io.ReadFull(rd, t[:]); err != nil {
				return errCaps
			}
			slots := new([daySlots]slot)
			for k := range slots {
				slots[k] = slot{log: get32(), ctr: get32()}
			}
			nc.tenants[t] = slots
		}
		nodes[id] = nc
	}
	if _, err := rd.ReadByte(); err != io.EOF {
		return errCaps
	}
	c.mu.Lock()
	c.nodes, c.day = nodes, day
	c.roll(now) // a file from an earlier day is rolled forward: the node counts restart and the old slots go
	c.mu.Unlock()
	return nil
}

// writeFileAtomic writes a file by a temporary file in its own directory and a rename, so a reader (and a restart) sees the old file or
// the new one whole.
func writeFileAtomic(path string, data []byte, fsync bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil && fsync {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	} else if fsync {
		hubwal.SyncDir(filepath.Dir(path)) // the rename is what names the new file; without this a power loss can bring the old one back
	}
	return err
}
