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
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
)

// The numbers of 5.1 and 5.4 (D31, provisional until the load test of 11.6). The ceiling of log rows of one (node, tenant, UTC day of
// ts) is not one of them: it is the account's LogRowsPerDay, from its plan (5.6).
const (
	// LowDiskLogCost is the most one (node, tenant, day) may hold while the ClickHouse disk is low, whatever the plan says: a tenth of a
	// large plan would still be far more than a short disk can take.
	LowDiskLogCost = 300_000
	// MaxPendingCuts is the marks of cut days that wait to be written; past it a mark is dropped, and the next refused row makes it again.
	// CutsPerWrite is the most one write of the state loop takes.
	MaxPendingCuts = 20_000
	CutsPerWrite   = 1_000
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
	// SplitRollupCost is the cost of the rows of a (node, tenant, day) that keep their whole split in the rollups. It is a count of its own,
	// charged only by a row that keeps its split, and a udp row keeps it only while the count is under half: so spoofed queries, however
	// many, leave the other transports the other half. The log count of the ceiling cannot serve, because udp fills it up to half of the
	// plan, which is many times this budget. A later
	// row is stored in dns_raw as the query was, and the views write it to the rollups with no client, no network and no rule reference
	// (5.6). A rollup row lives 90 days whatever the raw retention is, and its key holds values one account makes up freely (the hash of any
	// client label, the address its own authoritative server answers with, its own rules), so without this bound the plan's ceiling would
	// also be a ceiling of distinct rollup rows. The number is the ceiling every account had before the plan's, the one the rollup sizes of
	// 11.6 are computed for.
	SplitRollupCost = 3_000_000
	// StoredNameBytesPerCost: a row past the split budget costs one for each whole 64 bytes of the names dns_raw stores for it (qname and
	// the CNAME chain, as written) where that is more than its LogRowCost. LogRowCost counts the encoded row, one unit for 256 bytes, and
	// random names and chains from an account's own server hardly compress, so a full ceiling of them would hold several times the disk the
	// ceiling was sized for. So a row of under 128 bytes of names costs one: a node's chain begins with the qname, so an ordinary name is
	// stored twice, and a charge from the 64th byte on top of one would have halved the rows of an honest account.
	StoredNameBytesPerCost = 64
	// EndpointNameShare: what the names of one Endpoint may add to the account's log count over LogRowCost, in one (node, day), is this
	// part of the plan's number; a udp row meets half. Past it that Endpoint's long-name rows are refused and no other row. The node counts
	// LogRowCost alone, so without this bound a flood of one Endpoint, within the budget the node gives it, would end the whole account's log.
	// With it that can still happen on a small plan. One Endpoint's day at the Node's numbers of 5.6 is 22,500,000 of LogRowCost, so its
	// flood ends the account's day on a plan below about 25,700,000; for an Endpoint counted in the shared share (SharedNameShare), on a
	// plan of 45,000,000 or less.
	EndpointNameShare = 8
	// AccountEndpointShares is the Endpoints of one account that have a share of their own in one (node, day). The further ones are counted
	// together in the account's shared share, under the Endpoint uuid.Nil. It is above the 50 Endpoints of the default plan, and it is what
	// keeps one account, which may delete Endpoints and make new ones without end, from taking the table from the others.
	AccountEndpointShares = 64
	// SharedNameShare: what the names of the Endpoints in the shared share may add together is this part of the plan's number; a udp row
	// meets half. It is far above one Endpoint's share because a plan may allow thousands of Endpoints, and at one Endpoint's share their
	// ordinary CDN chains would be refused well under the account's own ceiling. A flood inside the group ends the long names of the group
	// and, only on a large enough plan, leaves the account the rest of its day. The flooded Endpoint's LogRowCost comes on top of this
	// half: at the Node's numbers of 5.6 the two reach 45,000,000 when its udp is flooded too, and on a plan of that or less they are the
	// whole day of the account on that node, short rows of its other Endpoints included.
	SharedNameShare = 2
	// MaxEndpointShares is the keys past which no Endpoint gets one of its own, and MaxSharedShares the further places that only shared
	// keys may take. A key is made by a long-name row of an account past its split budget, and a common CDN chain is a long name: such an
	// account makes one for each active Endpoint, node and day. So roll keeps the keys of the hub's today and yesterday only: held for as
	// long as the day slots, honest traffic alone would fill the table in weeks. A full table costs an account the telling apart of its own
	// Endpoints: its flood stops at the shared share, which is wider than an Endpoint's. With no place left for a shared key either, which
	// takes some 10,000 more (node, account, day) past their split budget, billions of stored rows, the long-name row is refused and not
	// let through uncounted.
	MaxEndpointShares = 50_000
	MaxSharedShares   = 10_000
	// NodeAccountDayLogRows is the most one node may send for one account in a UTC day, its udp rows at most half of it: the bound the
	// node holds, per account, beside the one per Endpoint (5.6). The hub does not apply it: intakeBudget charges a batch before anything
	// in it can be opened, so only the node can keep one account from spending the node's day. Two accounts at it, with the largest rows,
	// stay inside the node's low-disk day in rows and in sealed bytes.
	NodeAccountDayLogRows = 60_000_000
	// NodeDayLogRows and NodeDayLogBytes are what one node may send in a UTC day of the hub.
	NodeDayLogRows  = 1_000_000_000
	NodeDayLogBytes = 64 << 30
	// LowDiskDayDivisor divides the two while the ClickHouse disk is low. It is 2 and not the 10 of the ceilings: the node's day counts
	// what a node sends, rows the ceilings then refuse included, so a tenth would let one account spend it and end the log of every other
	// account of the node. What the disk keeps in that state is bounded for each account by LowDiskLogCost, not here.
	LowDiskDayDivisor = 2

	daySlots = 32 // ts spans 31 days, so a slot is free again by the time its day comes round
	dayLen   = 86400
	// domainSlots is 128 KiB of 64-bit hashes: 10,000 names fill it to under two thirds.
	domainSlots = 16384
)

// The values of dns_raw.in_domains, which the views of the rollups read (migrations 0003 and 0004).
const (
	rowOtherName uint8 = 0 // past the names of the day: the domain rollup counts it as "other"
	rowNamed     uint8 = 1 // the domain rollup counts it by name
	rowNoSplit   uint8 = 2 // past SplitRollupCost: "other", and no rollup keeps its client, its networks or its rule
)

// slot is what one (node, tenant, day) has been charged: cost of log rows, count of counter rows, and the cost of the rows that kept
// their split in the rollups.
type slot struct{ log, ctr, split uint32 }

// endKey is one Endpoint's share of an account's day. The tenant is in it so that an account that leaves the maps takes its keys with it.
type endKey struct {
	slotKey
	endpoint uuid.UUID
}

type nodeCaps struct {
	tenants map[uuid.UUID]*[daySlots]slot
	// The three counts of the node's own UTC day of the hub (the intake's budget of 5.1 and the ceiling of the counter rows).
	logRows, logBytes, ctrRows uint64
	// refused is set when the day budget turned a log batch away and cleared when the day rolls: the end of node_log_budget is the new day,
	// not a small batch that happens to fit the rest of an overspent one.
	refused bool
}

// caps holds the ceilings of 5.4: for each node a table of day slots for each tenant of the maps (384 bytes each: 32 slots of three
// uint32), the day counts of the node, the Endpoints' shares of the name charge, and the arrays of the domain rollup. The tables grow
// with the tenants, which no node can make, so they have no full state, and the shares are bounded by MaxEndpointShares and
// MaxSharedShares; a slot is zeroed when its day begins, and a tenant that left the maps gives its row back.
type caps struct {
	mu  sync.Mutex
	day int64 // the UTC day of the hub the slots were last rolled for
	// split is SplitRollupCost; a lab sets a small one, so that it can send rows past it.
	split uint32
	nodes map[uuid.UUID]*nodeCaps
	// rolled holds the nodes whose refusal a day roll ended, until budgetEnded hands them to the alerter.
	rolled []uuid.UUID
	// ends is the name charge each Endpoint has added to its account's day, and own the keys of Endpoints (not the shared one) that each
	// account's (node, day) has in it: a count of ends, so caps.bin does not carry it.
	ends map[endKey]uint32
	own  map[slotKey]uint16
	doms map[domKey]*domArray
	seed uint64
	// cuts holds the marks of days with refused log rows until the state loop writes them (5.6), and swept is the hub day whose sweep of
	// old marks is done.
	cuts  map[cutKey]struct{}
	swept atomic.Int64
}

// cutKey is one mark: the account, the UTC day of the refused rows (days since the epoch) and why.
type cutKey struct {
	tenant uuid.UUID
	day    int64
	reason string
}

// The reasons of a cut, the closed words of analytics_log_cuts.reason.
const (
	cutPlan = "plan"
	cutDisk = "disk"
)

type domKey struct {
	node, tenant uuid.UUID
	day          int64
}

func newCaps(now time.Time) *caps {
	var s [8]byte
	_, _ = rand.Read(s[:])
	return &caps{day: now.Unix() / dayLen, split: SplitRollupCost, nodes: map[uuid.UUID]*nodeCaps{}, ends: map[endKey]uint32{}, own: map[slotKey]uint16{}, doms: map[domKey]*domArray{}, cuts: map[cutKey]struct{}{}, seed: binary.LittleEndian.Uint64(s[:])}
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
	// The shares go with the arrays, not with the slots (MaxEndpointShares says why). A late row of an older day starts its share again, at
	// most once for each day of the hub; the account's ceiling, which the slot holds as long as the day can be sent, bounds it still.
	for k := range c.ends {
		if k.day < day-1 {
			delete(c.ends, k)
		}
	}
	for k := range c.own {
		if k.day < day-1 {
			delete(c.own, k)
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
	for k := range c.ends {
		if _, ok := tenants[k.tenant]; !ok {
			delete(c.ends, k)
		}
	}
	for k := range c.own {
		if _, ok := tenants[k.tenant]; !ok {
			delete(c.own, k)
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
	log   map[slotKey]uint32
	ctr   map[slotKey]uint32
	split map[slotKey]uint32
	ends  map[endKey]uint32
	// own and newEnds are the keys this piece would add to ends: of Endpoints for each account's (node, day), and of any kind.
	own     map[slotKey]uint16
	newEnds int
	nodeCtr map[uuid.UUID]uint64
	names   map[domKey]map[uint64]struct{}
	// cuts are the days this piece refused log rows of an account at its ceiling.
	cuts map[cutKey]struct{}
	// day is the hub day apply made the charges on, so unapply leaves the node counts alone once a roll has restarted them.
	day int64
}

type slotKey struct {
	node, tenant uuid.UUID
	day          int64
}

func newCapsDelta() *capsDelta {
	return &capsDelta{
		log: map[slotKey]uint32{}, ctr: map[slotKey]uint32{}, split: map[slotKey]uint32{}, ends: map[endKey]uint32{},
		own: map[slotKey]uint16{}, nodeCtr: map[uuid.UUID]uint64{}, names: map[domKey]map[uint64]struct{}{},
		cuts: map[cutKey]struct{}{},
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

// logAsk is one log row as the ceilings see it: whose it is, its LogRowCost (cost), the bytes of the names dns_raw would store for it,
// and the account's LogRowsPerDay (ceiling).
type logAsk struct {
	node, tenant, endpoint uuid.UUID
	day                    int64
	ceiling, cost          uint32
	names                  int
	udp, low               bool
}

// logVerdict is what the ceilings say about a row.
type logVerdict struct {
	// before is the log cost the key held before the row, in the caps and in the piece so far.
	before uint32
	// split is set for a row that keeps its client, networks and rule in the rollups.
	split, refused bool
}

// logCharge judges one log row and charges it in the delta of the piece. The row is refused when the (node, tenant, day) key is already at
// its ceiling: the account's number (half of it for udp), and while the disk is low the smaller of a tenth of it and LowDiskLogCost. A
// row that keeps its split pays LogRowCost and charges the split count too. A later one pays for its names where they are the larger, and
// is refused when what they added is already at the share of the key it is counted in: the Endpoint's own, or the account's shared one
// (shareKey). A refusal marks the day as cut.
//
// The slot holds what the day has spent, not what is left, so a change of plan during the day acts on the next row: a higher ceiling goes
// on from there, a lower one refuses at once. The row that crosses a bound is kept and the next one is refused.
func (c *caps) logCharge(d *capsDelta, a logAsk) logVerdict {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := slotKey{a.node, a.tenant, a.day}
	spent := c.peek(a.node, a.tenant, a.day)
	v := logVerdict{before: satAdd(spent.log, d.log[k])}
	plan, limit := a.ceiling, a.ceiling
	if a.low {
		limit = min(a.ceiling/10, LowDiskLogCost) // below 20 percent free (5.4)
	}
	splitMax := c.split
	if a.udp {
		plan, limit, splitMax = plan/2, limit/2, splitMax/2
	}
	refuse := func(reason string) logVerdict {
		// A plan that keeps no log cuts nothing: the pages say so from the plan itself.
		if a.ceiling > 0 {
			d.cuts[cutKey{a.tenant, a.day, reason}] = struct{}{}
		}
		v.refused = true
		return v
	}
	if v.before >= limit {
		if v.before < plan {
			return refuse(cutDisk) // only the low-disk number refused it
		}
		return refuse(cutPlan)
	}
	cost := a.cost
	if satAdd(spent.split, d.split[k]) < splitMax {
		v.split = true
		d.split[k] = satAdd(d.split[k], cost)
	} else if names := uint32(a.names / StoredNameBytesPerCost); names > cost {
		ek, room := c.shareKey(d, k, a.endpoint)
		share := a.ceiling / EndpointNameShare
		if ek.endpoint == uuid.Nil {
			share = a.ceiling / SharedNameShare
		}
		if a.udp {
			share /= 2
		}
		if !room || satAdd(c.ends[ek], d.ends[ek]) >= share {
			return refuse(cutPlan)
		}
		if !c.holdsShare(d, ek) {
			d.newEnds++
			if ek.endpoint != uuid.Nil {
				d.own[k]++
			}
		}
		d.ends[ek] = satAdd(d.ends[ek], names-cost)
		cost = names
	}
	d.log[k] = satAdd(d.log[k], cost)
	return v
}

// holdsShare says whether a key is in the table, or will be when the piece is applied. The caller holds mu.
func (c *caps) holdsShare(d *capsDelta, k endKey) bool {
	if _, ok := c.ends[k]; ok {
		return true
	}
	_, ok := d.ends[k]
	return ok
}

// shareKey is where the name charge of a row is counted: its Endpoint's own key, or its account's shared one when the Endpoint has none
// and may not have one, because the account has its AccountEndpointShares for the (node, day) or the table is full. room is false when
// there is no place for the shared key either. The caller holds mu.
func (c *caps) shareKey(d *capsDelta, k slotKey, endpoint uuid.UUID) (ek endKey, room bool) {
	ek = endKey{k, endpoint}
	held := len(c.ends) + d.newEnds
	if c.holdsShare(d, ek) || int(c.own[k])+int(d.own[k]) < AccountEndpointShares && held < MaxEndpointShares {
		return ek, true
	}
	ek.endpoint = uuid.Nil
	return ek, c.holdsShare(d, ek) || held < MaxEndpointShares+MaxSharedShares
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
	for k, v := range d.split {
		s := c.node(k.node).slot(k.tenant, k.day)
		s.split = satAdd(s.split, v)
	}
	for k, v := range d.ends {
		// logCharge gave the key its place when it put it in the delta: there is one writer, and one piece at a time.
		held, ok := c.ends[k]
		if !ok && k.endpoint != uuid.Nil {
			c.own[k.slotKey]++
		}
		c.ends[k] = satAdd(held, v)
	}
	for n, v := range d.nodeCtr {
		c.node(n).ctrRows += v
	}
	// The marks are not taken back by unapply: a piece that is judged again refuses the same rows and marks the same days.
	for k := range d.cuts {
		if len(c.cuts) >= MaxPendingCuts {
			break
		}
		c.cuts[k] = struct{}{}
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
	for k, v := range d.split {
		if nc := c.nodes[k.node]; nc != nil && nc.tenants[k.tenant] != nil {
			sub(&nc.slot(k.tenant, k.day).split, v)
		}
	}
	for k, v := range d.ends {
		if held, ok := c.ends[k]; ok {
			sub(&held, v)
			c.ends[k] = held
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

// takeCuts removes and returns at most n waiting marks.
func (c *caps) takeCuts(n int) []cutKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []cutKey
	for k := range c.cuts {
		if len(out) == n {
			break
		}
		out = append(out, k)
		delete(c.cuts, k)
	}
	return out
}

// putCuts takes back marks whose write failed, up to the bound.
func (c *caps) putCuts(cuts []cutKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range cuts {
		if len(c.cuts) >= MaxPendingCuts {
			return
		}
		c.cuts[k] = struct{}{}
	}
}

// intakeBudget charges a log batch to the node's day (5.1): rows and sealed bytes, half of the numbers while the disk is low. It
// says whether the batch is over the budget; an over-budget batch charges nothing.
func (c *caps) intakeBudget(node uuid.UUID, now time.Time, rows int, bytes int, low bool) (ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll(now)
	nc := c.node(node)
	maxRows, maxBytes := uint64(NodeDayLogRows), uint64(NodeDayLogBytes)
	if low {
		maxRows, maxBytes = maxRows/LowDiskDayDivisor, maxBytes/LowDiskDayDivisor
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

// The caps.bin file (5.4): the day, for each node its day counts and its non-empty tenant slots, and the Endpoints' shares, so a key at
// its ceiling stays there through a restart and every day change until its day leaves, and a share through a restart for as long as roll
// keeps it. A file of the first form, which has neither the split count nor the shares, is still read, so that an upgrade in the middle
// of a day forgets nothing.
const (
	capsMagic   = "CZCAP2\n"
	capsMagicV1 = "CZCAP1\n"
)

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
				buf = binary.BigEndian.AppendUint32(buf, s.split)
			}
		}
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(c.ends)))
	for k, v := range c.ends {
		buf = append(buf, k.node[:]...)
		buf = append(buf, k.tenant[:]...)
		buf = append(buf, k.endpoint[:]...)
		buf = binary.BigEndian.AppendUint64(buf, uint64(k.day))
		buf = binary.BigEndian.AppendUint32(buf, v)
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
	if _, err := io.ReadFull(rd, magic); err != nil || string(magic) != capsMagic && string(magic) != capsMagicV1 {
		return errCaps
	}
	v1 := string(magic) == capsMagicV1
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
				s := slot{log: get32(), ctr: get32()}
				if v1 {
					// The first form spent the split budget out of the log count: what a day has logged of it stays spent.
					s.split = min(s.log, c.split)
				} else {
					s.split = get32()
				}
				slots[k] = s
			}
			nc.tenants[t] = slots
		}
		nodes[id] = nc
	}
	ends := map[endKey]uint32{}
	if !v1 {
		for i, ne := uint32(0), get32(); i < ne; i++ {
			var k endKey
			for _, id := range []*uuid.UUID{&k.node, &k.tenant, &k.endpoint} {
				if _, err := io.ReadFull(rd, id[:]); err != nil {
					return errCaps
				}
			}
			k.day = int64(get64())
			ends[k] = get32()
		}
	}
	if _, err := rd.ReadByte(); err != io.EOF {
		return errCaps
	}
	own := map[slotKey]uint16{}
	for k := range ends {
		if k.endpoint != uuid.Nil {
			own[k.slotKey]++
		}
	}
	c.mu.Lock()
	c.nodes, c.ends, c.own, c.day = nodes, ends, own, day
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
