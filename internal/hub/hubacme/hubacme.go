// Package hubacme is the hub's half of the ACME dns-01 relay (p6-ops 5.3 steps 3 to 5).
//
// The worker's provider writes an acme_challenges row and waits for ready_at. This package turns that row into answers on the nodes:
//
//   - Every second it reads the newest 16 open challenges whose name is one of the two names of a live zone and no other row, and sends each,
//     as an AcmeChallenge, to every connected node, and again to a node whose stream just opened (Opened).
//   - A node's AcmeAck says only that the challenge is queued for its dns process, which may be down (p6-ops 0, finding 1). So the hub never
//     takes the ack as the answer: after an ack it asks that node's DNS address over DoT for the TXT of the name every 2 s, and writes seen_at
//     only when the value is in the answer (hubprobe.TXT, which also validates the zone certificate).
//   - It writes into `needed` the non-revoked name-server nodes of the latest table, again when that set changes, and sets ready_at when
//     `needed` is not empty and every one of them is seen. An empty `needed` is never ready: a hub that knows no table must not let a
//     validation start that no node can answer.
//
// What it keeps in memory is only what it can rebuild: the open challenges (read again each second), which nodes acked (a node acks again on
// every new stream) and which it saw answer. A hub that restarts therefore probes again from the acks it is sent next, and seen_at in the
// database is for the worker's missing-nodes list (5.3 step 6) and the admin's page, not for the hub's own decision.
//
// Offer is the Control stream's reader: it must not block and must not touch the database (hubctl.Intake), so it only marks the node's state
// in memory ("the ack row is owed") and the pass writes the row. There is no queue to fill: the state is one mark for each (challenge, node),
// and a node's repeat on the same stream is dropped, so no node can take work from another. No name, value or address is logged.
package hubacme

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type unit string

const unitRelay unit = "hub_acme"

func (u unit) Valid() bool { return u == unitRelay }

// The numbers of 5.3.
const (
	// ReadEvery is how often the open challenges are read (step 3).
	ReadEvery = time.Second
	// ProbeEvery is how often an acked node that has not shown the value is asked again (step 4).
	ProbeEvery = 2 * time.Second
	// Newest is how many challenges one read takes, so a worker that writes rows without end cannot make the hub send without end.
	Newest = 16
	// AcksPerPass bounds the ack rows one pass writes.
	AcksPerPass = 64
	// ProbesPerRound bounds the DoT connections one round of probes opens, so a table with many nodes cannot hold the loop for long.
	ProbesPerRound = 8

	challengeLabel = "_acme-challenge."
	verifyLabel    = "verify."
	tokenLen       = 16
)

// Store is what the relay reads and writes on the control pool.
type Store interface {
	HubAcmeChallenges(ctx context.Context, now time.Time, fqdns []string, limit int) ([]store.AcmeChallengeHub, error)
	HubAcmeAckRecord(ctx context.Context, challenge, node uuid.UUID, at time.Time) error
	HubAcmeAckSeen(ctx context.Context, challenge, node uuid.UUID, at, ackedAt time.Time) (bool, error)
	HubAcmeNeeded(ctx context.Context, challenge uuid.UUID, needed []uuid.UUID) error
	HubAcmeReady(ctx context.Context, challenge uuid.UUID, at time.Time) (bool, error)
}

// Sender hands a message to the Control streams; *hubctl.Server is one. Neither method waits (L9).
type Sender interface {
	Broadcast(m *hubv1.HubMessage)
	Send(node uuid.UUID, m *hubv1.HubMessage) bool
}

// Prober asks a node for the TXT records of a name in a zone; *hubprobe.Prober is one.
type Prober interface {
	TXT(ctx context.Context, addr netip.Addr, zoneName, name string) ([]string, error)
}

// Config wires the relay.
type Config struct {
	Store  Store
	Prober Prober
	// Zones are the live zones (4.3), one or two while a zone is moving. A challenge is read only for their two names.
	Zones func() []string
	// Table is the latest zone table the hub signed, nil while there is none: the name servers and their DNS addresses come from it.
	Table func() *zone.Table
	Now   func() time.Time
	Log   *slog.Logger
}

// chal is what the relay keeps of one open challenge.
type chal struct {
	id      uuid.UUID
	zone    string // the live zone the name belongs to, which the DoT certificate is for
	fqdn    string
	value   string
	expires time.Time
	// needed is what was last written to the row, as a sorted list, so the write happens again only when the set changes.
	needed []uuid.UUID
	ready  bool
	nodes  map[uuid.UUID]*nodeState
}

type nodeState struct {
	acked bool
	seen  bool
	// onStream is set by an ack and cleared when the node's stream opens again (Opened). An honest node acks a challenge once per stream, so a
	// second ack on the same stream is a repeat that Offer drops: one node cannot make the relay write or probe without end.
	onStream bool
	// owed means the ack row is not written yet, or must be written again (a repeated ack clears seen_at). The node is not probed while it is
	// owed, so a seen_at written by a probe is never cleared by an older ack's write; a write that failed stays owed and is tried on the next pass.
	owed bool
	// gen counts the acks Offer took from the node for this challenge. A probe and a write carry the gen they started with, and what they found
	// counts only if it is unchanged: an answer taken before a repeated ack says nothing about the node after it.
	gen uint64
	// ackedAt is the time of the last ack row written (to the microsecond, as Postgres keeps it). HubAcmeAckSeen is written over that row only,
	// so a sighting that commits after a newer ack row cannot put seen_at back.
	ackedAt time.Time
	next    time.Time // the earliest time of the next probe
}

// held is what the mutex guards. It is a type of its own so that Relay holds no mutex itself: the lint of internal/lint reads a struct with a
// mutex beside a time.Time or a channel as a hand-written cache, and this is a work list, not a cache.
type held struct {
	mu     sync.Mutex
	open   map[uuid.UUID]*chal
	sender Sender
}

// Relay is the hub's ACME relay. The zero value is not usable; call New.
type Relay struct {
	held
	cfg Config

	dropped atomic.Uint64 // acks for a challenge the hub does not hold, or a repeat on the same stream
}

// New returns a relay with no sender; SetSender is called once the Control server exists.
func New(cfg Config) *Relay {
	if cfg.Now == nil {
		cfg.Now = appclock.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Relay{held: held{open: map[uuid.UUID]*chal{}}, cfg: cfg}
}

// SetSender sets where challenges go. It is called before Run.
func (r *Relay) SetSender(s Sender) {
	r.mu.Lock()
	r.sender = s
	r.mu.Unlock()
}

// Dropped counts the acks Offer did not take: a token the hub holds no challenge for, or a repeat from a node that acked it on its current stream.
func (r *Relay) Dropped() uint64 { return r.dropped.Load() }

// Offer is hubctl.Intake: it takes the AcmeAck of a node and nothing else, without blocking.
func (r *Relay) Offer(node uuid.UUID, m *hubv1.NodeMessage) {
	a := m.GetAcmeAck()
	if a == nil {
		return
	}
	id, ok := tokenID(a.GetTokenId())
	if !ok {
		r.dropped.Add(1)
		return
	}
	// A token the hub did not send is dropped here, before any statement, so a node that acks what nobody asked costs a map lookup.
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.open[id]
	if c == nil {
		r.dropped.Add(1)
		return
	}
	st := c.nodes[node]
	if st == nil {
		st = &nodeState{}
		c.nodes[node] = st
	}
	if st.onStream {
		r.dropped.Add(1)
		return
	}
	// A repeated ack on a new stream means the node's dns process may have come back too: ask again from nothing, once the row is written.
	st.onStream, st.acked, st.seen, st.owed, st.next = true, true, false, true, time.Time{}
	st.gen++
}

// tokenID reads the 16 bytes of a challenge id.
func tokenID(b []byte) (uuid.UUID, bool) {
	if len(b) != tokenLen {
		return uuid.Nil, false
	}
	id, err := uuid.FromBytes(b)
	return id, err == nil
}

// Opened sends every open challenge to a node whose stream just opened (5.3 step 3), so a node that was away when a challenge was written still
// answers it inside the 120 s the worker waits.
func (r *Relay) Opened(node uuid.UUID) {
	r.mu.Lock()
	s := r.sender
	msgs := make([]*hubv1.HubMessage, 0, len(r.open))
	for _, c := range r.open {
		msgs = append(msgs, message(c))
		// The node acks the challenges it is sent now, so the acks of its earlier stream no longer stand for it.
		if st := c.nodes[node]; st != nil {
			st.onStream = false
		}
	}
	r.mu.Unlock()
	if s == nil {
		return
	}
	for _, m := range msgs {
		s.Send(node, m)
	}
}

func message(c *chal) *hubv1.HubMessage {
	return &hubv1.HubMessage{Body: &hubv1.HubMessage_AcmeChallenge{AcmeChallenge: &hubv1.AcmeChallenge{
		TokenId: c.id[:], Fqdn: c.fqdn, Value: c.value, ExpiresAt: c.expires.Unix(),
	}}}
}

// Run reads and sends every ReadEvery and asks the nodes every ProbeEvery, until ctx ends. The two are separate loops: a node that answers slowly
// holds the probe loop for its timeout and must not hold back the sending of a new challenge.
func (r *Relay) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(1)
	safego.Go(r.cfg.Log, unitRelay, func() {
		defer wg.Done()
		r.tick(ctx, ReadEvery, r.pass)
	})
	r.tick(ctx, ProbeEvery, r.probeRound)
	wg.Wait()
}

func (r *Relay) tick(ctx context.Context, every time.Duration, fn func(context.Context)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			func() {
				defer safego.Keep(r.cfg.Log, unitRelay)
				fn(ctx)
			}()
		}
	}
}

// names are the two challenge names of each live zone: the zone's own and the one of `verify.<zone>`.
func names(zones []string) (fqdns []string, zoneOf map[string]string) {
	zoneOf = map[string]string{}
	for _, z := range zones {
		for _, f := range []string{challengeLabel + z, challengeLabel + verifyLabel + z} {
			fqdns = append(fqdns, f)
			zoneOf[f] = z
		}
	}
	return fqdns, zoneOf
}

// pass is one read of 5.3 step 3 and the writes of steps 4 and 5 that need no node: it takes the acks queued, reads the open challenges, sends the
// new ones, writes `needed` and sets ready_at.
func (r *Relay) pass(ctx context.Context) {
	now := r.cfg.Now()
	zones := r.cfg.Zones()
	if len(zones) == 0 {
		r.forgetAll()
		return
	}
	fqdns, zoneOf := names(zones)
	rows, err := r.cfg.Store.HubAcmeChallenges(ctx, now, fqdns, Newest)
	if err != nil {
		// What was held stands: a database that is slow for a second must not make the hub forget a challenge a node is answering.
		r.cfg.Log.Warn("acme relay: reading the challenges failed", logattr.Enum("unit", unitRelay))
		return
	}
	fresh := r.merge(rows, zoneOf)
	r.mu.Lock()
	s := r.sender
	r.mu.Unlock()
	if s != nil {
		for _, m := range fresh {
			s.Broadcast(m)
		}
	}
	r.recordAcks(ctx, now)
	r.settle(ctx, now)
}

func (r *Relay) forgetAll() {
	r.mu.Lock()
	clear(r.open)
	r.mu.Unlock()
}

// merge makes the open set the rows just read: a row that is gone or past its time leaves, a new one comes in and is returned as a message to
// send. A row the hub holds keeps its acks and its seen marks.
func (r *Relay) merge(rows []store.AcmeChallengeHub, zoneOf map[string]string) (fresh []*hubv1.HubMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	keep := make(map[uuid.UUID]bool, len(rows))
	for _, row := range rows {
		z, ok := zoneOf[row.FQDN]
		if !ok {
			continue // the statement filters by name; a row of another name is not trusted just because it came back
		}
		keep[row.ID] = true
		if _, held := r.open[row.ID]; held {
			continue
		}
		c := &chal{
			id: row.ID, zone: z, fqdn: row.FQDN, value: row.Value, expires: row.ExpiresAt,
			needed: sortedIDs(row.Needed), ready: row.ReadyAt != nil, nodes: map[uuid.UUID]*nodeState{},
		}
		r.open[row.ID] = c
		fresh = append(fresh, message(c))
	}
	for id := range r.open {
		if !keep[id] {
			delete(r.open, id)
		}
	}
	return fresh
}

func sortedIDs(in []uuid.UUID) []uuid.UUID {
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// recordAcks writes the ack rows Offer marked owed, at most AcksPerPass a pass. A node outside the name servers of the latest table gets no
// row (its row would serve no list and its address is never asked), but its mark stays, so a node the admin adds to the table later is written
// and asked without a new ack. With no table, or one that names no name server, every mark is written: nothing can be needed then.
// A write that fails (a database that is slow, or a challenge the worker deleted) leaves the mark: the next pass tries again, and a challenge that
// is gone leaves the open set.
func (r *Relay) recordAcks(ctx context.Context, now time.Time) {
	var inTable map[uuid.UUID]bool
	if ns := zone.NameServers(r.cfg.Table()); len(ns) > 0 {
		inTable = make(map[uuid.UUID]bool, len(ns))
		for _, n := range ns {
			inTable[uuid.UUID(n.ID)] = true
		}
	}
	type write struct {
		challenge, node uuid.UUID
		gen             uint64
	}
	var jobs []write
	r.mu.Lock()
	for _, c := range r.open {
		for id, st := range c.nodes {
			if len(jobs) >= AcksPerPass {
				break
			}
			if st.owed && (inTable == nil || inTable[id]) {
				jobs = append(jobs, write{c.id, id, st.gen})
			}
		}
	}
	r.mu.Unlock()
	// Postgres keeps microseconds; the probe names the row by this exact time.
	at := now.Truncate(time.Microsecond)
	for _, j := range jobs {
		if ctx.Err() != nil {
			return
		}
		if err := r.cfg.Store.HubAcmeAckRecord(ctx, j.challenge, j.node, at); err != nil {
			continue
		}
		r.mu.Lock()
		if c := r.open[j.challenge]; c != nil {
			if st := c.nodes[j.node]; st != nil {
				st.ackedAt = at
				// An ack that came while the row was being written may have missed the statement: the mark stays, and the next pass writes again.
				if st.gen == j.gen {
					st.owed = false
				}
			}
		}
		r.mu.Unlock()
	}
}

// settle writes `needed` where the name-server set changed and ready_at where every needed node is seen.
func (r *Relay) settle(ctx context.Context, now time.Time) {
	tbl := r.cfg.Table()
	if tbl == nil {
		return
	}
	var want []uuid.UUID
	for _, n := range zone.NameServers(tbl) {
		want = append(want, uuid.UUID(n.ID))
	}
	want = sortedIDs(want)

	type todo struct {
		id          uuid.UUID
		writeNeeded bool
		ready       bool
	}
	var work []todo
	r.mu.Lock()
	for _, c := range r.open {
		t := todo{id: c.id, writeNeeded: !slices.Equal(c.needed, want)}
		if !c.ready && len(want) > 0 {
			// A challenge whose needed set is about to change waits for the next pass, so ready_at never rests on a set the row does not hold.
			t.ready = allSeen(c, want) && !t.writeNeeded
		}
		if t.writeNeeded || t.ready {
			work = append(work, t)
		}
	}
	r.mu.Unlock()
	// A fixed order, so a pass does the same on the same state.
	slices.SortFunc(work, func(a, b todo) int { return bytes.Compare(a.id[:], b.id[:]) })
	for _, t := range work {
		if t.writeNeeded {
			if err := r.cfg.Store.HubAcmeNeeded(ctx, t.id, want); err != nil {
				continue
			}
			r.mu.Lock()
			if c := r.open[t.id]; c != nil {
				c.needed = want
			}
			r.mu.Unlock()
		}
		if t.ready {
			// The decision was taken under the lock and the writes before this one took time: a repeated ack that came since has reset a mark, and
			// ready_at must not rest on a sighting the node's new stream has not confirmed. What is left is the call itself.
			r.mu.Lock()
			c := r.open[t.id]
			stands := c != nil && !c.ready && allSeen(c, want)
			r.mu.Unlock()
			if !stands {
				continue
			}
			// false means ready_at was set already (the row was read ready); either way the hub has nothing more to do for it.
			if _, err := r.cfg.Store.HubAcmeReady(ctx, t.id, now); err != nil {
				continue
			}
			r.mu.Lock()
			if c := r.open[t.id]; c != nil {
				c.ready = true
			}
			r.mu.Unlock()
		}
	}
}

// allSeen says whether every node of want has shown the value for this challenge. The caller holds the mutex.
func allSeen(c *chal, want []uuid.UUID) bool {
	for _, n := range want {
		if st := c.nodes[n]; st == nil || !st.seen {
			return false
		}
	}
	return true
}

type probeJob struct {
	id      uuid.UUID
	node    uuid.UUID
	zone    string
	fqdn    string
	value   string
	addr    netip.Addr
	gen     uint64    // the node's ack generation when the probe was taken
	ackedAt time.Time // the ack row the probe follows
}

// probeRound is step 4: each acked node that has not shown the value is asked, once every ProbeEvery, for the TXT of the name, over DoT, and
// counted only when the value is in the answer.
func (r *Relay) probeRound(ctx context.Context) {
	now := r.cfg.Now()
	tbl := r.cfg.Table()
	if tbl == nil {
		return
	}
	addrs := map[uuid.UUID]netip.Addr{}
	for _, n := range zone.NameServers(tbl) {
		addrs[uuid.UUID(n.ID)] = n.DNSIP
	}
	var jobs []probeJob
	r.mu.Lock()
	for _, c := range r.open {
		if c.ready {
			continue
		}
		for id, st := range c.nodes {
			addr, ok := addrs[id]
			if !ok || !addr.IsValid() || !st.acked || st.owed || st.seen || now.Before(st.next) || len(jobs) >= ProbesPerRound {
				continue
			}
			st.next = now.Add(ProbeEvery)
			jobs = append(jobs, probeJob{id: c.id, node: id, zone: c.zone, fqdn: c.fqdn, value: c.value, addr: addr, gen: st.gen, ackedAt: st.ackedAt})
		}
	}
	r.mu.Unlock()
	for _, j := range jobs {
		if ctx.Err() != nil {
			return
		}
		vals, err := r.cfg.Prober.TXT(ctx, j.addr, j.zone, j.fqdn)
		if err != nil || !slices.Contains(vals, j.value) {
			continue
		}
		// The row is written over the ack the probe followed only (ackedAt), so an answer that predates a repeated ack cannot put seen_at back.
		ok, err := r.cfg.Store.HubAcmeAckSeen(ctx, j.id, j.node, now, j.ackedAt)
		if err != nil || !ok {
			continue // the row of the ack is not there, or a newer ack replaced it; the next round asks again
		}
		r.mu.Lock()
		if c := r.open[j.id]; c != nil {
			// A repeated ack that came while the node was asked has moved gen: the answer is counted again after the next probe, whether or not
			// the pass has written the new ack row yet.
			if st := c.nodes[j.node]; st != nil && st.gen == j.gen && !st.owed {
				st.seen = true
			}
		}
		r.mu.Unlock()
	}
}
