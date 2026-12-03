// Package hubrole is the hub's end of the role check of SC 5.2b (D82) and p4-nodes 7.9a: it asks each address of each active node which
// role it believes it holds, holds a node whose roles are crossed, frees it when they match, and tells the node's streams.
//
// Why it exists. A node tells the free path from the identified one by the listener a packet reaches, and under 1:1 NAT the panel cannot see
// how its public addresses map to the bind addresses. Crossed rules at the provider (public DNS_IP to the private free_bind_ip and the
// reverse) pass every CHECK and would put free users where a claim identifies them and tenant devices where they get unfiltered answers.
// The probe is the only thing that sees it, so the hold stands on it: nodes.role_held is true by default and by the trigger on every
// address change, and only this package writes it false.
//
// The rule, in rounds of 8a.4 (every 5 s): a round is a mismatch round when any probed address of the node answers another role or
// address, a match round when every probed address matches, and a round with no result (a timeout, REFUSED, a truncated or malformed
// answer) is neither. Two mismatch rounds in a row hold the node and raise node_address_role; two match rounds in a row free it and end
// that alert. A round that is neither resets both runs, so an attacker who keeps every probe of a held node at no result keeps it held,
// which stops Plain DNS on that node and leaks nothing.
//
// Two rules sit beside it. A node whose dns cannot open the FREE_IP listeners yet (the host has not attached the address) answers no
// probe on FREE_IP for as long as that holds; D83 choice (2) lets its DNS_IP match end the hold when the node reports that fault, and a
// crossed mapping still counts as a mismatch. And a clear is said again whenever the node reports a new config version (Heartbeat),
// because the node throws away a clear that arrives before its config and its dns restart are done (p4-nodes 7.9a).
package hubrole

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type unit string

const unitRole unit = "hub_role"

func (u unit) Valid() bool { return u == unitRole }

// Every is the cadence of the rounds, the probe round of 8a.4.
const Every = 5 * time.Second

// Runs is how many rounds in a row decide a change of the hold.
const Runs = 2

// writeTimeout bounds one database statement of a round.
const writeTimeout = 2 * time.Second

// Store is what the role check reads and writes, on the control pool.
type Store interface {
	HubRoleNodes(ctx context.Context) ([]store.HubRoleNode, error)
	// HubRoleNodeByID reads one active node's row, for a stream that opens before any round of this process has judged the node.
	HubRoleNodeByID(ctx context.Context, id uuid.UUID) (store.HubRoleNode, bool, error)
	HubRoleSet(ctx context.Context, n store.HubRoleNode, held bool) (bool, error)
}

// Querier asks one address for its role (hubprobe.Prober).
type Querier interface {
	Role(ctx context.Context, addr netip.Addr, zone, wantRole string, wantAddr netip.Addr) hubprobe.Verdict
}

// Raiser raises an alert and calls failed when the writer's insert then fails (hubtel.Telemetry.RaiseNoted).
type Raiser func(sev string, kind store.HubAlertKind, params map[string]string, failed func()) bool

// Config is what a Check needs.
type Config struct {
	Store Store
	Probe Querier
	// Zone is the live zone, "" while none is known: with none, nothing is probed and nothing is decided.
	Zone func() string
	// Notify is told each change of what a node's streams must hear, with the node, the hold and the digest of the four addresses the
	// decision was made for. It must not block (hubctl.Server.RoleHold queues).
	Notify func(node uuid.UUID, held bool, digest []byte)
	// FreeBindFailed says whether the node reports that its dns cannot open the FREE_IP listeners (D83 choice 2). Nil means the hub has
	// no such signal, and then a FREE_IP probe without a result keeps the node held, which is the safe side.
	FreeBindFailed func(node uuid.UUID) bool
	Raise          Raiser
	Resolve        hubalert.Resolve
	Now            func() time.Time
	Log            *slog.Logger
	// Every replaces the 5 s of 8a.4, for tests.
	Every time.Duration
}

type state struct {
	match, mismatch int
	// runsFor is the digest of the four addresses the two runs were counted for. A run counted for other addresses says nothing about
	// these ones, so a change of the digest (an address edit, which also sets the hold back through the trigger) starts both at zero.
	runsFor []byte
	// held and digest are what the streams of the node were last told, and what Role answers a new stream. A nil digest means no round
	// has decided anything for the node in this process yet.
	held   bool
	digest []byte
	// heldLocal is a hold the check decided but could not write: the node is told held and stays so until two matching rounds end it,
	// whatever the row says (a failing control pool must not turn a crossed node back into a free one).
	heldLocal bool
	// cfgVer is the node_config_version of the latest Heartbeat. A change of it, and the first Heartbeat of a stream, start both runs
	// afresh: the verdict is said again for the config the node now runs (p4-nodes 7.9a).
	cfgVer uint64
	// gen counts the resets a Heartbeat made. A round reads it before it probes and apply drops a verdict whose generation moved: that
	// probe ran against the listeners of the config the node has just left, and must not count as one of the two fresh rounds (A-r2-1).
	gen uint64
	// sent is the digest of the four addresses of each NodeConfig the hub sent the node, by version (the last sentKeep of them). The clear
	// is said again only while the version the node reports has the digest the verdict was decided for (A-r2-2).
	sent map[uint64][]byte
}

// sentKeep bounds how many sent configs a node's state remembers: the node reports the latest one it applied, and the hub sends a new
// version only when the content changes, so a handful is more than a node can lag behind.
const sentKeep = 8

// Check runs the rounds and keeps what each node's streams were told.
type Check struct {
	cfg  Config
	open *hubalert.Open

	mu    sync.Mutex
	nodes map[uuid.UUID]*state
}

// New returns a Check.
func New(cfg Config) *Check {
	if cfg.Now == nil {
		cfg.Now = appclock.Now
	}
	if cfg.Every <= 0 {
		cfg.Every = Every
	}
	return &Check{cfg: cfg, open: hubalert.NewOpen(store.HubAlertNodeAddressRole, cfg.Resolve, cfg.Now), nodes: make(map[uuid.UUID]*state)}
}

// Run does a round every Every until ctx ends.
func (c *Check) Run(ctx context.Context) {
	t := time.NewTicker(c.cfg.Every)
	defer t.Stop()
	for {
		c.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Role is what a new stream of the node is told before its first ServerTime: the hold and, for a clear, the digest it was decided for.
// A node no round of this process has judged yet is answered from its row, which is what the last process decided: otherwise every hub
// restart would refuse Plain DNS on every node until the first round, and for as long as a zone or nodes read keeps failing. A row that
// cannot be read, or a node that is not active, is told held without a digest, which is the safe answer.
func (c *Check) Role(ctx context.Context, node uuid.UUID) (held bool, digest []byte) {
	c.mu.Lock()
	if s := c.nodes[node]; s != nil && s.digest != nil {
		held, digest = s.held, s.digest
		c.mu.Unlock()
		return held, digest
	}
	c.mu.Unlock()
	rctx, cancel := context.WithTimeout(ctx, writeTimeout)
	n, ok, err := c.cfg.Store.HubRoleNodeByID(rctx, node)
	cancel()
	if err != nil || !ok {
		return true, nil
	}
	return n.Held, wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv)
}

// Heartbeat is told each Heartbeat's node_config_version. The node reports the version dns runs on, so a change of it (or the first
// Heartbeat of a stream) is the signal that new bind addresses are live: the runs start at zero, and the clear that follows two fresh
// matching rounds is sent again, even when role_held did not change, because the node threw away the earlier one.
func (c *Check) Heartbeat(node uuid.UUID, version uint64, first bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.nodes[node]
	if s == nil {
		s = &state{}
		c.nodes[node] = s
	}
	if first || s.cfgVer != version {
		s.cfgVer = version
		s.match, s.mismatch = 0, 0
		s.gen++
	}
}

// ConfigSent is told, before a NodeConfig is queued to a node's stream, the version it carries and the digest of its four addresses
// (wire.RoleAddrsDigest). It is called before the queueing so that the Heartbeat reporting that version can never arrive first.
func (c *Check) ConfigSent(node uuid.UUID, version uint64, digest []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.nodes[node]
	if s == nil {
		s = &state{}
		c.nodes[node] = s
	}
	if s.sent == nil {
		s.sent = make(map[uint64][]byte, sentKeep)
	}
	s.sent[version] = digest
	for len(s.sent) > sentKeep {
		oldest, first := uint64(0), true
		for v := range s.sent {
			if first || v < oldest {
				oldest, first = v, false
			}
		}
		delete(s.sent, oldest)
	}
}

// Round probes every active node once, in parallel, and applies what it finds.
func (c *Check) Round(ctx context.Context) {
	zone := c.cfg.Zone()
	if zone == "" {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, writeTimeout)
	nodes, err := c.cfg.Store.HubRoleNodes(rctx)
	cancel()
	if err != nil {
		if c.cfg.Log != nil {
			c.cfg.Log.Warn("role check: the nodes could not be read")
		}
		return
	}
	verdicts := make([]hubprobe.Verdict, len(nodes))
	gens := make([]uint64, len(nodes))
	c.mu.Lock()
	for i, n := range nodes {
		if s := c.nodes[n.ID]; s != nil {
			gens[i] = s.gen
		}
	}
	c.mu.Unlock()
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		safego.Go(c.cfg.Log, unitRole, func() {
			defer wg.Done()
			verdicts[i] = c.judge(ctx, n, zone)
		})
	}
	wg.Wait()
	seen := make(map[uuid.UUID]bool, len(nodes))
	for i, n := range nodes {
		seen[n.ID] = true
		c.apply(ctx, n, verdicts[i], gens[i])
	}
	// A node that is gone or no longer active keeps no state: a node enrolled again starts its runs at zero. Its alert ends with it,
	// because nothing else would: the alert names a node that no longer exists.
	var gone []uuid.UUID
	c.mu.Lock()
	for id := range c.nodes {
		if !seen[id] {
			delete(c.nodes, id)
			gone = append(gone, id)
		}
	}
	c.mu.Unlock()
	for _, id := range gone {
		c.open.Good(id.String())
	}
}

// judge asks every address of the node and reduces the answers to one verdict for the round: a mismatch on any address is a mismatch,
// every probed address matching is a match, and anything else is no result.
func (c *Check) judge(ctx context.Context, n store.HubRoleNode, zone string) hubprobe.Verdict {
	type ask struct {
		addr netip.Addr
		role string
	}
	asks := []ask{{n.DNSAdv, "dns"}}
	if n.FreeAdv.IsValid() {
		asks = append(asks, ask{n.FreeAdv, "free"})
	}
	verdicts := make([]hubprobe.Verdict, len(asks))
	var wg sync.WaitGroup
	for i, a := range asks {
		if !a.addr.IsValid() {
			continue
		}
		wg.Add(1)
		safego.Go(c.cfg.Log, unitRole, func() {
			defer wg.Done()
			verdicts[i] = c.cfg.Probe.Role(ctx, a.addr, zone, a.role, a.addr)
		})
	}
	wg.Wait()
	all := true
	for i, v := range verdicts {
		if v == hubprobe.Mismatch {
			return hubprobe.Mismatch
		}
		if v != hubprobe.Match || !asks[i].addr.IsValid() {
			all = false
		}
	}
	if all {
		return hubprobe.Match
	}
	// D83 choice (2): a node whose dns cannot open the FREE_IP listeners has no second role to cross, so DNS_IP matching and FREE_IP saying
	// nothing is a match when the node reports that fault. A FREE_IP that answered another role returned above as a mismatch.
	// The fault counts only when the Heartbeat that carries it reports a config the hub sent with these very addresses (the gate the clear
	// uses too): while the node still runs the config from before an edit, its fault is about the old FREE_IP, and the new one is silent
	// only because the node has not applied it yet.
	if len(verdicts) == 2 && verdicts[0] == hubprobe.Match && verdicts[1] == hubprobe.NoResult && c.cfg.FreeBindFailed != nil &&
		c.runsAddrs(n) && c.cfg.FreeBindFailed(n.ID) {
		return hubprobe.Match
	}
	return hubprobe.NoResult
}

// runsAddrs says whether the config version the node's latest Heartbeat reports is one the hub sent with the node's current four addresses.
func (c *Check) runsAddrs(n store.HubRoleNode) bool {
	digest := wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv)
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.nodes[n.ID]
	return s != nil && s.cfgVer != 0 && bytes.Equal(s.sent[s.cfgVer], digest)
}

// apply counts the round's verdict v, which was probed while the node's generation was gen. A Heartbeat that reset the runs since then
// makes v a probe of the old listeners, and it counts for nothing.
func (c *Check) apply(ctx context.Context, n store.HubRoleNode, v hubprobe.Verdict, gen uint64) {
	digest := wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv)
	c.mu.Lock()
	s := c.nodes[n.ID]
	if s == nil {
		s = &state{}
		c.nodes[n.ID] = s
	}
	if string(s.runsFor) != string(digest) {
		s.match, s.mismatch = 0, 0
		s.runsFor = digest
	}
	if s.gen == gen {
		switch v {
		case hubprobe.Mismatch:
			s.mismatch++
			s.match = 0
		case hubprobe.Match:
			s.match++
			s.mismatch = 0
		default:
			s.match, s.mismatch = 0, 0
		}
	}
	crossed := s.mismatch >= Runs
	hold := crossed && !n.Held
	free := s.match >= Runs && (n.Held || s.heldLocal)
	// A node that is clear and matches is told again each round (7.9a): the node answers "already clear" and still judges the clear against
	// its applied config and its restart debt, so this covers a clear it threw away or could not store.
	// It is said only for a config the node reports and the hub sent: the node's own gate would discard a clear for any other, but the
	// hub does not lean on that one gate alone (7.9a).
	again := s.match >= Runs && !n.Held && !s.heldLocal && s.cfgVer != 0 && bytes.Equal(s.sent[s.cfgVer], digest)
	c.mu.Unlock()

	held := n.Held
	switch {
	case hold:
		changed, err := c.set(ctx, n, true)
		if err != nil {
			// A hold needs no database row to be right: the node is told at once and keeps it on disk, and the check keeps it until two
			// matching rounds end it. Only the alert and the runs wait for the write, which the next round tries again.
			c.mu.Lock()
			s.heldLocal = true
			c.mu.Unlock()
			break
		}
		if changed {
			c.raise(n)
			c.resetRuns(n.ID)
		}
		held = true
	case free:
		if n.Held {
			changed, err := c.set(ctx, n, false)
			if err != nil {
				return
			}
			if !changed {
				// The addresses moved since the read, or another writer did it: the row says what it says and the next round reads it.
				return
			}
		}
		// A freed node must earn its next hold, and its next clear, with two rounds of its own.
		c.mu.Lock()
		s.heldLocal = false
		c.mu.Unlock()
		c.resetRuns(n.ID)
		held = false
	case crossed && n.Held:
		// A node that is held already (a new node, or one whose address was just edited: role_held starts true and the trigger sets it on
		// every address change) changes nothing here, yet the crossed mapping is what the alert tells the operator to fix.
		c.raise(n)
	}
	c.mu.Lock()
	if s.heldLocal {
		held = true
		if n.Held {
			// The row caught up with the hold.
			s.heldLocal = false
		}
	}
	c.mu.Unlock()
	if !held {
		// The first look at a node after a start closes an alert an earlier process left open; later looks cost nothing.
		c.open.Good(n.ID.String())
	}
	c.tell(n, held, digest, again && !held)
}

// resetRuns starts both runs of the node at zero, after a hold or a clear was applied.
func (c *Check) resetRuns(id uuid.UUID) {
	c.mu.Lock()
	if s := c.nodes[id]; s != nil {
		s.match, s.mismatch = 0, 0
	}
	c.mu.Unlock()
}

// set writes the hold for the addresses of n under the statement's own timeout and says whether it changed the row.
func (c *Check) set(ctx context.Context, n store.HubRoleNode, held bool) (bool, error) {
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	changed, err := c.cfg.Store.HubRoleSet(wctx, n, held)
	if err != nil && c.cfg.Log != nil {
		c.cfg.Log.Warn("role check: the hold could not be written")
	}
	return changed, err
}

// raise opens the node_address_role alert of a node whose roles are crossed, once while it stays open. A failed raise leaves the key
// closed, so the next round that still sees the crossing tries again.
func (c *Check) raise(n store.HubRoleNode) {
	key := n.ID.String()
	if c.open.Raised(key) {
		return
	}
	c.open.Bad(key)
	params := map[string]string{"key": key, "node_id": key, "dns_advertised_ip": addrText(n.DNSAdv), "free_advertised_ip": addrText(n.FreeAdv)}
	if c.cfg.Raise == nil {
		return
	}
	if !c.cfg.Raise("critical", store.HubAlertNodeAddressRole, params, func() { c.open.Good(key) }) {
		c.open.Good(key)
	}
}

func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.Unmap().String()
}

// tell remembers what the node's streams should hear and sends it when it is not what they were last told, or when again says the node
// must hear a clear once more.
func (c *Check) tell(n store.HubRoleNode, held bool, digest []byte, again bool) {
	c.mu.Lock()
	s := c.nodes[n.ID]
	same := s.digest != nil && s.held == held && string(s.digest) == string(digest) && !again
	s.held, s.digest = held, digest
	c.mu.Unlock()
	if same || c.cfg.Notify == nil {
		return
	}
	c.cfg.Notify(n.ID, held, digest)
}

// Held lists the nodes this check currently holds, sorted, for the tests and the log.
func (c *Check) Held() []uuid.UUID {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []uuid.UUID
	for id, s := range c.nodes {
		if s.digest != nil && s.held {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}
