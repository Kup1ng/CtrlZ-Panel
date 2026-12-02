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
package hubrole

import (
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
	Notify  func(node uuid.UUID, held bool, digest []byte)
	Raise   Raiser
	Resolve hubalert.Resolve
	Now     func() time.Time
	Log     *slog.Logger
	// Every replaces the 5 s of 8a.4, for tests.
	Every time.Duration
}

type state struct {
	match, mismatch int
	// held and digest are what the streams of the node were last told, and what Role answers a new stream. A nil digest means no round
	// has decided anything for the node in this process yet.
	held   bool
	digest []byte
}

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
// A node no round has read yet is told it is held, without a digest (a node that is held at start waits for the first round, which tells
// it at once when it finds otherwise).
func (c *Check) Role(node uuid.UUID) (held bool, digest []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.nodes[node]
	if s == nil || s.digest == nil {
		return true, nil
	}
	return s.held, s.digest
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
		c.apply(ctx, n, verdicts[i])
	}
	// A node that is gone or no longer active keeps no state: a node enrolled again starts its runs at zero.
	c.mu.Lock()
	for id := range c.nodes {
		if !seen[id] {
			delete(c.nodes, id)
		}
	}
	c.mu.Unlock()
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
	return hubprobe.NoResult
}

func (c *Check) apply(ctx context.Context, n store.HubRoleNode, v hubprobe.Verdict) {
	digest := wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv)
	c.mu.Lock()
	s := c.nodes[n.ID]
	if s == nil {
		s = &state{}
		c.nodes[n.ID] = s
	}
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
	hold := s.mismatch >= Runs && !n.Held
	free := s.match >= Runs && n.Held
	c.mu.Unlock()

	held := n.Held
	switch {
	case hold:
		changed, err := c.set(ctx, n, true)
		if err != nil {
			return
		}
		if changed {
			c.raise(n)
		}
		held = true
	case free:
		changed, err := c.set(ctx, n, false)
		if err != nil {
			return
		}
		if !changed {
			// The addresses moved since the read, or another writer did it: the row says what it says and the next round reads it.
			return
		}
		held = false
	}
	if !held {
		// The first look at a node after a start closes an alert an earlier process left open; later looks cost nothing.
		c.open.Good(n.ID.String())
	}
	c.tell(n, held, digest)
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

// raise opens the node_address_role alert for a hold this probe decided.
func (c *Check) raise(n store.HubRoleNode) {
	key := n.ID.String()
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

// tell remembers what the node's streams should hear and sends it when it is not what they were last told.
func (c *Check) tell(n store.HubRoleNode, held bool, digest []byte) {
	c.mu.Lock()
	s := c.nodes[n.ID]
	same := s.digest != nil && s.held == held && string(s.digest) == string(digest)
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
