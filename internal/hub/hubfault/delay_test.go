package hubfault_test

import (
	"bytes"
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/profiles"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The delays the requirement allows (D31, row T-081), written out here and not read from the code: a limit computed from the
// value under test moves with it. A change waits for the tick of the compiler that sees its mark, then for the merge window, and
// for the tick that ends it; the hub reads the log on its poll and names the head on the tick of the node's stream.
const (
	delayTick     = 500 * time.Millisecond // compiler.Config.Interval
	delayDebounce = 2 * time.Second        // compiler.Config.Debounce: quiet for this long ends the window
	delayCap      = 10 * time.Second       // compiler.Config.Cap: and no window is longer than this
	delayPoll     = 500 * time.Millisecond // hubctl.LogEvery
	delayHead     = 200 * time.Millisecond // hubctl.HeadEvery
	delayWork     = time.Second            // the compile, the commit and the transfer of a small change on a shared runner

	delayPath = delayTick + delayTick + delayPoll + delayHead + delayWork
	// idleLimit holds a change that nothing else follows; capLimit one that others keep following.
	idleLimit = delayDebounce + delayPath
	capLimit  = delayCap + delayPath
	// passLimit is the longest one write pass of the sustained case may take. A change committed while a pass runs waits for the
	// next window, so a pass is part of the delay twice.
	passLimit = 5 * time.Second
	// early is how much sooner than the debounce a change may seem to arrive: the commit is timed when the writer hears of it.
	delayEarly = 200 * time.Millisecond
)

// TestDelayFromAUsersChangeToTheEntryANodeReceives measures, on a real database, the time from the commit of a change to the
// entry a node receives: the writes go through internal/profiles as the routes do, the compiler runs its own loop, and the node
// reads from the hub over its Control stream and FetchEntries (row T-081, p4-nodes 11.6).
//
// With CTRLZ_SCALE=1 it runs at full size, for about six minutes, and its limits on the delay are judged; scripts/delay-scale.sh
// is that run and reads the lines it logs. Without it the cases are small, and it judges what does not depend on the speed of the
// machine: every change arrives, none sooner than the debounce, a window ends while changes keep coming, a move is one batch and
// a node never holds half of it. It does not skip, because a shard fails on a skip nobody listed.
//
// A shared runner that stalls must not fail it by itself: a meter beside the cases records how late a sleep wakes and how long a
// SELECT 1 takes, and the limits on the delay, the upper ones and the lower one of the debounce, are widened by twice the worst
// stall seen during their own case. The counts of entries are not widened: the cap case writes for long enough after the first
// capped entry that a stall does not push it past the last write. A change that never arrives fails whatever the meter says.
//
// Mutations it catches: the merge window with no cap (the cap case receives nothing while it writes); no debounce (a change
// arrives at once); a change of membership looked at only when a mark waits (it never arrives); a move in two transactions (two
// batch ids); a profile of a tenant compiled with rules of another; at full size, a window of the debounce or the cap made
// longer than the requirement by more than about a second, which is the slack of the limits (delayWork). The compiler's
// in-memory test of its window (TestDebounceAndCap) holds the two timers more closely.
func TestDelayFromAUsersChangeToTheEntryANodeReceives(t *testing.T) {
	// The hub's two waits are exported; the compiler's three are not, and the measured cases hold them.
	if hubctl.LogEvery > delayPoll || hubctl.HeadEvery > delayHead {
		t.Errorf("the hub reads the log every %s and names the head every %s; the limits here allow for %s and %s", hubctl.LogEvery, hubctl.HeadEvery, delayPoll, delayHead)
	}
	full := os.Getenv("CTRLZ_SCALE") == "1"
	pick := func(atFull, small int) int {
		if full {
			return atFull
		}
		return small
	}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Minute)
	defer cancel()

	f := newFleet(t, true)
	h := &delayHarness{t: t, ctx: ctx, f: f, full: full}

	// The tenants: one whose changes come one at a time, one that changes one profile all the time, one that moves rules
	// between two profiles, and the many of the sustained load.
	seed := &delaySeed{}
	idle := seed.tenant(1)[0]
	capped := seed.tenant(1)[0]
	moving := seed.tenant(2)
	var byTenant [][]*delayProfile
	for range pick(100, 2) {
		byTenant = append(byTenant, seed.tenant(pick(10, 2)))
	}
	// Taken one profile of each tenant in turn, so that changes in order spread over the tenants.
	var load []*delayProfile
	for j := range byTenant[0] {
		for i := range byTenant {
			load = append(load, byTenant[i][j])
		}
	}
	for _, p := range moving {
		p.tag = "mv"
	}
	h.seed(seed)

	h.env = &profiles.Env{Catalog: locations.Store{}}
	h.st = f.db.Store(ctx, t, store.RoleTenant)

	// One row for one aggregate, and one batch for both profiles of a move (p4-nodes 6.1), read before a compiler runs.
	const moved = 5
	a, b := moving[0], moving[1]
	h.write(a, func(tx store.Tx) error {
		var ps []string
		for i := range moved {
			ps = append(ps, fmt.Sprintf("c%d.mv.delay.example.test", i))
		}
		_, err := h.env.CreateRules(tx, a.id, profiles.RuleIn{Patterns: ps, Act: profiles.Act{Action: "block"}})
		return err
	})
	h.outbox("five rules of one profile", 1, 1)
	h.move(a, b)
	h.outbox("and a move of them", 3, 2)

	h.meter = startStallMeter(t, f.db.Super)
	h.startCompiler()
	all := h.startNode(seed.ids, moving, moved)
	h.wait("the first entries, with every Endpoint", 3*time.Minute, all)

	t.Run("single changes on an idle system", func(t *testing.T) {
		h.t = t
		from := time.Now()
		var xs []*delayExpect
		for range pick(30, 2) {
			// Anywhere within the ticks of the loop and of the poll.
			time.Sleep(mrand.N(700 * time.Millisecond))
			x := h.add(idle)
			h.wait("a single change", time.Minute, x)
			xs = append(xs, x)
		}
		h.judge("idle", xs, from, 99, idleLimit)
		h.notEarly(xs, from)
	})

	t.Run("one profile changed every second", func(t *testing.T) {
		h.t = t
		from := time.Now()
		// Small, the writes go on for about eight seconds after the cap has ended the first window, so a stall of the runner
		// still leaves an entry to reach the node before the last one.
		writes := pick(60, 20)
		var xs []*delayExpect
		due := time.Now()
		for range writes {
			// The pace of the writer, and no wait for another party. A stalled writer goes on from where it is and does not catch up.
			time.Sleep(time.Until(due.Add(time.Second)))
			due = time.Now()
			xs = append(xs, h.add(capped))
		}
		h.wait("the changes of one profile", time.Minute, xs...)
		h.judge("cap", xs, from, 100, capLimit)

		// The window ends while the changes keep coming, and it merges them: a quiet of more than the debounce, which only a
		// stalled writer leaves, is the one other thing that ends it.
		last := xs[len(xs)-1].committed
		during, every, gaps := map[int]bool{}, map[int]bool{}, 0
		for i, x := range xs {
			every[x.entry] = true
			if !x.received.After(last) {
				during[x.entry] = true
			}
			if i > 0 && x.committed.Sub(xs[i-1].committed) > delayDebounce-delayTick {
				gaps++
			}
		}
		t.Logf("T-081 (CTRLZ_SCALE=%q): cap: %d changes in %d entries, %d of them while the changes kept coming", os.Getenv("CTRLZ_SCALE"), len(xs), len(every), len(during))
		if least := pick(3, 1); len(during) < least {
			t.Errorf("%d entries reached the node while the profile changed every second, want at least %d: the cap of %s did not end the window", len(during), least, delayCap)
		}
		if most := writes/8 + 2 + gaps; len(every) > most {
			t.Errorf("%d changes a second apart came in %d entries, want at most %d: they were not merged", len(xs), len(every), most)
		}
	})

	t.Run("a sustained load over many tenants", func(t *testing.T) {
		h.t = t
		from := time.Now()
		h.passes.reset()
		const writers = 4
		each := 80 * time.Millisecond // four of them: 50 changes a second
		if !full {
			each = 400 * time.Millisecond
		}
		stop := time.Now().Add(time.Duration(pick(60, 3)) * time.Second)
		var (
			mu sync.Mutex
			xs []*delayExpect
			wg sync.WaitGroup
		)
		for w := range writers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				due := time.Now()
				// A writer keeps to its own profiles, so the count a change expects is its own.
				for i := w; time.Now().Before(stop); i += writers {
					time.Sleep(time.Until(due.Add(each)))
					due = due.Add(each)
					if late := time.Now(); late.Sub(due) > each {
						due = late // as a ticker does: what was missed is not caught up
					}
					x, err := h.tryAdd(load[i%len(load)])
					if err != nil {
						t.Errorf("a write of the load: %v", err)
						return
					}
					mu.Lock()
					xs = append(xs, x)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		took := time.Since(from)
		if t.Failed() {
			t.FailNow()
		}
		h.wait("the changes of the load", 2*time.Minute, xs...)
		pass := h.passes.longest()
		stall := h.meter.worst(from, time.Now())
		t.Logf("T-081 (CTRLZ_SCALE=%q): sustained: %d changes over %d profiles of %d tenants, %.0f a second, longest write pass %s",
			os.Getenv("CTRLZ_SCALE"), len(xs), len(load), len(byTenant), float64(len(xs))/took.Seconds(), pass.Round(time.Millisecond))
		if full && pass > passLimit+2*stall {
			t.Errorf("a write pass took %s, over %s with a stall of %s on the runner", pass, passLimit, stall)
		}
		h.judge("sustained", xs, from, 99, capLimit+2*min(pass, passLimit))
	})

	t.Run("a move between two profiles", func(t *testing.T) {
		h.t = t
		from := time.Now()
		var xs []*delayExpect
		src, dst := b, a
		for range pick(10, 2) {
			time.Sleep(mrand.N(700 * time.Millisecond))
			x := h.node.expect(func(n *delayNode) bool { return len(n.names[dst.id]) == moved })
			h.move(src, dst)
			h.committed(x)
			h.wait("a move", time.Minute, x)
			xs = append(xs, x)
			src, dst = dst, src
		}
		h.judge("move", xs, from, 99, idleLimit)
		h.notEarly(xs, from)
		// The node looked at both profiles after every entry it applied, these among them.
		h.node.mu.Lock()
		defer h.node.mu.Unlock()
		for _, s := range h.node.halves {
			t.Error(s)
		}
	})

	t.Run("a change of node membership", func(t *testing.T) {
		h.t = t
		from := time.Now()
		var xs []*delayExpect
		for k := range pick(8, 1) {
			time.Sleep(mrand.N(700 * time.Millisecond))
			// The address of the third node, in the pair that is not the global one: a change of no pair's nodes, so the hub
			// holds nothing back for it.
			ip := []byte{93, 184, 217, byte(1 + k)}
			x := h.node.expect(func(n *delayNode) bool { return bytes.Equal(n.dnsIP[nodeID(3)], ip) })
			if err := f.db.Exec(ctx, `UPDATE ctrlz.nodes SET dns_advertised_ip = $2::inet WHERE id = $1`, nodeID(3), fmt.Sprintf("93.184.217.%d", 1+k)); err != nil {
				t.Fatal(err)
			}
			h.committed(x)
			h.outbox("a change of a node's address", 0, 0)
			h.wait("a change of membership", time.Minute, x)
			xs = append(xs, x)
		}
		h.judge("membership", xs, from, 99, idleLimit)
		h.notEarly(xs, from)
	})
}

// delayProfile is one profile with its Endpoint. Its rules are named after tag, so a blob tells whose rules it holds.
type delayProfile struct {
	tenant, id, endpoint uuid.UUID
	tag                  string
	rules                int // written by the one goroutine that writes this profile
}

// delaySeed is the tenants to insert.
type delaySeed struct {
	tenants []uuid.UUID
	ids     []*delayProfile
}

func (s *delaySeed) tenant(n int) []*delayProfile {
	tenant := uuid.Must(uuid.NewV7())
	s.tenants = append(s.tenants, tenant)
	var out []*delayProfile
	for range n {
		p := &delayProfile{tenant: tenant, id: uuid.Must(uuid.NewV7()), endpoint: uuid.Must(uuid.NewV7()), tag: fmt.Sprintf("q%dq", len(s.ids))}
		s.ids = append(s.ids, p)
		out = append(out, p)
	}
	return out
}

type delayHarness struct {
	t    *testing.T // of the case that runs
	ctx  context.Context
	f    *fleet
	full bool

	env    *profiles.Env
	st     *store.Store // the pool of a user's request
	node   *delayNode
	passes *passTimes
	meter  *stallMeter
}

// seed inserts the tenants, a profile and an Endpoint on it for each, and gives the four nodes their proxy addresses. It runs as
// the superuser: what is measured starts after it.
func (h *delayHarness) seed(s *delaySeed) {
	h.t.Helper()
	conn, err := h.f.db.Super(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = conn.Close(h.ctx) }()
	exec := func(sql string, args ...any) {
		h.t.Helper()
		if _, err := conn.Exec(h.ctx, sql, args...); err != nil {
			h.t.Fatal(err)
		}
	}
	exec(`UPDATE ctrlz.nodes SET proxy_advertised_ip = ('93.184.216.' || (20 + slot))::inet`)
	exec(`INSERT INTO ctrlz.tenants (id, plan_id) SELECT t.id, p.id FROM unnest($1::uuid[]) AS t(id), ctrlz.plans p WHERE p.is_default`, s.tenants)
	exec(`INSERT INTO ctrlz.tenant_entitlements (tenant_id) SELECT unnest($1::uuid[])`, s.tenants)
	var tenants, ids, endpoints []uuid.UUID
	var names, resolvers []string
	for i, p := range s.ids {
		tenants, ids, endpoints = append(tenants, p.tenant), append(ids, p.id), append(endpoints, p.endpoint)
		names = append(names, fmt.Sprintf("p%d", i))
		resolvers = append(resolvers, strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(p.endpoint[:])))
	}
	exec(`INSERT INTO ctrlz.profiles (tenant_id, id, name) SELECT t, i, n FROM unnest($1::uuid[], $2::uuid[], $3::text[]) AS x(t, i, n)`, tenants, ids, names)
	exec(`INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, resolver_id, profile_id)
SELECT t, e, n, 'doh_client', r, p FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::uuid[]) AS x(t, e, n, r, p)`, tenants, endpoints, names, resolvers, ids)
}

// write runs fn as a request of the profile's tenant does.
func (h *delayHarness) write(p *delayProfile, fn func(store.Tx) error) {
	h.t.Helper()
	if err := h.st.WithTenant(h.ctx, p.tenant, store.TxOpts{LockWait: 5 * time.Second}, fn); err != nil {
		h.t.Fatal(err)
	}
}

func (h *delayHarness) move(src, dst *delayProfile) {
	h.t.Helper()
	h.write(src, func(tx store.Tx) error {
		_, err := h.env.RulesBatch(tx, src.id, profiles.BatchIn{Op: "move", Selector: &profiles.Selector{}, DestProfile: dst.id, DestRoot: true})
		return err
	})
}

// tryAdd blocks one more name in the profile and returns what the node is to see of it.
func (h *delayHarness) tryAdd(p *delayProfile) (*delayExpect, error) {
	p.rules++
	n := p.rules
	x := h.node.expect(func(node *delayNode) bool { return len(node.names[p.id]) >= n })
	err := h.st.WithTenant(h.ctx, p.tenant, store.TxOpts{LockWait: 5 * time.Second}, func(tx store.Tx) error {
		_, err := h.env.CreateRules(tx, p.id, profiles.RuleIn{Patterns: []string{fmt.Sprintf("c%d.%s.delay.example.test", n, p.tag)}, Act: profiles.Act{Action: "block"}})
		return err
	})
	h.committed(x)
	return x, err
}

func (h *delayHarness) add(p *delayProfile) *delayExpect {
	h.t.Helper()
	x, err := h.tryAdd(p)
	if err != nil {
		h.t.Fatal(err)
	}
	return x
}

func (h *delayHarness) committed(x *delayExpect) {
	now := time.Now()
	h.node.mu.Lock()
	x.committed = now
	h.node.mu.Unlock()
}

// outbox holds the rows waiting for the compiler to this number and these batches.
func (h *delayHarness) outbox(after string, rows, batches int) {
	h.t.Helper()
	var r, b int
	if err := h.f.db.Scan(h.ctx, `SELECT count(*), count(DISTINCT batch_id) FROM ctrlz.policy_outbox`, nil, &r, &b); err != nil {
		h.t.Fatal(err)
	}
	if r != rows || b != batches {
		h.t.Fatalf("after %s the outbox holds %d rows of %d batches, want %d of %d", after, r, b, rows, batches)
	}
}

// wait returns once the node has seen every change. One that never arrives fails the test, whatever the runner did.
func (h *delayHarness) wait(what string, limit time.Duration, xs ...*delayExpect) {
	h.t.Helper()
	deadline := time.Now().Add(limit)
	for {
		h.node.mu.Lock()
		missing := 0
		for _, x := range xs {
			if x.received.IsZero() {
				missing++
			}
		}
		applied, failed := h.node.applied, h.node.fetchErr
		h.node.mu.Unlock()
		if missing == 0 {
			return
		}
		if h.t.Failed() || time.Now().After(deadline) {
			h.t.Fatalf("%s: %d of %d changes never reached the node in %s (%d entries applied, last fetch error: %v)", what, missing, len(xs), limit, applied, failed)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// judge logs the delays of one case and, at full size, holds the given percentile under the limit.
func (h *delayHarness) judge(name string, xs []*delayExpect, from time.Time, percent int, limit time.Duration) {
	h.t.Helper()
	var ds []time.Duration
	entries := map[int]bool{}
	h.node.mu.Lock()
	for _, x := range xs {
		ds = append(ds, x.received.Sub(x.committed))
		entries[x.entry] = true
	}
	h.node.mu.Unlock()
	slices.Sort(ds)
	// The smallest delay that percent of them do not exceed.
	at := func(percent int) time.Duration { return ds[(len(ds)*percent+99)/100-1] }
	stall := h.meter.worst(from, time.Now())
	ms := func(d time.Duration) time.Duration { return d.Round(time.Millisecond) }
	h.t.Logf("T-081 (CTRLZ_SCALE=%q): %s: %d changes in %d entries, commit to entry received p50 %s, p99 %s, max %s, limit %s on p%d, worst stall %s",
		os.Getenv("CTRLZ_SCALE"), name, len(ds), len(entries), ms(at(50)), ms(at(99)), ms(at(100)), ms(limit), percent, ms(stall))
	if got := at(percent); h.full && got > limit+2*stall {
		h.t.Errorf("%s: p%d is %s, over %s with a stall of %s on the runner", name, percent, ms(got), ms(limit), ms(stall))
	}
}

// notEarly holds the debounce: a change that nothing follows waits for it, at any size and on any machine.
func (h *delayHarness) notEarly(xs []*delayExpect, from time.Time) {
	h.t.Helper()
	// A writer that stalls between its commit and the reading of the clock makes a delay look shorter than it was.
	least := delayDebounce - delayEarly - 2*h.meter.worst(from, time.Now())
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	for _, x := range xs {
		if d := x.received.Sub(x.committed); d < least {
			h.t.Errorf("a change reached the node %s after its commit, inside the debounce of %s", d, delayDebounce)
		}
	}
}

// passTimes is the compiler's database with the length of its write passes: from the read of the tenants, which opens one, to
// its last commit.
type passTimes struct {
	compiler.Backend
	mu    sync.Mutex
	start time.Time
	max   time.Duration
}

func (p *passTimes) Tenants(ctx context.Context) ([]uuid.UUID, error) {
	p.mu.Lock()
	p.start = time.Now()
	p.mu.Unlock()
	return p.Backend.Tenants(ctx)
}

func (p *passTimes) Commit(ctx context.Context, c *compiler.Commit) error {
	err := p.Backend.Commit(ctx, c)
	p.mu.Lock()
	if !p.start.IsZero() {
		p.max = max(p.max, time.Since(p.start))
	}
	p.mu.Unlock()
	return err
}

func (p *passTimes) reset() {
	p.mu.Lock()
	p.max, p.start = 0, time.Time{}
	p.mu.Unlock()
}

func (p *passTimes) longest() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.max
}

// startCompiler runs the compiler's own loop, with its own intervals, until the test ends, and settles the hub's pair table on
// what the first entry carries.
func (h *delayHarness) startCompiler() {
	h.t.Helper()
	arts, err := compiler.NewDirArtifacts(h.f.arts)
	if err != nil {
		h.t.Fatal(err)
	}
	h.passes = &passTimes{Backend: compiler.NewDB(h.f.db.Store(h.ctx, h.t, store.RoleCompiler))}
	logs := &hubLog{}
	comp, err := compiler.New(compiler.Config{Backend: h.passes, Artifacts: arts, Holder: "delay-test", Log: slog.New(slog.NewTextHandler(logs, nil))})
	if err != nil {
		h.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = comp.Run(ctx)
	}()
	t := h.t
	t.Cleanup(func() {
		cancel()
		<-done
		if t.Failed() {
			logs.mu.Lock()
			defer logs.mu.Unlock()
			t.Logf("the compiler logged:\n%s", logs.buf.String())
		}
	})

	var payload []byte
	testwait.Until(h.t, 2*time.Minute, "the compiler's first entry", func() bool {
		err := h.f.db.Scan(h.ctx, `SELECT payload FROM ctrlz.config_log ORDER BY seq LIMIT 1`, nil, &payload)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			h.t.Fatal(err)
		}
		return err == nil
	})
	first, err := wire.DecodeEntry(payload)
	if err != nil {
		h.t.Fatal(err)
	}
	if len(first.GetPairTable().GetNodes()) != nodeCount {
		h.t.Fatalf("the first entry's table holds %d nodes, want %d", len(first.GetPairTable().GetNodes()), nodeCount)
	}
	h.f.settled(h.t, first.GetPairTable())
}

// delayNode is a node that reads the log as the agent does: it takes the head from its Control stream, fetches the entries after
// the one it holds, times them as they arrive and applies them with the shared code.
type delayNode struct {
	mu       sync.Mutex
	names    map[uuid.UUID][]string // the wire names in the blob of each profile's Endpoint
	dnsIP    map[uuid.UUID][]byte
	applied  int // entries
	waiting  []*delayExpect
	halves   []string // entries after which the two profiles of a move did not hold the rules once each
	fetchErr error
}

// delayExpect is one change: when it was committed, and when the entry that shows it arrived.
type delayExpect struct {
	done                func(*delayNode) bool
	committed, received time.Time
	entry               int
}

func (n *delayNode) expect(done func(*delayNode) bool) *delayExpect {
	x := &delayExpect{done: done}
	n.mu.Lock()
	n.waiting = append(n.waiting, x)
	n.mu.Unlock()
	return x
}

type delayEntry struct {
	at    time.Time
	bytes []byte
}

type delayFetcher struct{ a compiler.Artifacts }

func (f delayFetcher) Fetch(hash [32]byte, _ policyv1.BlobKind, _ uint64) ([]byte, bool) {
	b, err := f.a.Get(hash[:])
	return b, err == nil
}

// startNode starts the hub and the node on it: the second node, which the rollout serves first, so no canary stands before it.
// It returns the wait for every Endpoint of seeded, set before the node reads its first entry.
func (h *delayHarness) startNode(seeded, moving []*delayProfile, moved int) (all *delayExpect) {
	h.t.Helper()
	pools := h.f.pools(h.t)
	hubRun := h.f.start(h.t, pools.Stores(), time.Now, nil)
	agent := hubRun.agent(h.t, 2)
	control := agent.control(h.t)
	control.keepBeating(h.t)

	arts, err := compiler.NewDirArtifacts(h.f.arts)
	if err != nil {
		h.t.Fatal(err)
	}
	n := &delayNode{names: map[uuid.UUID][]string{}, dnsIP: map[uuid.UUID][]byte{}}
	h.node = n
	// A profile holds its own rules and no other's; the two of the move share theirs.
	tags := map[uuid.UUID]string{}
	for _, p := range seeded {
		tags[p.id] = p.tag
	}
	endpoints := len(seeded)
	all = n.expect(func(n *delayNode) bool { return len(n.names) == endpoints })
	h.committed(all)

	t := h.t
	ctx, cancel := context.WithCancel(context.Background())
	in := make(chan delayEntry, 4096)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(in)
		var have, head uint64
		next := 0
		for ctx.Err() == nil {
			control.mu.Lock()
			for ; next < len(control.got); next++ {
				head = max(head, control.got[next].m.GetHeadNotice().GetSeq())
			}
			ended := control.ended
			control.mu.Unlock()
			if ended != nil {
				if ctx.Err() == nil {
					t.Errorf("the node's Control stream ended: %v", ended)
				}
				return
			}
			if head <= have {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			before := have
			s, err := agent.client.FetchEntries(ctx, &hubv1.FetchEntriesRequest{AfterSeq: have})
			for err == nil {
				var e *hubv1.StoredEntry
				if e, err = s.Recv(); err == nil {
					have = e.GetSeq()
					in <- delayEntry{at: time.Now(), bytes: e.GetEntryBytes()}
				}
			}
			if !errors.Is(err, io.EOF) {
				n.mu.Lock()
				n.fetchErr = err
				n.mu.Unlock()
			}
			if have == before {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()
	go func() {
		defer wg.Done()
		st := quarantine.NewState()
		for e := range in {
			rep := quarantine.Apply(st, e.bytes, delayFetcher{arts})
			if rep.Entry != nil || !rep.Advanced || len(rep.Quarantined) != 0 || len(rep.Failed) != 0 || len(rep.Missing) != 0 {
				t.Errorf("the node refused an entry: %+v", rep)
				continue
			}
			entry, err := wire.DecodeEntry(e.bytes)
			if err != nil {
				t.Error(err)
				continue
			}
			n.see(t, st, entry, e.at, tags, moving, endpoints, moved)
		}
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })
	return all
}

// see takes what one applied entry shows and marks the changes it completes.
func (n *delayNode) see(t *testing.T, st *quarantine.State, e *policyv1.ConfigEntry, at time.Time, tags map[uuid.UUID]string, moving []*delayProfile, endpoints, moved int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.applied++
	for _, node := range e.GetPairTable().GetNodes() {
		if id, err := uuid.FromBytes(node.GetNodeId()); err == nil {
			n.dnsIP[id] = node.GetDnsIp()
		}
	}
	for _, ep := range e.GetPutEndpoints() {
		id, err := uuid.FromBytes(ep.GetBase().GetProfile1Id())
		if err != nil || len(ep.GetBase().GetProfile1Hash()) != 32 {
			t.Errorf("an Endpoint record names no profile and blob: %v", err)
			continue
		}
		blob := st.Profiles[[32]byte(ep.GetBase().GetProfile1Hash())]
		if blob == nil {
			t.Errorf("the node holds no blob of profile %s", id)
			continue
		}
		tag := tags[id]
		label := append([]byte{byte(len(tag))}, tag...)
		names := make([]string, 0, blob.RuleCount())
		for i := range blob.RuleCount() {
			r := blob.Rule(i)
			name := blob.RuleName(&r)
			if !bytes.Contains(name, label) {
				t.Errorf("the blob of profile %s (%s) holds a rule of another: %q", id, tag, name)
			}
			names = append(names, string(name))
		}
		n.names[id] = names
	}
	if len(n.names) == endpoints {
		both := slices.Concat(n.names[moving[0].id], n.names[moving[1].id])
		total := len(both)
		slices.Sort(both)
		if distinct := len(slices.Compact(both)); total != moved || distinct != moved {
			n.halves = append(n.halves, fmt.Sprintf("after entry %d the two profiles of the move hold %d rules, %d of them different, want each of %d once", n.applied, total, distinct, moved))
		}
	}
	n.waiting = slices.DeleteFunc(n.waiting, func(x *delayExpect) bool {
		if !x.done(n) {
			return false
		}
		x.received, x.entry = at, n.applied
		return true
	})
}

// stallMeter records what the runner did to a process that waits: how late a short sleep woke, and how long the database took
// over a SELECT 1 beyond what one takes on a machine at rest.
type stallMeter struct {
	mu     sync.Mutex
	stalls []struct {
		at  time.Time
		was time.Duration
	}
}

const (
	stallSleep = 50 * time.Millisecond
	stallQuery = 100 * time.Millisecond
)

func startStallMeter(t *testing.T, connect func(context.Context) (*pgx.Conn, error)) *stallMeter {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := connect(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	m := &stallMeter{}
	record := func(over time.Duration) {
		if over <= 0 {
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.stalls = append(m.stalls, struct {
			at  time.Time
			was time.Duration
		}{time.Now(), over})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			start := time.Now()
			time.Sleep(stallSleep)
			// Below a few milliseconds it is the ordinary wake-up of a timer.
			record(time.Since(start) - stallSleep - 5*time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			start := time.Now()
			if _, err := conn.Exec(ctx, `SELECT 1`); err != nil {
				return
			}
			record(time.Since(start) - stallQuery)
			time.Sleep(500 * time.Millisecond)
		}
	}()
	t.Cleanup(func() {
		cancel()
		wg.Wait()
		_ = conn.Close(context.Background())
	})
	return m
}

// worst is the longest stall seen between from and to.
func (m *stallMeter) worst(from, to time.Time) (w time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.stalls {
		if !s.at.Before(from) && !s.at.After(to) {
			w = max(w, s.was)
		}
	}
	return w
}
