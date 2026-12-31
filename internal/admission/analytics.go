package admission

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
)

// The analytics pool of docs/specs/p5-analytics.md 6.2: the turns of the reader, the wall-time budget of each tenant,
// the places of the Real-Time streams and the Postgres slots the reader's own reads may hold. It is a second admission
// point beside the heavy one on purpose: an analytics request holds no ordinary turn and no heavy place, so a tenant
// whose pages are slow in ClickHouse cannot starve its own login or another tenant's rule edits, and the other way round.
//
// Everything here is process memory, as the heavy places are. With a second `api` (growth stage 2) each process counts
// its own, and the 4 turns of each tenant still bound the sum.
const (
	// AnalyticsTenantTurns is how many analytics requests of one tenant work at once, whatever its sessions and tokens.
	AnalyticsTenantTurns = 4
	// AnalyticsProcessTurns, AnalyticsProcessTurnsSmall and AnalyticsProcessTurnsMini are the process's turns by profile.
	// The mini number goes with CH_API_USER_MAX_MEMORY of profiles/mini.env, which holds these turns and 3 exports.
	AnalyticsProcessTurns      = 12
	AnalyticsProcessTurnsSmall = 6
	AnalyticsProcessTurnsMini  = 4
	// AnalyticsLine is the length of a tenant's own line, and AnalyticsWait is how long a request may wait in it, in all.
	AnalyticsLine = 32
	AnalyticsWait = 15 * time.Second
	// AnalyticsBudget is the wall time a tenant's analytics turns may hold in AnalyticsWindow. The server charges no time
	// for a query that ends in a timeout, a limit or a cancel (6.2, first CI review of A1), so this is the only bound on a
	// tenant whose queries all time out.
	AnalyticsBudget = 60 * time.Second
	AnalyticsWindow = time.Minute
	// AnalyticsBytes and StreamBytes are what an analytics turn (at most 1,000 result rows) and a stream hold live. The sizes
	// test adds the process's turns and streams of these to the sum of 6.5 property 9.
	AnalyticsBytes = 2 << 20
	StreamBytes    = 192 << 10
	// StreamsProcess, StreamsProcessSmall and StreamsProcessMini are the Real-Time places of the process by profile.
	StreamsProcess      = 100
	StreamsProcessSmall = 50
	StreamsProcessMini  = 30
	// AnalyticsPGProcess and AnalyticsPGProcessSmall are the Postgres slots (of the api's 16 connections) that what a turn
	// or a stream reads there may hold at once, standard and small or mini; a tenant holds one.
	AnalyticsPGProcess      = 6
	AnalyticsPGProcessSmall = 3
	// AnalyticsPGLine is how many requests of the process may wait for a Postgres slot in all. A tenant's own wait is
	// AnalyticsLine long, and this bounds the sum of all tenants so that the walk of a release stays short.
	AnalyticsPGLine = 256
)

var (
	// ErrAnalyticsBusy is no turn: the tenant's line is full or its wait ended. It is 503 server_busy.
	ErrAnalyticsBusy = errors.New("admission: no analytics turn")
	// ErrAnalyticsBudget is a tenant that has spent its wall time of the window. It is 429 rate_limited, and a stream skips
	// its tick.
	ErrAnalyticsBudget = errors.New("admission: the analytics time budget is spent")
	// ErrStreams is no stream place, for the tenant or the process. It is 409 realtime_limit.
	ErrStreams = errors.New("admission: no stream place")
)

// AnalyticsConfig is what a test or a smaller profile changes. A zero number is the standard constant.
type AnalyticsConfig struct {
	TenantTurns, ProcessTurns, Line int
	Wait                            time.Duration
	Budget, Window                  time.Duration
	ProcessStreams                  int
	ProcessPG                       int
	Now                             appclock.Func
}

// AnalyticsForProfile is the configuration of a Compose profile (CTRLZ_PROFILE, profiles/*.env): the process's numbers of the
// smaller profiles, and the standard ones for every other value.
func AnalyticsForProfile(profile string) AnalyticsConfig {
	switch profile {
	case "mini":
		return AnalyticsConfig{ProcessTurns: AnalyticsProcessTurnsMini, ProcessStreams: StreamsProcessMini, ProcessPG: AnalyticsPGProcessSmall}
	case "small":
		return AnalyticsConfig{ProcessTurns: AnalyticsProcessTurnsSmall, ProcessStreams: StreamsProcessSmall, ProcessPG: AnalyticsPGProcessSmall}
	}
	return AnalyticsConfig{}
}

// Analytics is the one analytics admission point of a process.
type Analytics struct {
	cfg AnalyticsConfig
	now appclock.Func

	mu      sync.Mutex
	held    int // turns held in the process
	tenants map[string]*aTenant
	streams int
	seq     uint64
	pg      int // Postgres slots held in the process
	pgWait  []*pgWaiter
	marks   clockMarks
}

// clockMarks are the two instants the point keeps, in a struct of their own because the lint of a hand-written cache reads a
// struct that holds a mutex and a time as a cache of outside state, which this is not. t0 is the zero of the held-since sums
// of the tenants, so that they stay small; nextSweep is when the map is next walked for tenants that are idle and owe nothing.
type clockMarks struct {
	t0        time.Time
	nextSweep time.Time
}

// aTenant is a tenant's analytics state, made on its first request and dropped when it has nothing left in it.
type aTenant struct {
	held    int
	line    []*waiter
	streams int
	pgHeld  bool
	// pgWaiting is how many of the tenant's requests wait for a Postgres slot.
	pgWaiting int
	// debt is the wall time the tenant has used and not yet paid back, as of debtAt. It is a leaky bucket: it falls by
	// Budget for each Window that passes, so that the time of a turn is forgotten at the budget's own rate and not all at once
	// when a window slides past it. A slot per second would forgive everything above Budget a minute after a turn ended, and
	// four turns that ran 50 s each would cost one minute of refusal instead of three.
	debt   time.Duration
	debtAt time.Time
	// heldSince is the sum of the start times (since the admission point's t0) of the turns the tenant holds now, so that the
	// time they have run so far is held*now - heldSince, and counts against the budget before they end.
	heldSince time.Duration
}

type waiter struct {
	ch      chan struct{}
	granted bool
	// start is when the turn was handed out.
	start time.Time
	// seq orders the heads of the lines of two tenants that hold the same number of turns: the older request goes first.
	seq uint64
}

type pgWaiter struct {
	tenant string
	ch     chan struct{}
	done   bool
}

// NewAnalytics makes the analytics admission point.
func NewAnalytics(c AnalyticsConfig) *Analytics {
	if c.TenantTurns <= 0 {
		c.TenantTurns = AnalyticsTenantTurns
	}
	if c.ProcessTurns <= 0 {
		c.ProcessTurns = AnalyticsProcessTurns
	}
	if c.Line <= 0 {
		c.Line = AnalyticsLine
	}
	if c.Wait <= 0 {
		c.Wait = AnalyticsWait
	}
	if c.Budget <= 0 {
		c.Budget = AnalyticsBudget
	}
	if c.Window <= 0 {
		c.Window = AnalyticsWindow
	}
	if c.ProcessStreams <= 0 {
		c.ProcessStreams = StreamsProcess
	}
	if c.ProcessPG <= 0 {
		c.ProcessPG = AnalyticsPGProcess
	}
	now := appclock.Or(c.Now)
	return &Analytics{cfg: c, now: now, tenants: map[string]*aTenant{}, marks: clockMarks{t0: now()}}
}

// tenant returns the tenant's state, making it. The caller holds mu.
func (a *Analytics) tenant(id string) *aTenant {
	t := a.tenants[id]
	if t == nil {
		t = &aTenant{}
		a.tenants[id] = t
	}
	return t
}

// settle pays the tenant's debt back for the time since it was last looked at, at the budget's rate. The caller holds mu.
func (a *Analytics) settle(t *aTenant, now time.Time) {
	if el := now.Sub(t.debtAt); el > 0 && t.debt > 0 {
		t.debt -= time.Duration(float64(el) * float64(a.cfg.Budget) / float64(a.cfg.Window))
		if t.debt < 0 {
			t.debt = 0
		}
	}
	if now.After(t.debtAt) {
		t.debtAt = now
	}
}

// owed is what the tenant has used of its budget: the debt of the turns that ended, and the time the turns it still holds
// have run so far. The caller holds mu.
func (a *Analytics) owed(t *aTenant, now time.Time) time.Duration {
	a.settle(t, now)
	return t.debt + time.Duration(t.held)*now.Sub(a.marks.t0) - t.heldSince
}

// idle says a tenant holds, waits for and owes nothing. The caller holds mu.
func (a *Analytics) idle(t *aTenant, now time.Time) bool {
	return t.held == 0 && len(t.line) == 0 && t.streams == 0 && !t.pgHeld && t.pgWaiting == 0 && a.owed(t, now) == 0
}

// drop forgets a tenant that is idle, so the map is as long as the tenants that are doing something. A tenant that has just
// ended a turn still owes for it, so the release also sweeps (see sweep). The caller holds mu.
func (a *Analytics) drop(id string, t *aTenant, now time.Time) {
	if a.idle(t, now) {
		delete(a.tenants, id)
	}
}

// sweep forgets every tenant that has paid its debt back and is idle. It runs at most once a Window, from a release, which
// keeps the map to the tenants of the last two windows and the walk of dispatch short. The caller holds mu.
func (a *Analytics) sweep(now time.Time) {
	if now.Before(a.marks.nextSweep) {
		return
	}
	a.marks.nextSweep = now.Add(a.cfg.Window)
	for id, t := range a.tenants {
		a.drop(id, t, now)
	}
}

// charge adds the time of a turn that ended to the tenant's debt. The caller holds mu.
func (a *Analytics) charge(t *aTenant, now time.Time, d time.Duration) {
	a.settle(t, now)
	if d > 0 {
		t.debt += d
	}
}

// take counts one more held turn of the tenant, started now. The caller holds mu.
func (a *Analytics) take(t *aTenant, now time.Time) {
	t.held++
	a.held++
	t.heldSince += now.Sub(a.marks.t0)
}

// Turn takes an analytics turn for the tenant: at most AnalyticsTenantTurns of a tenant and ProcessTurns of the process
// work at once. A request that finds none waits in its tenant's own line, first in first out, holding no connection, for at
// most Wait in all; a line that is full, or a wait that ends, is ErrAnalyticsBusy. A freed process turn goes to the waiting
// tenant that holds the fewest, so no tenant's line is ahead of another's. A tenant that has used its Budget of wall time
// is refused with ErrAnalyticsBudget before it takes anything, and again when its turn comes after a wait; what counts is
// the time its ended turns left unpaid (the debt falls by Budget in each Window) and the time its running turns have run.
// The release adds the time the turn was held to the debt (also on an error, a timeout and a cancel, which is why the
// caller defers it) and is safe to call more than once. A client that leaves leaves the line with the error of ctx.
func (a *Analytics) Turn(ctx context.Context, tenant string) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	now := a.now()
	t := a.tenant(tenant)
	if a.owed(t, now) >= a.cfg.Budget {
		a.drop(tenant, t, now)
		a.mu.Unlock()
		return nil, ErrAnalyticsBudget
	}
	if len(t.line) == 0 && t.held < a.cfg.TenantTurns && a.held < a.cfg.ProcessTurns {
		a.take(t, now)
		a.mu.Unlock()
		return a.releaser(tenant, now), nil
	}
	if len(t.line) >= a.cfg.Line {
		a.drop(tenant, t, now)
		a.mu.Unlock()
		return nil, ErrAnalyticsBusy
	}
	a.seq++
	w := &waiter{ch: make(chan struct{}), seq: a.seq}
	t.line = append(t.line, w)
	a.mu.Unlock()

	timer := time.NewTimer(a.cfg.Wait)
	defer timer.Stop()
	select {
	case <-w.ch:
	case <-timer.C:
	case <-ctx.Done():
	}

	a.mu.Lock()
	if w.granted {
		// Granted at the moment the wait ended, or exactly when it did not: the turn is held and counted, so either the
		// request works or it gives the turn back at once.
		a.mu.Unlock()
		rel := a.releaser(tenant, w.start)
		if err := ctx.Err(); err != nil {
			rel()
			return nil, err
		}
		a.mu.Lock()
		now = a.now()
		// The turn just granted has run no time, so this is the debt and the other turns of the tenant.
		over := a.owed(a.tenant(tenant), now) >= a.cfg.Budget
		a.mu.Unlock()
		if over {
			rel()
			return nil, ErrAnalyticsBudget
		}
		return rel, nil
	}
	for i, x := range t.line {
		if x == w {
			t.line = append(t.line[:i], t.line[i+1:]...)
			break
		}
	}
	a.drop(tenant, t, a.now())
	a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrAnalyticsBusy
}

// releaser makes the release of one held turn that began at start (for a waiter, when it was handed the turn: the line costs
// a tenant nothing of its budget).
func (a *Analytics) releaser(tenant string, start time.Time) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			t := a.tenant(tenant)
			now := a.now()
			// The running time leaves the sum of the held turns and goes to the debt in one step.
			a.charge(t, now, now.Sub(start))
			t.heldSince -= start.Sub(a.marks.t0)
			t.held--
			a.held--
			a.dispatch(now)
			a.drop(tenant, t, now)
			a.sweep(now)
		})
	}
}

// dispatch hands the free process turns to waiting requests: each goes to the waiting tenant that holds the fewest turns
// (the older head request breaks a tie), and a tenant that holds its own maximum is passed over. The caller holds mu.
func (a *Analytics) dispatch(now time.Time) {
	for a.held < a.cfg.ProcessTurns {
		var best *aTenant
		for _, t := range a.tenants {
			if len(t.line) == 0 || t.held >= a.cfg.TenantTurns {
				continue
			}
			if best == nil || t.held < best.held || (t.held == best.held && t.line[0].seq < best.line[0].seq) {
				best = t
			}
		}
		if best == nil {
			return
		}
		w := best.line[0]
		best.line = best.line[1:]
		a.take(best, now)
		w.start = now
		w.granted = true
		close(w.ch)
	}
}

// Stream takes one of the tenant's Real-Time places (max, from the tenant's plan) and one of the process's, without
// waiting: a refusal is ErrStreams. A stream holds no turn and no connection between two polls; each poll takes a Turn.
// The release is safe to call more than once.
func (a *Analytics) Stream(tenant string, max int) (release func(), err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.tenant(tenant)
	if t.streams >= max || a.streams >= a.cfg.ProcessStreams {
		a.drop(tenant, t, a.now())
		return nil, ErrStreams
	}
	t.streams++
	a.streams++
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			t := a.tenant(tenant)
			t.streams--
			a.streams--
			a.drop(tenant, t, a.now())
		})
	}, nil
}

// Streams is how many places the tenant holds, for the status route.
func (a *Analytics) Streams(tenant string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.tenants[tenant]; t != nil {
		return t.streams
	}
	return 0
}

// Postgres takes a slot for what an analytics call reads from Postgres (its Access, the names): at most ProcessPG at once
// in the process and one of a tenant, each statement by at most 1,000 keys (6.2). A tenant that holds none takes a free slot
// at once, whoever else waits: a waiter is queued only because its own tenant holds a slot or all are held, so the queue
// never stands in front of a free slot for another tenant. A request that finds the slot of its tenant taken waits, first in
// first out, for at most Wait, in a line of AnalyticsLine for the tenant and AnalyticsPGLine for the process; a line that is
// full or a wait that ends is ErrAnalyticsBusy, so the wait of one tenant's backlog is bounded and a tenant with many sessions
// cannot fill the queue for the others. The caller's ctx ends the wait first (a call passes its own deadline, so a turn that
// waits here is not held past 10 s), and a client that leaves leaves with the error of ctx. The release is safe to call more
// than once.
func (a *Analytics) Postgres(ctx context.Context, tenant string) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	t := a.tenant(tenant)
	if !t.pgHeld && a.pg < a.cfg.ProcessPG {
		t.pgHeld = true
		a.pg++
		a.mu.Unlock()
		return a.pgRelease(tenant), nil
	}
	if t.pgWaiting >= a.cfg.Line || len(a.pgWait) >= AnalyticsPGLine {
		a.drop(tenant, t, a.now())
		a.mu.Unlock()
		return nil, ErrAnalyticsBusy
	}
	w := &pgWaiter{tenant: tenant, ch: make(chan struct{})}
	a.pgWait = append(a.pgWait, w)
	t.pgWaiting++
	a.mu.Unlock()

	timer := time.NewTimer(a.cfg.Wait)
	defer timer.Stop()
	select {
	case <-w.ch:
	case <-timer.C:
	case <-ctx.Done():
	}

	a.mu.Lock()
	if w.done {
		// Handed a slot by the release that woke us.
		a.mu.Unlock()
		rel := a.pgRelease(tenant)
		if err := ctx.Err(); err != nil {
			rel()
			return nil, err
		}
		return rel, nil
	}
	for i, x := range a.pgWait {
		if x == w {
			a.pgWait = append(a.pgWait[:i], a.pgWait[i+1:]...)
			break
		}
	}
	t.pgWaiting--
	a.drop(tenant, t, a.now())
	a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrAnalyticsBusy
}

func (a *Analytics) pgRelease(tenant string) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			t := a.tenant(tenant)
			t.pgHeld = false
			a.pg--
			a.pgNext()
			a.drop(tenant, t, a.now())
		})
	}
}

// pgNext hands free Postgres slots to the first waiters whose tenant holds none. The caller holds mu.
func (a *Analytics) pgNext() {
	for i := 0; i < len(a.pgWait) && a.pg < a.cfg.ProcessPG; {
		w := a.pgWait[i]
		t := a.tenant(w.tenant)
		if t.pgHeld {
			i++
			continue
		}
		a.pgWait = append(a.pgWait[:i], a.pgWait[i+1:]...)
		t.pgHeld = true
		t.pgWaiting--
		a.pg++
		w.done = true
		close(w.ch)
	}
}

// Spent is the wall time a tenant has used of its budget, for the tests and the status route.
func (a *Analytics) Spent(tenant string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.tenants[tenant]; t != nil {
		return a.owed(t, a.now())
	}
	return 0
}

// Held is how many turns the process holds and how many the tenant does.
func (a *Analytics) Held(tenant string) (process, of int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.tenants[tenant]; t != nil {
		return a.held, t.held
	}
	return a.held, 0
}

// Waiting is how many requests of the tenant stand in its line for a turn, for the tests and the status route.
func (a *Analytics) Waiting(tenant string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.tenants[tenant]; t != nil {
		return len(t.line)
	}
	return 0
}

// PostgresWaiting is how many requests wait for a Postgres slot, for the tests and the status route.
func (a *Analytics) PostgresWaiting() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.pgWait)
}

// Tenants is how many tenants the point keeps state for: the ones that hold, wait for or still owe something.
func (a *Analytics) Tenants() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.tenants)
}
