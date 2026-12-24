package hubctl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The poll times of p4-nodes 5.5 and 5.7 (control pool).
const (
	LogEvery   = 500 * time.Millisecond
	OrderEvery = 5 * time.Second
	FreeEvery  = time.Second
	// readTimeout bounds one poll statement: the control pool has two connections for the config builds, the free
	// switch and this poll, so one that hangs must not hold them (5.7).
	readTimeout = 2 * time.Second
	pollPage    = 500
	// reloadTimeout bounds a load of the whole view by a running hub. A poll that hangs must not keep the hub on an old view for
	// good, and the load is many statements, so the bound of one statement does not fit it.
	reloadTimeout = 2 * time.Minute
	// reloadRetry spaces the loads of a log that could not be followed: each one reads the whole log, which the 500 ms poll must
	// not repeat for as long as the log stays wrong.
	reloadRetry = 5 * time.Second
	// StuckAlertAfter is how long the feed stays stuck before the operator is told (p4-nodes 5.5 item 8).
	StuckAlertAfter = time.Minute
)

// LogState is whether the feed follows the config log (p4-nodes 5.5). GET /healthz of the hub names it.
type LogState int

const (
	// LogWaiting is a log that is not there to follow: it waits for the restart of p7-admin-ops 9.8, or the feed has not begun.
	LogWaiting LogState = iota
	// LogFollowing is the hub at work.
	LogFollowing
	// LogStuck is a log the hub cannot follow, for one that went back below what the hub holds or that no longer has the entry the
	// hub is at. It stays until that entry is back or a load takes the log up. What the hub has stays in use. A restart of the hub is such
	// a load, since a fresh view has nothing to compare with: it turns the health green and does not cure a node that holds the lost
	// entries, so the operator's way out is a restore that writes the log anew (p4-nodes 5.5 item 8).
	LogStuck
)

func (s LogState) String() string {
	switch s {
	case LogFollowing:
		return "following"
	case LogStuck:
		return "stuck"
	}
	return "waiting"
}

// FeedStore is what the feed reads on the control pool.
type FeedStore interface {
	HubLogHeads(ctx context.Context, after uint64, limit int) ([]store.HubLogHead, error)
	HubLogLatest(ctx context.Context) (store.HubLogHead, bool, error)
	HubMembership(ctx context.Context) (store.HubMembership, error)
	HubFreeDNS(ctx context.Context) (bool, uint64, error)
}

// Feed turns what the database says into what the hub keeps in memory: the entries the compiler wrote (so the rollout
// can walk them), the order of the nodes, and the free DNS switch.
type Feed struct {
	St   FeedStore
	Roll *hubroll.Roll
	Log  *slog.Logger
	// OnEntry is told every new entry head after the roll has it: the revocation scan of 5.5 attaches here, so the log is
	// read once by the hub and not once per consumer.
	OnEntry []func(store.HubLogHead)
	// Before is told each new entry head before the roll hears of it, and may refuse it: the log view of 5.5 reads the entry and queues its
	// Revocations there, so they are ahead of any HeadNotice for it on every stream. An error stops the poll at that entry and it is
	// tried again at the next poll. live is false for the head read at start, whose Revocations are not sent (a restart loses them).
	Before func(ctx context.Context, h store.HubLogHead, live bool) error
	// OnFreeOff is told each new version read with the switch off (5.2a, Turning it off fast).
	OnFreeOff func(version uint64)
	// Wanted reads restore_state.log_restart_wanted (p7-admin-ops 9.8). While it is set the feed loads nothing: the log is empty
	// or about to be, and a view or a failover table made from it would say that the fleet has no members. Nil never waits.
	Wanted func(ctx context.Context) (bool, error)
	// Reload builds the log view from the log afresh and swaps it in (hubview.View.Load). Nil is a hub with no view.
	Reload func(ctx context.Context) error
	// Stuck raises the alert of a feed that has been stuck for StuckAlertAfter; false says it was not taken and is asked again.
	Stuck func() bool
	// Now is the clock of the stuck alert and of the spacing of loads; nil is the application clock.
	Now func() time.Time

	mu   sync.Mutex
	last uint64
	// lastHash is the entry_hash of the entry at last: a head with the same seq and another hash is another log.
	lastHash []byte
	// started says Start has returned without an error; begun says the view and the head have been read once, which is later
	// than the start when the log was waiting for its restart.
	started, begun bool
	state          LogState
	stuckSince     moment
	retryAt        moment
	alerted        bool
	freeOff        bool
	freeVer        uint64
	freeOK         bool
}

// moment is a time in a type of its own, so a struct that holds a mutex and a time does not read as a hand-written cache.
type moment struct{ t time.Time }

func (f *Feed) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return appclock.Now()
}

// State is what the feed last learned of the log. A read of the database that fails leaves it as it was.
func (f *Feed) State() LogState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}

// Begun says the hub has read the log it starts from. The failover loop does not tick before it (5.5 item 3).
func (f *Feed) Begun() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.begun
}

// Start reads the log the hub starts from, unless the log waits for its restart, in which case the polls do it once it is
// written. A hub restart begins every cursor at the release point, so the entries that exist now are released and only later ones
// are walked (6.4). It fails when the database cannot be read, and the hub does not serve a log it has not seen.
//
// The flag is read before the log: the compiler clears it in the transaction that writes the new log, so a flag read as clear is
// followed by a read that sees that log.
func (f *Feed) Start(ctx context.Context) error {
	wanted, err := f.wanted(ctx)
	if err != nil {
		return err
	}
	if wanted {
		if f.Log != nil {
			f.Log.Info("the config log waits for its restart after a restore; the hub follows it once it is written")
		}
	} else if err := f.begin(ctx); err != nil {
		return err
	}
	f.mu.Lock()
	f.started = true
	f.mu.Unlock()
	f.PollFree(ctx)
	return nil
}

func (f *Feed) wanted(ctx context.Context) (bool, error) {
	if f.Wanted == nil {
		return false, nil
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	return f.Wanted(rctx)
}

// latest is the head of the log; the zero head for an empty one.
func (f *Feed) latest(ctx context.Context) (store.HubLogHead, bool, error) {
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	h, found, err := f.St.HubLogLatest(rctx)
	if err != nil || !found {
		return store.HubLogHead{}, false, err
	}
	return h, true, nil
}

// begin loads the view, then reads the head, which the view applies with no Revocations, then tells the roll and reads the order.
func (f *Feed) begin(ctx context.Context) error {
	if f.Reload != nil {
		if err := f.Reload(ctx); err != nil {
			return err
		}
	}
	h, found, err := f.latest(ctx)
	if err != nil {
		return err
	}
	if found {
		if f.Before != nil {
			if err := f.Before(ctx, h, false); err != nil {
				return err
			}
		}
		f.Roll.Written(h.Seq, "policy")
	}
	f.mu.Lock()
	f.last, f.lastHash, f.begun, f.state = h.Seq, h.Hash, true, LogFollowing
	f.mu.Unlock()
	f.order(ctx)
	return nil
}

// resume begins a feed that started while the log waited.
func (f *Feed) resume(ctx context.Context) {
	if wanted, err := f.wanted(ctx); err != nil || wanted || !f.mayLoad() {
		return
	}
	bctx, cancel := context.WithTimeout(ctx, reloadTimeout)
	defer cancel()
	if err := f.begin(bctx); err != nil {
		f.failed(ctx, err)
		return
	}
	if f.Log != nil {
		f.Log.Info("the config log was restarted; the hub follows it")
	}
}

// reload takes up a log that no longer follows the view: a restart under a running hub, or entries pruned while the hub was cut
// off from the database. The changes the load finds are not sent as Revocations and end no stream, which is the limit of a hub
// restart too (5.5); the 60 s recheck ends the streams of revoked nodes.
func (f *Feed) reload(ctx context.Context) {
	if f.Reload == nil || !f.mayLoad() {
		return
	}
	wanted, err := f.wanted(ctx)
	if err != nil {
		return
	}
	if wanted {
		f.setState(LogWaiting) // the log is being restored: there is nothing to load yet
		return
	}
	bctx, cancel := context.WithTimeout(ctx, reloadTimeout)
	defer cancel()
	if err := f.Reload(bctx); err != nil {
		f.failed(ctx, err)
		return
	}
	// A head that cannot be read now is met by the next poll, which finds the view already there.
	h, found, err := f.latest(bctx)
	if err != nil || !found {
		return
	}
	if f.Before != nil {
		if err := f.Before(bctx, h, true); err != nil {
			f.failed(ctx, err)
			return
		}
	}
	f.Roll.Written(h.Seq, "policy")
	for _, fn := range f.OnEntry {
		fn(h)
	}
	f.mu.Lock()
	f.last, f.lastHash = h.Seq, h.Hash
	f.mu.Unlock()
	f.setState(LogFollowing)
	if f.Log != nil {
		f.Log.Info("the config log was replaced; the hub loaded it again")
	}
}

// replaced says an error is about the log and not about reading it: the view cannot go on from where it is.
func replaced(err error) bool {
	return errors.Is(err, hubview.ErrGap) || errors.Is(err, hubview.ErrNewLog) || errors.Is(err, hubview.ErrBehind) || errors.Is(err, hubview.ErrForked)
}

func (f *Feed) mayLoad() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.now().Before(f.retryAt.t)
}

// failed notes why the log could not be taken up. A database that cannot be read says nothing of the log, so the state stays and
// the next poll tries again (5.5 item 7). A log the view cannot follow is waiting while its restart is wanted and stuck otherwise.
func (f *Feed) failed(ctx context.Context, err error) {
	if !replaced(err) {
		if f.Log != nil {
			f.Log.Warn("log view could not be loaded")
		}
		return
	}
	f.mu.Lock()
	f.retryAt = moment{f.now().Add(reloadRetry)}
	f.mu.Unlock()
	f.judge(ctx)
}

// judge names a log the hub cannot follow.
func (f *Feed) judge(ctx context.Context) {
	wanted, err := f.wanted(ctx)
	if err != nil {
		return
	}
	if wanted {
		f.setState(LogWaiting)
		return
	}
	f.setState(LogStuck)
}

func (f *Feed) setState(s LogState) {
	f.mu.Lock()
	old := f.state
	f.state = s
	if s == LogStuck && old != LogStuck {
		f.stuckSince, f.alerted = moment{f.now()}, false
	}
	f.mu.Unlock()
	if s == LogStuck && old != LogStuck && f.Log != nil {
		f.Log.Warn("the hub cannot follow the config log and keeps the view it has")
	}
}

// PollLog reads the entries after the last one seen and gives them to the roll and the observers. A feed that started while the log
// waited begins here, once the log is written.
func (f *Feed) PollLog(ctx context.Context) {
	f.mu.Lock()
	after, hash, started, begun := f.last, f.lastHash, f.started, f.begun
	f.mu.Unlock()
	if !started {
		return
	}
	if !begun {
		f.resume(ctx)
		return
	}
	for {
		rctx, cancel := context.WithTimeout(ctx, readTimeout)
		rows, err := f.St.HubLogHeads(rctx, after, pollPage)
		cancel()
		if err != nil {
			if f.Log != nil {
				f.Log.Warn("log poll failed")
			}
			return
		}
		for _, h := range rows {
			if f.Before != nil {
				if err := f.Before(ctx, h, true); err != nil {
					f.mu.Lock()
					f.last, f.lastHash = after, hash
					f.mu.Unlock()
					if replaced(err) {
						f.reload(ctx)
						return
					}
					if f.Log != nil {
						f.Log.Warn("log view could not read an entry")
					}
					return
				}
			}
			f.Roll.Written(h.Seq, h.Class)
			for _, fn := range f.OnEntry {
				fn(h)
			}
			after, hash = h.Seq, h.Hash
		}
		f.mu.Lock()
		f.last, f.lastHash = after, hash
		f.mu.Unlock()
		if len(rows) > 0 {
			f.setState(LogFollowing)
		}
		if len(rows) < pollPage {
			return
		}
	}
}

// PollHead looks at the head of the log with the 5 s tick: a log that was emptied, went back or was written again up to the same
// seq has no new entry to show it (5.5 item 6). It also raises the alert of a feed that stays stuck.
func (f *Feed) PollHead(ctx context.Context) {
	f.alertStuck()
	// last is read before the head: an entry written between the two reads only makes the head higher than what was read here,
	// never lower.
	f.mu.Lock()
	begun, last, lastHash := f.begun, f.last, f.lastHash
	f.mu.Unlock()
	if !begun {
		return
	}
	h, _, err := f.latest(ctx)
	if err != nil {
		return
	}
	switch {
	case h.Seq < last:
		f.judge(ctx)
	case h.Seq > last:
		// New entries: PollLog reads them and says whether they can be followed.
	case last != 0:
		if len(lastHash) != 0 && !bytes.Equal(h.Hash, lastHash) {
			f.judge(ctx) // the seq is back and the entry is not the one the hub is at
			return
		}
		f.setState(LogFollowing)
	default:
		// An empty log is a new panel, or one whose restore is under way.
		if wanted, err := f.wanted(ctx); err == nil {
			if wanted {
				f.setState(LogWaiting)
			} else {
				f.setState(LogFollowing)
			}
		}
	}
}

func (f *Feed) alertStuck() {
	f.mu.Lock()
	due := f.state == LogStuck && !f.alerted && f.now().Sub(f.stuckSince.t) >= StuckAlertAfter
	f.mu.Unlock()
	if !due || f.Stuck == nil || !f.Stuck() {
		return
	}
	f.mu.Lock()
	f.alerted = true
	f.mu.Unlock()
}

func (f *Feed) order(ctx context.Context) {
	if !f.Begun() {
		return // a feed that waits tells the roll nothing
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	m, err := f.St.HubMembership(rctx)
	if err != nil {
		return
	}
	f.Roll.SetOrder(hubroll.Order(m))
}

// PollFree reads the free DNS switch once.
func (f *Feed) PollFree(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	enabled, ver, err := f.St.HubFreeDNS(rctx)
	if err != nil {
		return // the last read stands: a lost read can only leave the floor where it was
	}
	f.mu.Lock()
	prevOff, prevVer, prevOK := f.freeOff, f.freeVer, f.freeOK
	f.freeOff, f.freeVer, f.freeOK = !enabled, ver, true
	f.mu.Unlock()
	if !enabled && prevOK && (!prevOff || prevVer != ver) && f.OnFreeOff != nil {
		f.OnFreeOff(ver)
	}
}

// FreeOn says the switch has been read and is on, for the version re-check of a Heartbeat (SC 5.2b): a hub that has not read it yet judges
// nothing, and the first read comes within a second.
func (f *Feed) FreeOn() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.freeOK && !f.freeOff
}

// FreeOff is the version of the switch while it is off, found false while it is on or not yet read.
func (f *Feed) FreeOff() (version uint64, off bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.freeVer, f.freeOff && f.freeOK
}

// Run polls until ctx ends: the log every 500 ms, the order and the head every 5 s and the free switch every second. Each runs in its
// own goroutine, so a slow read of one never delays another's tick.
func (f *Feed) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, l := range []struct {
		every time.Duration
		fn    func(context.Context)
	}{{LogEvery, f.PollLog}, {OrderEvery, f.order}, {OrderEvery, f.PollHead}, {FreeEvery, f.PollFree}} {
		wg.Add(1)
		safego.Go(f.Log, unitCtl, func() {
			defer wg.Done()
			t := time.NewTicker(l.every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					func() {
						defer safego.Keep(f.Log, unitCtl)
						l.fn(ctx)
					}()
				}
			}
		})
	}
	wg.Wait()
}
