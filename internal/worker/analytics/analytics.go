// Package analytics is the worker's half of the removal of analytics data (docs/specs/p5-analytics.md 7.3, 7.4): the nightly janitor
// that deletes the rows a Clear, a decrease of retention or the end of an account has hidden, and the ten-minute job that ends an
// account whose day has passed. It is one of the four packages that may talk to ClickHouse (the reader, the hub's ingest, this one and
// the migration runner), and it does so as the user ctrlz_janitor, whose grants are ALTER DELETE on the seven tables, SELECT on the
// four columns the DELETE reads and SELECT on system.parts, system.mutations and system.disks (3.4).
//
// The tenant boundary here is the purge row: every condition a statement carries names a tenant, and an Endpoint when the purge is an
// Endpoint's Clear. Nothing in this package reads a name, a domain or an address.
package analytics

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	reader "github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Store is what the jobs read and write in Postgres. The adapter over *store.Store is NewStore; a test brings its own.
type Store interface {
	// Lease takes or renews the lease of a job for secs seconds.
	Lease(ctx context.Context, name, holder string, secs int) (bool, error)
	OpenPurges(ctx context.Context, limit int) ([]store.PurgeRow, error)
	// MaskedPurges lists the masked Clears and account purges that are not done, the latest masked first.
	MaskedPurges(ctx context.Context, limit int) ([]store.PurgeRow, error)
	// DuePurges lists the masked purges whose 31 days began at or before cutoff.
	DuePurges(ctx context.Context, cutoff time.Time, limit int) ([]store.PurgeRow, error)
	// StalePurges lists the purges that have not caught up since before (the backlog of 7.3), whatever the night read.
	StalePurges(ctx context.Context, before time.Time, limit int) ([]store.PurgeRow, error)
	// Access reads the retention and floors of a tenant; ok is false for a tenant that is gone.
	Access(ctx context.Context, tenant uuid.UUID) (store.PurgeAccess, bool, error)
	JudgedFrom(ctx context.Context) ([]store.IngestJudged, error)
	Applied(ctx context.Context, tenant, id uuid.UUID, applied, floor time.Time) error
	Mask(ctx context.Context, tenant, id uuid.UUID, at, used time.Time) (bool, error)
	// Settle records at, the first night that left nothing unrewritten (7.3), on every masked Clear and account purge that was masked at
	// or before maskedBy and has no record yet; done counts from it.
	Settle(ctx context.Context, maskedBy, at time.Time) error
	Done(ctx context.Context, tenant, id uuid.UUID, at time.Time) error
	DeleteDone(ctx context.Context, before time.Time) (int, error)
	// Alert raises an alert of the kind once, until an admin acknowledges it.
	Alert(ctx context.Context, kind AlertKind, id uuid.UUID) error

	DeletingTenants(ctx context.Context, after uuid.UUID, limit int) ([]store.DeletingTenant, error)
	PurgeSeqSet(ctx context.Context, tenant uuid.UUID) (bool, error)
	AccountPurgeOpen(ctx context.Context, tenant uuid.UUID, before, raised time.Time) error
	TenantPurge(ctx context.Context, tenant uuid.UUID) (deleted, held bool, err error)

	// The erasure record of an ending account (p7-admin-ops 5.5): ErasureNodesCleared stamps step (b), the purge of the tenant stamps (d)
	// itself in its own transaction, ErasureAnalytics stamps the analytics steps of the accounts that are purged, and ErasuresOverdue lists
	// the open ones requested over 47 days ago, after the id given.
	ErasureNodesCleared(ctx context.Context, tenant uuid.UUID, at time.Time) error
	ErasureAnalytics(ctx context.Context, at time.Time, limit int) (int, error)
	ErasuresOverdue(ctx context.Context, after uuid.UUID, limit int) ([]uuid.UUID, error)
	// ErasureOverdueAlert raises erasure_overdue for one of them and remembers it on the erasure, so the alert comes once for each erasure
	// and an acknowledgement is final.
	ErasureOverdueAlert(ctx context.Context, id uuid.UUID, at time.Time) error
}

// Part is the janitor's view of one partition of an aggregate table that holds lightweight-deleted rows (system.parts, grouped).
type Part struct {
	Table       string
	PartitionID string
	Bytes       uint64
	// MinTime is the earliest time of the partition's rows (the server gives none for agg_domain, whose bucket is a Date).
	MinTime time.Time
	// MaskedModified is the oldest modification time among the partition's parts that hold a delete mask.
	MaskedModified time.Time
}

// Disk is the free and total bytes of the data disk.
type Disk struct{ Free, Total uint64 }

// CH is what the janitor asks of ClickHouse.
type CH interface {
	// Exec runs a statement that returns no rows (a DELETE or an ALTER). Server-side parameters are named arguments.
	Exec(ctx context.Context, query string, args ...any) error
	// Mutations counts the unfinished mutations of a table of the ctrlz database and says why one of them is failing, if one is.
	Mutations(ctx context.Context, table string) (pending int, failing bool, err error)
	// MaskedParts lists the partitions of the aggregate tables that hold a delete mask.
	MaskedParts(ctx context.Context) ([]Part, error)
	Disk(ctx context.Context) (Disk, error)
}

// Config builds a Janitor.
type Config struct {
	Store  Store
	CH     CH // nil leaves the nightly removal off; the account job still runs
	Log    *slog.Logger
	Holder string
	// Now is the clock; default the application clock.
	Now func() time.Time
	// Poll is how often a running mutation is looked at; default 5 s. Tick is the period of both jobs; default 10 minutes.
	Poll, Tick time.Duration
	// StuckAfter is how long one wait for a table's mutations lasts before the night gives that table up; default mutationWait.
	StuckAfter time.Duration
}

// Janitor runs the two jobs.
type Janitor struct {
	st     Store
	ch     CH
	log    *slog.Logger
	holder string
	now    func() time.Time
	poll   time.Duration
	tick   time.Duration
	// stuckAfter bounds one wait in waitFree.
	stuckAfter time.Duration

	mu  sync.Mutex
	mem memory
}

// memory is what this process remembers between runs. It is a struct of its own and not fields of Janitor because Janitor holds a mutex
// (rule: a struct with a mutex and a clock value is a hand-written cache); this is the record the mutex guards, and none of it is a
// cache of outside state.
type memory struct {
	// nightDone is the Tehran date a night finished cleanly, nightTried when it last tried and failed.
	nightDone  string
	nightTried time.Time
	// leaseTo is the instant to which this process holds a job's lease after a clean night. The lease take of the next tick would set
	// the expiry to twenty minutes from now and shorten that hold, so while it lasts the tick does not take the lease at all (C3-r2-1).
	leaseTo map[jobName]time.Time
	// rewrites is the bytes of the mask rewrites this process asked for, was not refused and has not seen end, by table. A night
	// that gives a table up leaves its rewrite queued on the server, and the next partition of another table, tonight or later,
	// must be judged with that copy taken out of the free space (7.3). A restart forgets it: the database holds no record of one.
	rewrites map[reader.Table]uint64
	// maskDate is the Tehran date that maskSpent belongs to, and maskSpent the bytes of the mask rewrites asked for in that night. A
	// night that failed is tried again within its window (retryAfterFailure), and the 20 GiB of 7.3 are for all of those tries: each
	// starting at zero would rewrite that much again for every try. A restart forgets them, as it forgets rewrites.
	maskDate  string
	maskSpent uint64
	// seqSeen is when this process first saw each purge_seq set. The database holds no time of it, so a restart starts the wait of
	// 7.4 (b) again, which can only make it longer.
	seqSeen map[uuid.UUID]time.Time
}

// New returns a Janitor.
func New(c Config) (*Janitor, error) {
	if c.Store == nil || c.Log == nil {
		return nil, errors.New("worker analytics: store and log are required")
	}
	j := &Janitor{st: c.Store, ch: c.CH, log: c.Log, holder: c.Holder, now: appclock.Or(c.Now), poll: c.Poll, tick: c.Tick, stuckAfter: c.StuckAfter, mem: memory{seqSeen: map[uuid.UUID]time.Time{}, rewrites: map[reader.Table]uint64{}}}
	if j.holder == "" {
		j.holder = uuid.NewString()
	}
	if j.poll <= 0 {
		j.poll = 5 * time.Second
	}
	if j.tick <= 0 {
		j.tick = 10 * time.Minute
	}
	if j.stuckAfter <= 0 {
		j.stuckAfter = mutationWait
	}
	return j, nil
}

type jobName string

const (
	jobNight   jobName = "analytics_janitor"
	jobAccount jobName = "account_purge"
)

// Valid reports membership: the name is a lease name of the leases table and a label of the logs.
func (n jobName) Valid() bool { return n == jobNight || n == jobAccount }

// Run runs both jobs until ctx ends. Each has its own goroutine, so a night that waits on a mutation never holds back the account
// job, and each attempt keeps its own panic.
func (j *Janitor) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, jb := range []struct {
		name jobName
		run  func(context.Context) time.Time
	}{{jobNight, j.nightTick}, {jobAccount, j.accountTick}} {
		wg.Add(1)
		safego.Go(j.log, jb.name, func() {
			defer wg.Done()
			t := time.NewTicker(j.tick)
			defer t.Stop()
			for {
				j.attempt(ctx, jb.name, jb.run)
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})
	}
	wg.Wait()
	return nil
}

// attempt takes the lease of the job, keeps it while run goes (a night lasts up to four hours and the lease twenty minutes: without a
// renewal a second worker process would take it and run the same night beside this one), and runs the job. run returns the time until
// which the lease should be kept once it is done, or the zero time.
func (j *Janitor) attempt(ctx context.Context, name jobName, run func(context.Context) time.Time) {
	defer safego.Keep(j.log, name)
	if ctx.Err() != nil {
		return
	}
	j.mu.Lock()
	held := j.now().Before(j.mem.leaseTo[name])
	j.mu.Unlock()
	if held {
		// The lease is ours to the end of the window and this process saw the night finish: a take now would only cut the hold short
		// for a second process with an empty memory.
		return
	}
	secs := int(2 * j.tick / time.Second)
	if ok, err := j.st.Lease(ctx, string(name), j.holder, secs); err != nil {
		if ctx.Err() == nil {
			j.log.Warn("analytics lease failed", logattr.Enum("job", name), logattr.Enum("error_class", errClass(err)))
		}
		return
	} else if !ok {
		return
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := j.keepLease(rctx, cancel, name, secs)
	hold := run(rctx)
	stop()
	// A night that finished cleanly keeps its lease to the end of its window, so a second process does not run the night again from a
	// memory that has not seen it finish.
	if d := hold.Sub(j.now()); !hold.IsZero() && d > 0 && ctx.Err() == nil {
		ok, err := j.st.Lease(ctx, string(name), j.holder, int(d/time.Second)+1)
		if err != nil && ctx.Err() == nil {
			j.log.Warn("analytics lease failed", logattr.Enum("job", name), logattr.Enum("error_class", errClass(err)))
		}
		if err == nil && ok {
			j.mu.Lock()
			if j.mem.leaseTo == nil {
				j.mem.leaseTo = map[jobName]time.Time{}
			}
			j.mem.leaseTo[name] = hold
			j.mu.Unlock()
		}
	}
}

// keepLease renews the lease twice in the time it lasts and cancels the run when it finds the lease taken by another holder. It
// returns the function that stops it and waits for it to end.
func (j *Janitor) keepLease(ctx context.Context, cancel context.CancelFunc, name jobName, secs int) (stop func()) {
	kctx, end := context.WithCancel(ctx)
	done := make(chan struct{})
	safego.Go(j.log, name, func() {
		defer close(done)
		t := time.NewTicker(j.tick)
		defer t.Stop()
		for {
			select {
			case <-kctx.Done():
				return
			case <-t.C:
				ok, err := j.st.Lease(kctx, string(name), j.holder, secs)
				if err != nil {
					// The database did not answer for a moment: the run goes on, the lease has half its time left.
					if kctx.Err() == nil {
						j.log.Warn("analytics lease renewal failed", logattr.Enum("job", name), logattr.Enum("error_class", errClass(err)))
					}
					continue
				}
				if !ok && kctx.Err() == nil {
					j.log.Warn("analytics lease lost", logattr.Enum("job", name))
					cancel()
					return
				}
			}
		}
	})
	return func() { end(); <-done }
}

func errClass(err error) logattr.ErrClass {
	switch {
	case errors.Is(err, store.ErrConnection):
		return logattr.ErrConnection
	case errors.Is(err, store.ErrRetry):
		return logattr.ErrRetry
	case errors.Is(err, context.DeadlineExceeded):
		return logattr.ErrTimeout
	}
	return logattr.ErrOther
}

// The window of the nightly removal: 02:00 to 06:00 Asia/Tehran (7.3), when the reader is quietest.
const (
	windowFrom = 2
	windowTo   = 6
)

func tehran() *time.Location {
	loc, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		// The fixed offset Iran has used since 2022; the zone database is embedded by internal/analytics, so this cannot happen.
		return time.FixedZone("Asia/Tehran", 3*3600+1800)
	}
	return loc
}

// nightWindow reports whether t is inside the window, with the Tehran date and the instant the window ends.
func nightWindow(t time.Time) (date string, end time.Time, in bool) {
	l := t.In(tehran())
	end = time.Date(l.Year(), l.Month(), l.Day(), windowTo, 0, 0, 0, l.Location())
	return l.Format("2006-01-02"), end, l.Hour() >= windowFrom && l.Hour() < windowTo
}

// retryAfterFailure is how long a night waits before it tries again after a failed attempt, so a mutation that never ends is
// tried a few times a night and not every tick.
const retryAfterFailure = time.Hour

func (j *Janitor) nightTick(ctx context.Context) time.Time {
	if j.ch == nil {
		return time.Time{}
	}
	now := j.now()
	date, end, in := nightWindow(now)
	if !in {
		return time.Time{}
	}
	j.mu.Lock()
	skip := j.mem.nightDone == date || (!j.mem.nightTried.IsZero() && now.Sub(j.mem.nightTried) < retryAfterFailure)
	j.mu.Unlock()
	if skip {
		return time.Time{}
	}
	nctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	err := j.Night(nctx)
	j.mu.Lock()
	defer j.mu.Unlock()
	if err != nil {
		j.mem.nightTried = now
		if ctx.Err() == nil {
			j.log.Warn("analytics removal failed", logattr.Enum("error_class", errClass(err)))
		}
		return time.Time{}
	}
	j.mem.nightDone, j.mem.nightTried = date, time.Time{}
	return end
}

func (j *Janitor) accountTick(ctx context.Context) time.Time {
	if err := j.AccountStep(ctx); err != nil && ctx.Err() == nil {
		j.log.Warn("account purge failed", logattr.Enum("error_class", errClass(err)))
	}
	// After the purge, so an account that was purged in this run has its stamps before the overdue read (5.5, 12).
	if err := j.ErasureStep(ctx); err != nil && ctx.Err() == nil {
		j.log.Warn("erasure stamps failed", logattr.Enum("error_class", errClass(err)))
	}
	return time.Time{}
}
