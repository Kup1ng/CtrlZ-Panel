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
	MaskedPurges(ctx context.Context, limit int) ([]store.PurgeRow, error)
	// Access reads the retention and floors of a tenant; ok is false for a tenant that is gone.
	Access(ctx context.Context, tenant uuid.UUID) (store.PurgeAccess, bool, error)
	JudgedFrom(ctx context.Context) ([]store.IngestJudged, error)
	Applied(ctx context.Context, tenant, id uuid.UUID, applied, floor time.Time) error
	Mask(ctx context.Context, tenant, id uuid.UUID, at, used time.Time) (bool, error)
	Done(ctx context.Context, tenant, id uuid.UUID, at time.Time) error
	DeleteDone(ctx context.Context, before time.Time) (int, error)
	// Alert raises an alert of the kind once, until an admin acknowledges it.
	Alert(ctx context.Context, kind AlertKind, id uuid.UUID) error

	DeletingTenants(ctx context.Context, after uuid.UUID, limit int) ([]store.DeletingTenant, error)
	PurgeSeqSet(ctx context.Context, tenant uuid.UUID) (bool, error)
	AccountPurgeOpen(ctx context.Context, tenant uuid.UUID, before, raised time.Time) error
	TenantPurge(ctx context.Context, tenant uuid.UUID) (deleted, held bool, err error)
}

// Part is the janitor's view of one partition of an aggregate table that holds lightweight-deleted rows (system.parts, grouped).
type Part struct {
	Table       string
	PartitionID string
	Bytes       uint64
	// MinTime is the earliest time of the partition's rows; TTLEnd is when the last of them expires (zero: unknown).
	MinTime time.Time
	TTLEnd  time.Time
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

	mu sync.Mutex
	// nightDone is the Tehran date a night finished cleanly, nightTried when it last tried and failed.
	nightDone  string
	nightTried time.Time
	// seqSeen is when this process first saw each purge_seq set. The database holds no time of it, so a restart starts the wait of
	// 7.4 (b) again, which can only make it longer.
	seqSeen map[uuid.UUID]time.Time
}

// New returns a Janitor.
func New(c Config) (*Janitor, error) {
	if c.Store == nil || c.Log == nil {
		return nil, errors.New("worker analytics: store and log are required")
	}
	j := &Janitor{st: c.Store, ch: c.CH, log: c.Log, holder: c.Holder, now: appclock.Or(c.Now), poll: c.Poll, tick: c.Tick, seqSeen: map[uuid.UUID]time.Time{}}
	if j.holder == "" {
		j.holder = uuid.NewString()
	}
	if j.poll <= 0 {
		j.poll = 5 * time.Second
	}
	if j.tick <= 0 {
		j.tick = 10 * time.Minute
	}
	return j, nil
}

type jobName string

const (
	jobNight   jobName = "analytics_janitor"
	jobAccount jobName = "account_purge"
)

func (jobName) Valid() bool { return true }

// Run runs both jobs until ctx ends. Each has its own goroutine, so a night that waits on a mutation never holds back the account
// job, and each attempt keeps its own panic.
func (j *Janitor) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, jb := range []struct {
		name jobName
		run  func(context.Context)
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

func (j *Janitor) attempt(ctx context.Context, name jobName, run func(context.Context)) {
	defer safego.Keep(j.log, name)
	if ctx.Err() != nil {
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
	run(ctx)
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

func (j *Janitor) nightTick(ctx context.Context) {
	if j.ch == nil {
		return
	}
	now := j.now()
	date, end, in := nightWindow(now)
	if !in {
		return
	}
	j.mu.Lock()
	skip := j.nightDone == date || (!j.nightTried.IsZero() && now.Sub(j.nightTried) < retryAfterFailure)
	j.mu.Unlock()
	if skip {
		return
	}
	nctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	err := j.Night(nctx)
	j.mu.Lock()
	defer j.mu.Unlock()
	if err != nil {
		j.nightTried = now
		if ctx.Err() == nil {
			j.log.Warn("analytics removal failed", logattr.Enum("error_class", errClass(err)))
		}
		return
	}
	j.nightDone, j.nightTried = date, time.Time{}
}

func (j *Janitor) accountTick(ctx context.Context) {
	if err := j.AccountStep(ctx); err != nil && ctx.Err() == nil {
		j.log.Warn("account purge failed", logattr.Enum("error_class", errClass(err)))
	}
}
