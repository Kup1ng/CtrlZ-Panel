package importer

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Resolver is the one thing the domain checks of 8.5 ask of the resolver of CTRLZ_DDNS_RESOLVER (P4 8): the addresses of a name. internal/worker/periodic's
// Resolver has this method, so the worker passes its own.
type Resolver interface {
	Lookup(ctx context.Context, host string) ([]netip.Addr, error)
}

const (
	// The numbers of 8.5 (D31).
	checkRate      = 20 // asks a second
	checkBudget    = time.Hour
	checkEvery     = 7 * 24 * time.Hour
	deadAfter      = 6 * 24 * time.Hour
	checkLeaseName = "catalog_checks"

	domAlive   = "alive"
	domDead    = "dead"
	domUnknown = "unknown"
)

// checksPoll is how often RunChecks looks at the clock; a run is due when a day has passed since the last one began.
const checksPoll = 10 * time.Minute

// unit names the loop for the log line of a kept panic (safego).
type unit string

const unitChecks unit = "catalog_checks"

// Valid reports membership of the closed set.
func (u unit) Valid() bool { return u == unitChecks }

// checkAsk is one ask of a check_domains request: reply gets true when a run began under the lease and false when none did. It has room for the answer, so
// the loop never waits for a reader that gave up.
type checkAsk chan<- bool

// askWait is how long a request waits for the loop to say whether a run began; the loop reads its asks at once unless a run is in progress, which the
// request sees first (checksRunning).
const askWait = 5 * time.Second

// RunChecks is the worker loop of the daily domain checks (8.5). It runs apart from the update engine on purpose: a run lasts up to an hour, and as a step
// of the engine it would hold the engine's lease and its one goroutine, so the admin's requests (6.1: answered within 15 s), an owed restore and every
// import of every class would wait for the resolver. It takes its own lease `catalog_checks`, so one worker runs it, and it ends with the context. A restart
// runs it at once, which asks only the domains not asked in 7 days. A pass that did not get the lease is tried again at the next poll, not in a day.
func (c *Catalog) RunChecks(ctx context.Context) error {
	t := time.NewTicker(checksPoll)
	defer t.Stop()
	var ask checkAsk
	for {
		now := c.cfg.Now()
		if last := c.lastChecks.Load(); ask != nil || last == 0 || now.Sub(time.Unix(0, last)) >= 24*time.Hour {
			if c.checksPass(ctx, ask) {
				c.lastChecks.Store(now.UnixNano())
			}
			ask = nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		case ask = <-c.nudge:
		}
	}
}

// checksPass is one pass of the loop. A panic in it (a lookup of network data, a pattern of a remote list) costs this pass and the loop goes on at its next
// tick, as Engine.pass does; it reports whether a run began under the lease. The ask, if there is one, is answered when the lease is taken, not when the run
// ends: a run lasts up to an hour.
func (c *Catalog) checksPass(ctx context.Context, ask checkAsk) (ran bool) {
	defer safego.Keep(c.cfg.Log, unitChecks)
	answered := false
	answer := func(v bool) {
		if ask != nil && !answered {
			answered = true
			ask <- v
		}
	}
	defer answer(false) // a pass that ended with no run (no lease, an error, a panic) says so
	ran, err := c.checkDomains(ctx, func() { answer(true) })
	if err != nil && ctx.Err() == nil && c.cfg.Log != nil {
		c.cfg.Log.Error("catalogue domain checks failed", logattr.TypeName("error_type", err))
	}
	return ran
}

// askChecks is a check_domains request (6.1): it answers whether a run is, or was just started, under the lease of this worker. It is false when there is
// no resolver, when another worker holds the lease, or when the loop did not take the ask in time, so the page does not say the checks ran when they did
// not (S2-r2-3, S2-r2-6). The run itself ends long after the request does.
func (c *Catalog) askChecks(ctx context.Context) bool {
	if c.cfg.Resolver == nil {
		return false
	}
	if c.checksRunning.Load() {
		return true
	}
	reply := make(chan bool, 1)
	select {
	case c.nudge <- reply:
	default:
		// An ask is already waiting, and nobody reads its answer: it may be one that timed out, and the loop may not get the lease. This request fails
		// like any with no run under way rather than say the checks ran (S2-r3-5).
		return false
	}
	select {
	case ran := <-reply:
		return ran
	case <-time.After(askWait):
		return false
	case <-ctx.Done():
		return false
	}
}

// checkDomains is the daily check of 8.5, under the lease `catalog_checks`: it asks about a seventh of the service domains, the ones not asked for 7
// days, oldest first, 20 a second and for at most an hour; what is left comes first the next day. Any answer is `alive` (a filtered name exists too).
// An empty answer is NXDOMAIN or no address at all: the first one is remembered as `unknown` with its time, a second one at least 6 days after the first
// makes the domain `dead`, and a later answer makes it `alive` again. A failed lookup is a timeout and changes nothing. No table changes.
func (c *Catalog) checkDomains(ctx context.Context, started func()) (ran bool, err error) {
	if c.cfg.Resolver == nil {
		return false, nil
	}
	var got bool
	if err := c.do(ctx, func(tx Tx) (err error) {
		got, err = tx.LeaseTake(checkLeaseName, c.cfg.Holder, int(checkBudget/time.Second)+300)
		return err
	}); err != nil || !got {
		return false, err
	}
	c.checksRunning.Store(true)
	started()
	defer func() {
		c.checksRunning.Store(false)
		// The lease is let go by renewing it for a second, as there is no release: another worker (or this one after a restart) need not wait for the
		// budget and five minutes after a run that ended early. WithoutCancel, because a stop is the usual end.
		_ = c.do(context.WithoutCancel(ctx), func(tx Tx) error {
			_, err := tx.LeaseTake(checkLeaseName, c.cfg.Holder, 1)
			return err
		})
	}()
	return true, c.runChecks(ctx)
}

// runChecks is the work of a run, with the lease held.
func (c *Catalog) runChecks(ctx context.Context) error {
	var now time.Time
	var due []store.CatalogDomainCheck
	if err := c.do(ctx, func(tx Tx) error {
		var err error
		if now, err = tx.CatalogNow(); err != nil {
			return err
		}
		doms, err := tx.CatalogServiceDomainsAll()
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		var patterns []string
		for _, d := range doms {
			if d.Kind == "domain" || d.Kind == "full" {
				if !seen[d.Pattern] {
					seen[d.Pattern] = true
					patterns = append(patterns, d.Pattern)
				}
			}
		}
		slices.Sort(patterns)
		// A base brings the first state of a new domain: a row that is unknown and never asked, which the slice takes first.
		for i := 0; i < len(patterns); i += store.MaxCatalogBatch {
			if err := tx.CatalogDomainChecksSeed(patterns[i:min(i+store.MaxCatalogBatch, len(patterns))]); err != nil {
				return err
			}
		}
		n := len(patterns)/7 + 1
		due, err = tx.CatalogDomainChecksDueRows(n)
		return err
	}); err != nil {
		return err
	}
	deadline := c.cfg.Now().Add(checkBudget)
	tick := time.NewTicker(time.Second / checkRate)
	defer tick.Stop()
	for _, r := range due {
		if r.CheckedAt != nil && now.Sub(*r.CheckedAt) < checkEvery {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		if c.cfg.Now().After(deadline) {
			return nil
		}
		addrs, err := c.cfg.Resolver.Lookup(ctx, strings.TrimPrefix(r.Pattern, "*."))
		if err != nil {
			continue // a timeout changes nothing
		}
		state := domAlive
		if len(addrs) == 0 {
			state = nextDeadState(r, now)
		}
		if err := c.do(ctx, func(tx Tx) error { return tx.CatalogDomainCheckSet(r.Pattern, state) }); err != nil {
			return err
		}
	}
	return nil
}

// nextDeadState is the state after an empty answer: dead for a domain that is dead already, or that had an empty answer at least 6 days ago (a row that
// is `unknown` with a time of its own); `unknown` for the first one, which only remembers when it was seen.
func nextDeadState(r store.CatalogDomainCheck, now time.Time) string {
	if r.State == domDead {
		return domDead
	}
	if r.State == domUnknown && r.CheckedAt != nil && now.Sub(*r.CheckedAt) >= deadAfter {
		return domDead
	}
	return domUnknown
}
