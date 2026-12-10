package importer

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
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

// RunChecks is the worker loop of the daily domain checks (8.5). It runs apart from the update engine on purpose: a run lasts up to an hour, and as a step
// of the engine it would hold the engine's lease and its one goroutine, so the admin's requests (6.1: answered within 15 s), an owed restore and every
// import of every class would wait for the resolver. It takes its own lease `catalog_checks`, so one worker runs it, and it ends with the context. A restart
// runs it at once, which asks only the domains not asked in 7 days.
func (c *Catalog) RunChecks(ctx context.Context) error {
	t := time.NewTicker(checksPoll)
	defer t.Stop()
	asked := false
	for {
		now := c.cfg.Now()
		if last := c.lastChecks.Load(); asked || last == 0 || now.Sub(time.Unix(0, last)) >= 24*time.Hour {
			c.lastChecks.Store(now.UnixNano())
			if err := c.checkDomains(ctx); err != nil && ctx.Err() == nil && c.cfg.Log != nil {
				c.cfg.Log.Error("catalogue domain checks failed", logattr.TypeName("error_type", err))
			}
		}
		asked = false
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		case <-c.nudge:
			asked = true
		}
	}
}

// nudgeChecks asks RunChecks to run now. One pending ask is all it keeps.
func (c *Catalog) nudgeChecks() {
	select {
	case c.nudge <- struct{}{}:
	default:
	}
}

// checkDomains is the daily check of 8.5, under the lease `catalog_checks`: it asks about a seventh of the service domains, the ones not asked for 7
// days, oldest first, 20 a second and for at most an hour; what is left comes first the next day. Any answer is `alive` (a filtered name exists too).
// An empty answer is NXDOMAIN or no address at all: the first one is remembered as `unknown` with its time, a second one at least 6 days after the first
// makes the domain `dead`, and a later answer makes it `alive` again. A failed lookup is a timeout and changes nothing. No table changes.
func (c *Catalog) checkDomains(ctx context.Context) error {
	if c.cfg.Resolver == nil {
		return nil
	}
	var got bool
	if err := c.do(ctx, func(tx Tx) (err error) {
		got, err = tx.LeaseTake(checkLeaseName, c.cfg.Holder, int(checkBudget/time.Second)+300)
		return err
	}); err != nil || !got {
		return err
	}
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
