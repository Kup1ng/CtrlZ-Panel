package periodic

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The daily cleanup of clients and addresses (docs/specs/p5-analytics.md 7.5, T-261, T-265, T-266).
//
// Why it walks hours and not days. "Not seen for N days" is only true if the hub could have heard of a sighting during those
// days. A hub that was down, or a node whose activity stream was cut, hides sightings, and a cleanup that counted that time would
// remove a device that was in use. So the job counts only covered hours (the hub's own five-minute checks, spec 5.5) and walks back
// from the last full hour until it has passed N x 24 of them; that point is T(N). An hour that was not covered is passed and
// not counted, so a deploy moves the point back by its own length and stops nothing. More than 24 such hours in a row, or
// too few rows to reach the point, mean the hub cannot vouch for the period, and that N removes nothing today.

const (
	// cleanupMinChecks is how many of the twelve checks of an hour must have found every stream whole for the hour to count.
	cleanupMinChecks = 10
	// cleanupMaxGap is the longest run of uncovered hours the walk accepts (D31).
	cleanupMaxGap = 24
	// cleanupHistory is how far back the hub keeps coverage rows (the sweep of 7.6 removes older ones).
	cleanupHistory = 400 * 24 * time.Hour
	// cleanupPerEndpoint and cleanupPerTenant are the caps of one run (D31): rows removed, clients and addresses together.
	cleanupPerEndpoint = 500
	cleanupPerTenant   = 2000
	// cleanupPage is how many rows one transaction removes, so a tenant with a backlog meets no statement timeout.
	cleanupPage = 100
	// cleanupNotice is the kind of the notification a run that removed something writes.
	cleanupNotice = "cleanup_done"
)

// cleanupPoint is T(n): the start of the hour at which the walk back from the last full hour has passed n x 24 covered hours.
// ok is false when the walk meets a gap of more than cleanupMaxGap hours in a row or reaches oldest first: the job of that n
// then removes nothing. checks gives the number of checks of an hour (zero for an hour with no row).
func cleanupPoint(checks func(hour time.Time) int, lastFull, oldest time.Time, n int) (time.Time, bool) {
	need := n * 24
	covered, gap := 0, 0
	for h := lastFull; !h.Before(oldest); h = h.Add(-time.Hour) {
		if checks(h) >= cleanupMinChecks {
			covered, gap = covered+1, 0
			if covered == need {
				return h, true
			}
			continue
		}
		gap++
		if gap > cleanupMaxGap {
			return time.Time{}, false
		}
	}
	return time.Time{}, false
}

// cleanupPoints are the five points of one run, computed once from one read of the coverage and shared by every tenant.
type cleanupPoints map[int]time.Time

func (p cleanupPoints) of(days *int) (time.Time, bool) {
	if days == nil {
		return time.Time{}, false
	}
	t, ok := p[*days]
	return t, ok
}

// cleanupDay is what the runner remembers of today's runs. The job is retried every tick of the runner until a run returns clean,
// and each retry is a new Cleanup call: without a memory the caps of D31 (500 per Endpoint, 2,000 per tenant) would hold per
// attempt and not per day, a tenant with a backlog would be emptied by the retries a failing neighbour causes, and the notice
// would tell only the first attempt's count. The memory is the process's own and lasts the UTC day; a restart forgets it, which
// costs one more cap for the tenants it forgets and nothing else, because every removal repeats its whole predicate.
type cleanupDay struct {
	day string
	// done are the tenants a run went through without an error: a repeat of the day skips them.
	done map[uuid.UUID]bool
	// tenants and endpoints count what today's runs removed, so a tenant that failed half way goes on from its count.
	tenants   map[uuid.UUID]*cleanupTally
	endpoints map[uuid.UUID]int
}

type cleanupTally struct{ clients, addresses int }

func (d *cleanupDay) tally(tenant uuid.UUID) *cleanupTally {
	t := d.tenants[tenant]
	if t == nil {
		t = &cleanupTally{}
		d.tenants[tenant] = t
	}
	return t
}

// today is the memory of the UTC day of now, started afresh when the day has changed. Cleanup is the only caller, and the runner
// never runs a job twice at once, so it needs no lock.
func (r *Runner) today(now time.Time) *cleanupDay {
	day := now.Format("2006-01-02")
	if r.cleanupToday == nil || r.cleanupToday.day != day {
		r.cleanupToday = &cleanupDay{day: day, done: map[uuid.UUID]bool{}, tenants: map[uuid.UUID]*cleanupTally{}, endpoints: map[uuid.UUID]int{}}
	}
	return r.cleanupToday
}

// Cleanup is the daily job. It runs per tenant, one transaction per page, and a tenant that fails does not stop the others.
func (r *Runner) Cleanup(ctx context.Context) error {
	now := r.now().UTC()
	r.flushUnfinished(ctx, now)
	today := r.today(now)
	lastFull := now.Truncate(time.Hour).Add(-time.Hour)
	oldest := lastFull.Add(-cleanupHistory)
	var hours map[time.Time]int
	if err := r.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		hours, err = g.CoverageHours(oldest, lastFull.Add(time.Hour))
		return err
	}); err != nil {
		return err
	}
	// Keyed by the second, not by the time value: two equal instants may differ in location or encoding and miss each other as map keys.
	byUnix := make(map[int64]int, len(hours))
	for h, n := range hours {
		byUnix[h.Unix()] = n
	}
	points := cleanupPoints{}
	for _, n := range store.CleanupDayValues() {
		if t, ok := cleanupPoint(func(h time.Time) int { return byUnix[h.Unix()] }, lastFull, oldest, n); ok {
			points[n] = t
		}
	}
	if len(points) == 0 {
		return nil // the hub cannot vouch for any period: nothing is removed today
	}

	var errs []error
	after := uuid.Nil
	for ctx.Err() == nil {
		var page []store.CleanupTenant
		if err := r.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
			page, err = g.CleanupTenants(after, r.page)
			return err
		}); err != nil {
			return errors.Join(append(errs, err)...)
		}
		for _, t := range page {
			if ctx.Err() != nil {
				break
			}
			if today.done[t.ID] {
				after = t.ID
				continue
			}
			if err := r.cleanupTenant(ctx, t, points, today); err != nil {
				if ctx.Err() == nil {
					errs = append(errs, err)
				}
			} else {
				today.done[t.ID] = true
			}
			after = t.ID
		}
		if len(page) < r.page {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return err // a daily job that was cut short is not done for the day
	}
	return errors.Join(errs...)
}

// cleanupBudget counts what a run has removed, against the caps.
type cleanupBudget struct {
	tenant int
}

func (b *cleanupBudget) left(endpoint int) int {
	return min(cleanupPerEndpoint-endpoint, cleanupPerTenant-b.tenant)
}

func (r *Runner) cleanupTenant(ctx context.Context, t store.CleanupTenant, points cleanupPoints, today *cleanupDay) error {
	clientAt, clientOK := points.of(t.ClientDays)
	ipAt, ipOK := points.of(t.IPDays)
	if !clientOK && !ipOK {
		return nil
	}
	var endpoints []store.CleanupEndpoint
	if err := r.db.WithTenant(ctx, t.ID, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (err error) {
		endpoints, err = tx.CleanupEndpoints()
		return err
	}); err != nil {
		return err
	}
	tally := today.tally(t.ID)
	budget := cleanupBudget{tenant: tally.clients + tally.addresses}
	var errs []error
	for _, ep := range endpoints {
		if budget.left(0) <= 0 {
			break
		}
		// An Endpoint whose activity entries the hub dropped after the point cannot say what was seen, so it is left out of
		// that job (spec 5.5, 7.5); the others go on.
		if clientOK && !lossyAfter(ep, clientAt) {
			n, err := r.cleanupClients(ctx, t.ID, ep, clientAt, budget.left(today.endpoints[ep.ID]))
			today.endpoints[ep.ID] += n
			budget.tenant += n
			tally.clients += n
			if err != nil {
				errs = append(errs, err)
			}
		}
		if ipOK && !lossyAfter(ep, ipAt) && budget.left(today.endpoints[ep.ID]) > 0 {
			n, err := r.cleanupAddresses(ctx, t.ID, ep, ipAt, budget.left(today.endpoints[ep.ID]))
			today.endpoints[ep.ID] += n
			budget.tenant += n
			tally.addresses += n
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		// Not finished: the notice waits for the run that is, so it tells the whole day's count and not the first attempt's.
		return errors.Join(errs...)
	}
	if tally.clients+tally.addresses > 0 {
		return r.noticeCleanup(ctx, t.ID, today.day, *tally)
	}
	return nil
}

// noticeCleanup writes the one cleanup_done notice of a tenant's day. The key makes it one a day, so a second worker or a repeat
// of the run tells nobody twice.
func (r *Runner) noticeCleanup(ctx context.Context, tenant uuid.UUID, day string, tally cleanupTally) error {
	params, err := json.Marshal(map[string]int{"clients": tally.clients, "addresses": tally.addresses})
	if err != nil {
		return err
	}
	return r.db.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		_, err := tx.NoticeOnce(cleanupNotice, "info", "cleanup:"+day, params)
		return err
	})
}

// flushUnfinished tells the tenants whose day ended without a clean run what the job removed from them in it (C4-r2-3). The
// notice of a tenant waits for its clean run so that it carries the whole day's count; a tenant that never had one (an
// Endpoint that fails on every attempt, the run budget that cuts it short) would otherwise lose its notice when the memory
// starts the next day, and its users would see rows gone with no word. A failure here is logged and not retried: the notice is
// a courtesy and the next day's run must not wait for it. The memory of the ended day is dropped, so that the next attempt does
// not tell it again.
func (r *Runner) flushUnfinished(ctx context.Context, now time.Time) {
	prev := r.cleanupToday
	if prev == nil || prev.day == now.Format("2006-01-02") {
		return
	}
	for tenant, tally := range prev.tenants {
		if prev.done[tenant] || tally.clients+tally.addresses == 0 {
			continue
		}
		if err := r.noticeCleanup(ctx, tenant, prev.day, *tally); err != nil {
			if ctx.Err() != nil {
				return // shutting down: the memory stays for the next attempt of a worker that goes on
			}
			r.log.Warn("cleanup notice of an unfinished day failed", logattr.Enum("error_class", errClass(err)))
		}
	}
	r.cleanupToday = nil
}

// FlushCleanupDay is what the schedule runs at the start of every attempt of the cleanup job, before the lease is asked for
// (C4-r3-2). Every worker races for the lease at midnight, and the one that holds yesterday's counts may lose the race and not
// run the job again for days, or be restarted first. Telling the tenants needs no lease: the notice key makes it one a tenant a
// day, so two workers that tell the same day write one row.
func (r *Runner) FlushCleanupDay(ctx context.Context) {
	r.flushUnfinished(ctx, r.now().UTC())
}

func lossyAfter(ep store.CleanupEndpoint, at time.Time) bool {
	return ep.LossyAt != nil && ep.LossyAt.After(at)
}

// cleanupClients removes the Endpoint's idle auto clients, a page a transaction, and returns how many it removed. Clients come
// first in the lock order (P3 3.7), then the Endpoint's row, then the mark.
func (r *Runner) cleanupClients(ctx context.Context, tenant uuid.UUID, ep store.CleanupEndpoint, before time.Time, room int) (int, error) {
	total := 0
	for room-total > 0 {
		limit := min(cleanupPage, room-total)
		n := 0
		err := r.db.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
			n = 0 // a retried transaction starts over
			if n, err = tx.CleanupClientsDelete(ep.ID, before, limit); err != nil || n == 0 {
				return err
			}
			if _, err = tx.EndpointsLock([]uuid.UUID{ep.ID}); err != nil {
				return err
			}
			return store.MarkDirty(tx, store.AggregateEndpointSet, tenant)
		})
		if err != nil {
			return total, err
		}
		total += n
		if n < limit {
			break
		}
	}
	return total, nil
}

// cleanupAddresses removes the Endpoint's idle addresses, a page a transaction, and returns how many it removed. The Endpoint's
// row is taken first, as every writer of its authorized rows does (P3 3.7 step 5), and the one delete method of the module
// does the rest of rule 2 of P3 5: it never takes the last row of an Endpoint that requires authorized addresses.
func (r *Runner) cleanupAddresses(ctx context.Context, tenant uuid.UUID, ep store.CleanupEndpoint, before time.Time, room int) (int, error) {
	total := 0
	after := uuid.Nil
	for room-total > 0 {
		limit := min(cleanupPage, room-total)
		var removed, read int
		next := after
		err := r.db.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
			removed, read, next = 0, 0, after // a retried transaction starts over
			found, err := tx.EndpointsLock([]uuid.UUID{ep.ID})
			if err != nil || len(found) != 1 {
				return err // the Endpoint is gone, and its rows with it
			}
			cands, err := tx.CleanupAddresses(ep.ID, before, after, limit)
			if err != nil || len(cands) == 0 {
				return err
			}
			read = len(cands)
			next = cands[len(cands)-1].ID
			ids := make([]uuid.UUID, 0, len(cands))
			newest := -1
			for i, c := range cands {
				ids = append(ids, c.ID)
				if newest < 0 || c.Seen.After(cands[newest].Seen) {
					newest = i
				}
			}
			if ep.Require {
				// The delete refuses a batch that would leave the Endpoint with no row. When this page is every row it has, hold
				// back the one seen last, so the rest still go.
				all, err := tx.AuthorizedCount(ep.ID)
				if err != nil {
					return err
				}
				if all == len(ids) {
					ids = append(ids[:newest], ids[newest+1:]...)
				}
			}
			if len(ids) == 0 {
				return nil
			}
			w, err := tx.AuthorizedDelete(ep.ID, ids)
			if err != nil || !w.Yes() {
				return err // a loss means the rows moved under us; the next run looks again
			}
			removed = len(ids)
			return store.MarkDirty(tx, store.AggregateEndpointSet, tenant)
		})
		if err != nil {
			return total, err
		}
		total += removed
		after = next
		if read < limit {
			break
		}
	}
	return total, nil
}
