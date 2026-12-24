package periodic

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
)

// The DDNS pass (T-091, docs/specs/p4-nodes.md 8, P3 4.5). For each host of an Endpoint with authorize_ddns it resolves A and
// AAAA, keeps the public answers, and makes the host's authorized rows equal to them.
//
// What it will not do. A failed or empty lookup changes nothing (an outage of the resolver must not delete a tenant's
// addresses). A host with more than ddnsMaxAddrs public answers changes nothing and alerts (a name that rotates through a
// pool is not an address of one person's router). An address of the injected block-page range is counted and alerts, and
// like any other non-public answer it is never written. It does not touch an Endpoint whose authorize_ddns went off after the
// pass read it: the flag is read again under the Endpoint's row.

// ddnsMaxAddrs is the most public addresses one host may resolve to (D31).
const ddnsMaxAddrs = 20

// ddnsStale is how long a host may go without a usable answer before an alert (D31).
const ddnsStale = 24 * time.Hour

// lookupParallel bounds the lookups of one tenant that run at once.
const lookupParallel = 4

// ddnsTenantBudget is how long one tenant's lookups may take in all. A tenant whose names never answer (each costs the full
// lookup timeout) would otherwise hold the pass for minutes and starve every tenant after it. A host the budget did not reach
// was not asked, so it is neither answered nor failed: the next pass starts its lookups where this one stopped, so a long list is worked
// through over several passes and its tail is not the part that is always cut (J12-r2-5).
const ddnsTenantBudget = 30 * time.Second

type unit string

const unitLookup unit = "ddns_lookup"

func (u unit) Valid() bool { return u == unitLookup }

// answer is the outcome of one host's lookup.
type answer struct {
	addrs []netip.Addr
	err   error
	// skipped is a host the tenant's budget ended before it was answered. It changes nothing and records nothing: it was not
	// asked, which is not a failure of the name.
	skipped bool
}

// usable says the answer is one ddnsHost takes addresses from; any other is recorded as a failure of the host.
func (a answer) usable() bool {
	if a.err != nil {
		return false
	}
	public, _ := classify(a.addrs)
	return len(public) > 0 && len(public) <= ddnsMaxAddrs
}

// lookupAll resolves the hosts of the tenant, a few at a time, starting at index start and wrapping round. A lookup that panics
// is a failed one. When ctx ends first, the hosts not yet asked, and those it cut short, are skipped; next is where the following
// pass should start (0 when every host was answered), so the hosts the budget keeps reaching late are first next time.
func (r *Runner) lookupAll(ctx context.Context, work []store.DDNSWork, start int) (out []answer, next int) {
	n := len(work)
	out = make([]answer, n)
	for i := range out {
		out[i] = answer{err: errLookup, skipped: true}
	}
	if n == 0 {
		return out, 0
	}
	start = ((start % n) + n) % n
	sem := make(chan struct{}, lookupParallel)
	var wg sync.WaitGroup
	for k := 0; k < n; k++ {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		i := (start + k) % n
		wg.Add(1)
		safego.Go(r.log, unitLookup, func() {
			defer func() { <-sem; wg.Done() }()
			out[i] = answer{err: errLookup} // what stays if the lookup panics
			a, err := r.resolver.Lookup(ctx, work[i].Hostname)
			if err != nil && ctx.Err() != nil {
				out[i] = answer{err: errLookup, skipped: true} // cut short by the budget: not the name's failure
				return
			}
			out[i] = answer{addrs: a, err: err}
		})
	}
	wg.Wait()
	// A lookup that panicked stays a failure of the name; the first skipped host is where the next pass begins.
	for k := 0; k < n; k++ {
		if i := (start + k) % n; out[i].skipped && ctx.Err() != nil {
			return out, i
		}
	}
	return out, 0
}

// classify keeps the public addresses of an answer, once each and in order, and counts the injected ones. The block page that
// some networks inject for a filtered name sits in the private range 10.10.34.0/24; it says the name is filtered where the
// worker runs, not where the tenant's router is, so it is never written.
func classify(addrs []netip.Addr) (public []netip.Addr, injected int) {
	for _, a := range addrs {
		a = a.Unmap()
		switch netclass.ClassOf(a) {
		case netclass.Public:
			public = append(public, a)
		case netclass.Injected:
			injected++
		}
	}
	slices.SortFunc(public, netip.Addr.Compare)
	return slices.Compact(public), injected
}

// DDNS runs one pass over the tenants. A pass that runs out of its time resumes after its last tenant next time, so a large
// install is worked through over several passes and no tenant is always the one left out.
func (r *Runner) DDNS(ctx context.Context) error {
	if r.resolver == nil {
		return nil
	}
	r.mu.Lock()
	after := r.ddnsAfter
	r.mu.Unlock()
	last, complete, err := r.walkTenants(ctx, after, r.ddnsTenant)
	r.mu.Lock()
	if complete {
		r.ddnsAfter = uuid.Nil
	} else {
		r.ddnsAfter = last
	}
	r.mu.Unlock()
	return err
}

// hostAlertSpec is an alert a tenant's pass wants raised once its transactions are done.
type hostAlertSpec struct {
	reason   Reason
	endpoint uuid.UUID
	host     uuid.UUID
}

// ddnsWriteMargin is the time a tenant's writes are given after its lookups: a tenant is begun only when the pass has its whole
// lookup budget and this left, so a pass that ends does so between tenants and not inside one (J12-r3-5).
const ddnsWriteMargin = 10 * time.Second

// errOutOfTime says a pass has too little time left to begin another tenant. It is not a failure of the job.
var errOutOfTime = errors.New("periodic: the pass is out of time")

// hasRoom says whether ctx has time for one more tenant.
func hasRoom(ctx context.Context, need time.Duration) bool {
	dl, ok := ctx.Deadline()
	return !ok || time.Until(dl) >= need
}

func (r *Runner) ddnsTenant(ctx context.Context, tenant uuid.UUID) error {
	if !hasRoom(ctx, r.tenantBudget+ddnsWriteMargin) {
		return errOutOfTime
	}
	var work []store.DDNSWork
	if err := r.db.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (err error) {
		work, err = tx.DDNSWork()
		return err
	}); err != nil {
		return err
	}
	if len(work) == 0 {
		return nil
	}
	r.mu.Lock()
	start := r.ddnsStart[tenant]
	r.mu.Unlock()
	lctx, cancel := context.WithTimeout(ctx, r.tenantBudget)
	answers, next := r.lookupAll(lctx, work, start)
	cancel()
	var alerts []hostAlertSpec
	var errs []error
	// The work is in Endpoint order: one transaction per Endpoint, under its row.
	for lo := 0; lo < len(work); {
		hi := lo
		for hi < len(work) && work[hi].Endpoint == work[lo].Endpoint {
			hi++
		}
		a, err := r.ddnsEndpoint(ctx, tenant, work[lo:hi], answers[lo:hi])
		alerts = append(alerts, a...)
		if err != nil {
			errs = append(errs, err)
		}
		lo = hi
	}
	// Where the next pass starts its lookups is kept only once this pass's answers are written: a pass cut short before its
	// writes has used nothing of them, and the hosts it asked would otherwise not be asked again for a round (J12-r3-5).
	if ctx.Err() == nil {
		r.mu.Lock()
		if next == 0 {
			delete(r.ddnsStart, tenant)
		} else {
			r.ddnsStart[tenant] = next
		}
		r.mu.Unlock()
	}
	// One open alert of a reason per tenant: the Endpoint and host in its params are the first that raised it. A tenant makes
	// hosts at will and a name it controls decides these answers, so a key per host would let it fill the admin list.
	raised := map[Reason]bool{}
	for _, a := range alerts {
		if raised[a.reason] {
			continue
		}
		raised[a.reason] = true
		params, err := closed.NewParams(hostAlert{Reason: a.reason, Tenant: tenant, Endpoint: a.endpoint, Host: a.host})
		if err != nil {
			continue
		}
		r.raise(ctx, "warning", closed.NewKey(a.reason, closed.ID(tenant)), params)
	}
	return errors.Join(errs...)
}

// ddnsEndpoint applies the answers of one Endpoint's hosts in one transaction. The Endpoint's row is taken first, which is
// what keeps the pass from deadlocking with a claim route and an authorized delete on the same Endpoint (P3 3.7 step 5).
func (r *Runner) ddnsEndpoint(ctx context.Context, tenant uuid.UUID, hosts []store.DDNSWork, answers []answer) ([]hostAlertSpec, error) {
	var alerts []hostAlertSpec
	ep := hosts[0].Endpoint
	err := r.db.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		alerts = alerts[:0] // a retried transaction starts over
		found, err := tx.EndpointsLock([]uuid.UUID{ep})
		if err != nil || len(found) != 1 {
			return err
		}
		flags, ok, err := tx.DDNSFlags(ep)
		if err != nil || !ok || !flags.Authorize {
			return err
		}
		// The hosts the Endpoint has now: one the tenant deleted since the work was read is skipped (J12-r1-5).
		current, err := tx.DDNSHostIDs(ep)
		if err != nil {
			return err
		}
		changed, waiting := false, false
		// The hosts whose answer cannot be used go first: DDNSHandOver gives no address to a host whose last lookup failed, so every
		// failure of this pass is on record before a row changes hands. In the Endpoint's own order a name that failed now but not
		// last pass would take the address over and, never answering again, keep it.
		for _, usable := range []bool{false, true} {
			for i, h := range hosts {
				if answers[i].skipped || answers[i].usable() != usable || !slices.Contains(current, h.Host) {
					continue
				}
				c, d, a, err := r.ddnsHost(tx, tenant, flags, h, answers[i])
				if err != nil {
					return err
				}
				changed = changed || c
				waiting = waiting || d
				alerts = append(alerts, a...)
			}
		}
		if changed {
			// The authorized prefixes of the Endpoint are in its record (a DDNS host makes no claim, D82).
			return store.MarkDirty(tx, store.AggregateEndpointSet, tenant)
		}
		return nil
	})
	return alerts, err
}

// ddnsHost makes one host's rows equal to its public answers. It says whether it changed what the nodes serve.
func (r *Runner) ddnsHost(tx store.Tx, tenant uuid.UUID, flags store.DDNSFlags, h store.DDNSWork, a answer) (changed, deferred bool, alerts []hostAlertSpec, err error) {
	// deferred is set below when an address waits for claim budget: its host then keeps the claims it has.
	ep := h.Endpoint
	spec := func(reason Reason) hostAlertSpec { return hostAlertSpec{reason: reason, endpoint: ep, host: h.Host} }
	fail := func(why store.DDNSFailure) (bool, bool, []hostAlertSpec, error) {
		if err := tx.DDNSRecordFailed(ep, h.Host, why); err != nil {
			return false, false, nil, err
		}
		since := h.CreatedAt
		if h.LastResolvedAt != nil {
			since = *h.LastResolvedAt
		}
		if why == store.DDNSTooMany {
			return false, false, []hostAlertSpec{spec(ReasonDDNSMany)}, nil
		}
		if appclock.Now().Sub(since) > ddnsStale {
			return false, false, []hostAlertSpec{spec(ReasonDDNSStale)}, nil
		}
		return false, false, nil, nil
	}

	if a.err != nil {
		return fail(store.DDNSLookup)
	}
	if len(a.addrs) == 0 {
		return fail(store.DDNSEmpty)
	}
	public, injected := classify(a.addrs)
	if injected > 0 {
		alerts = append(alerts, spec(ReasonDDNSInject))
	}
	if len(public) == 0 {
		c, d, more, err := fail(noPublicFailure(r.resolver))
		return c, d, append(alerts, more...), err
	}
	if len(public) > ddnsMaxAddrs {
		c, d, more, err := fail(store.DDNSTooMany)
		return c, d, append(alerts, more...), err
	}

	texts := make([]string, len(public))
	for i, p := range public {
		texts[i] = p.String()
	}
	// D82 (P3 4.6): a DDNS host feeds Authorized IPs only. It makes no Plain DNS claim, because a DDNS name can point at any address;
	// a router whose address changes presses the claim link of its Endpoint from its scheduler (P3 7.5, the script line).
	kept := make([]string, 0, len(public))
	for _, p := range public {
		wrote, err := tx.DDNSInsert(ep, h.Host, p.String())
		if err != nil {
			return false, false, nil, err
		}
		changed = changed || wrote
		kept = append(kept, p.String())
	}
	// A row whose address another name of the Endpoint still answers with is that name's from now on, so it is not stale.
	if _, err := tx.DDNSHandOver(ep, h.Host, texts); err != nil {
		return false, false, nil, err
	}
	stale, err := tx.DDNSStale(ep, h.Host, texts)
	if err != nil {
		return false, false, nil, err
	}
	// While a claim waits for budget the host keeps the IPv4 rows it has (it holds its last claim), but never more than the
	// cap in all, so a name that rotates through addresses cannot grow the table: the newest rows stay (J12-r1-9).
	room := ddnsMaxAddrs - len(public)
	var drop []uuid.UUID
	for i := len(stale) - 1; i >= 0; i-- {
		if deferred && stale[i].IsIPv4 && room > 0 {
			room--
			continue
		}
		drop = append(drop, stale[i].ID)
	}
	if len(drop) > 0 {
		// The one delete method: it refuses the last row of an Endpoint that requires authorized addresses. The new rows
		// went in first, so it refuses only when the host's answer was entirely rows the Endpoint already held from another
		// source.
		w, err := tx.AuthorizedDelete(ep, drop)
		if err != nil {
			return false, false, nil, err
		}
		if w.Yes() {
			changed = true
		}
	}
	if err := tx.DDNSRecordOK(ep, h.Host, kept, ""); err != nil {
		return false, false, nil, err
	}
	return changed, deferred, alerts, nil
}

// noPublicFailure is what a host is recorded as when its answer held no public address. A resolver that reads the machine's own
// sources (HostLocal) may have answered with the address of a panel service, so it says no_address like a name that does not
// exist; a tenant must not tell the two apart by reading last_error (J12-r1-18).
func noPublicFailure(res Resolver) store.DDNSFailure {
	if hl, ok := res.(interface{ HostLocal() bool }); ok && hl.HostLocal() {
		return store.DDNSEmpty
	}
	return store.DDNSNoPublic
}
