package acme

import (
	"context"
	"time"
)

// The class `certificate` of update_status (5.10 item 7). The update engine skips the class: what it says is known here only, from
// the rows the planner reads. Its alerts are the cert_* ones of plan.go and never update_failed or update_stale, which would say
// the same fact a second time.

// statusGate is the part of the settings whose change the row should show at once and not a minute later.
type statusGate struct {
	enabled bool
	ca      CA
}

// classStatus judges the row once a minute, after an order and after a write of an account, and the store writes it only when a
// value differs. It reads again instead of using what the planner read, because the order of this pass may have changed it.
func (i *Issuer) classStatus(ctx context.Context, st Settings) error {
	now := i.now()
	gate := statusGate{enabled: st.Enabled, ca: st.CA}
	if !i.lastStatus.IsZero() && gate == i.statusGate && now.Sub(i.lastStatus) < OrderCheck {
		return nil
	}
	// Set before the reads, as the sweep does: a store that fails is asked again in a minute and not at every tick.
	i.lastStatus, i.statusGate = now, gate
	d, err := i.cfg.Store.Domains(ctx)
	if err != nil {
		return err
	}
	rows, err := i.cfg.Store.CertRows(ctx)
	if err != nil {
		return err
	}
	revs, err := i.cfg.Store.Revocations(ctx, now.Add(-revocationsBack))
	if err != nil {
		return err
	}
	accounts, err := i.cfg.Store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	// As long as orders are kept, and not the planner's week: a failure with no success after it must not leave the row by ageing
	// while nothing new is ordered.
	recent, err := i.cfg.Store.RecentOrders(ctx, now.Add(-OrderKeep))
	if err != nil {
		return err
	}
	next := i.judgeClass(st, d, rows, revs, accounts, recent, now)
	if !i.lastAsked.IsZero() {
		asked := i.lastAsked
		next.LastTryAt = &asked
	}
	return i.cfg.Store.SaveStatus(ctx, next)
}

// judgeClass is the table of 5.10 item 7, but for the last try.
func (i *Issuer) judgeClass(st Settings, d Domains, rows []CertRow, revs []Revocation, accounts []Account, recent []Order, now time.Time) ClassStatus {
	out := ClassStatus{Online: gateOpen(st, accounts, st.CA)}
	revoked := revokedSet(revs)

	stale := false
	for _, w := range wantedSets(d, st, true) { // uploaded certificates of a host with automatic issuing off too
		if level, _ := i.expiryOf(rows, revoked, w, now); level == expiryCritical {
			stale = true
		}
	}
	for _, r := range rows {
		if r.Source == SourceIssued && (out.LastOKAt == nil || r.CreatedAt.After(*out.LastOKAt)) {
			stored := r.CreatedAt
			out.LastOKAt = &stored
		}
	}

	var (
		failedAt time.Time
		failed   Code
		waiting  bool
		noCNAME  bool
	)
	for _, w := range wantedSets(d, st, false) {
		for _, o := range ordersOf(recent, w) { // newest first, tests left out
			if o.State == OrderDone {
				break // what is older was followed by a certificate
			}
			noCNAME = noCNAME || o.State.Open() && o.ErrorCode == CodeCNAMEMissing
			waiting = waiting || o.State == OrderWaitingNode
			if o.State != OrderFailed || o.FinishedAt == nil {
				continue
			}
			out.Failures++
			if o.FinishedAt.After(failedAt) {
				failedAt, failed = *o.FinishedAt, o.ErrorCode
			}
		}
	}

	account, _ := accountOf(accounts, st.CA)
	switch {
	case stale:
		out.State = ClassStale
	case !st.Enabled:
		out.State = ClassOff
	case out.Failures > 0 || account.ErrorCode != "":
		out.State = ClassFailing
	case out.LastOKAt == nil:
		out.State = ClassNever
	default:
		out.State = ClassOK
	}
	switch {
	case failed != "":
		out.LastError = failed
	case account.ErrorCode != "":
		out.LastError = account.ErrorCode
	case noCNAME:
		out.LastError = CodeCNAMEMissing // held and no failure either, and the one thing the owner has to do
	case waiting:
		out.LastError = CodeNodesNotReady // waiting is no failure, and the page should still say what for
	case st.Enabled && account.State == AccountTerms && account.AcceptedTermsURL != account.TermsURL:
		out.LastError = CodeTermsNeeded
	}
	if out.Online {
		out.NextTryAt = i.nextTry(st, d, rows, revs, recent, now)
	}
	return out
}

// nextTry is the earliest time something is to be asked for: an open order's next try, the end of a pause or a renewal point.
func (i *Issuer) nextTry(st Settings, d Domains, rows []CertRow, revs []Revocation, recent []Order, now time.Time) *time.Time {
	var next time.Time
	consider := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	revoked := revokedSet(revs)
	for _, w := range wantedSets(d, st, false) {
		mine := ordersOf(recent, w)
		if o, open := openOrder(mine); open {
			// An order in presenting or validating is being tried now and says nothing of a next time.
			if o.State == OrderQueued || o.State == OrderWaitingNode {
				if o.NextTryAt.IsZero() {
					consider(o.CreatedAt) // never held: due since it was made
				} else {
					consider(o.NextTryAt)
				}
			}
			continue
		}
		if at, ok := i.renewsAt(rows, revoked, w, d, now); ok {
			consider(at)
		} else if until := pausedUntil(mine, rows, revs, w); until.After(now) {
			consider(until)
		}
	}
	if next.IsZero() {
		return nil
	}
	return &next
}
