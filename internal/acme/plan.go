package acme

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// Renewal (5.4): every minute, for each wanted name set, an order is made when the choice rule finds nothing that is still
// before its renewal point. The same pass retires what has ended, reads ARI once a day and keeps the alerts.

// wanted is one name set of 5.1: a certificate per live zone, and one for each host whose switch is on.
type wanted struct {
	kind  certcheck.Kind
	zone  string
	names []string
	key   string // the alert key of 6.6
}

func (w wanted) scope(d Domains) certcheck.Scope {
	if w.kind == certcheck.Wildcard {
		return certcheck.Scope{Zones: []string{w.zone}}
	}
	return certcheck.Scope{Host: d.Host(w.kind)}
}

// wantedSets lists the name sets. For orders only the hosts whose automatic switch is on are wanted; for the alerts of an
// uploaded certificate every host that is set is (5.4: "uploaded ones too").
func wantedSets(d Domains, st Settings, forAlerts bool) []wanted {
	var out []wanted
	for _, z := range d.LiveZones {
		out = append(out, wanted{kind: certcheck.Wildcard, zone: z, names: certcheck.ZoneNames(z), key: alertKey(certcheck.Wildcard, z, d)})
	}
	if d.PanelHost != "" && (forAlerts || st.AutoPanel) {
		out = append(out, wanted{kind: certcheck.Panel, names: []string{d.PanelHost}, key: string(certcheck.Panel)})
	}
	if d.AdminHost != "" && (forAlerts || st.AutoAdmin) {
		out = append(out, wanted{kind: certcheck.Admin, names: []string{d.AdminHost}, key: string(certcheck.Admin)})
	}
	return out
}

// renewalPoint is half of the leaf's lifetime, or ari_start when the CA gave an earlier one. Half, not a third, because a
// 90-day certificate then survives 45 days without international internet (5.4).
func renewalPoint(notBefore, notAfter time.Time, ari *time.Time) time.Time {
	p := notBefore.Add(notAfter.Sub(notBefore) / 2)
	if ari != nil && ari.Before(p) {
		return *ari
	}
	return p
}

// revokedSet is the ids of the rows named in certificate_revocations and not done.
func revokedSet(revs []Revocation) map[uuid.UUID]bool {
	m := map[uuid.UUID]bool{}
	for _, r := range revs {
		if r.DoneAt == nil {
			m[r.CertID] = true
		}
	}
	return m
}

func choiceRows(rows []CertRow, kind certcheck.Kind, revoked map[uuid.UUID]bool) []certcheck.Row {
	var out []certcheck.Row
	for _, r := range rows {
		if r.Kind == kind && r.State == "active" {
			out = append(out, certcheck.Row{ID: r.ID, State: r.State, ChainPEM: r.ChainPEM, Revoked: revoked[r.ID]})
		}
	}
	return out
}

// due is the rule of 5.4: Choose finds nothing among the rows outside certificate_revocations that are before their renewal
// point. So an uploaded row has its successor before it ends, and a fresh issued row beside a longer uploaded one is enough.
func (i *Issuer) due(rows []CertRow, revoked map[uuid.UUID]bool, w wanted, d Domains, now time.Time) bool {
	var cand []certcheck.Row
	for _, r := range rows {
		if r.Kind != w.kind || r.State != "active" || revoked[r.ID] {
			continue
		}
		ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
		if err != nil {
			continue
		}
		if !now.Before(renewalPoint(ch[0].NotBefore, ch[0].NotAfter, r.ARIStart)) {
			continue
		}
		cand = append(cand, certcheck.Row{ID: r.ID, State: "active", ChainPEM: r.ChainPEM})
	}
	_, _, ok := certcheck.Choose(cand, w.kind, w.scope(d), now, certcheck.Options{Roots: i.cfg.Roots})
	return !ok
}

// plan is the once-a-minute pass.
func (i *Issuer) plan(ctx context.Context, st Settings) error {
	now := i.now()
	if !i.lastPlan.IsZero() && now.Sub(i.lastPlan) < OrderCheck {
		return nil
	}
	i.lastPlan = now
	d, err := i.cfg.Store.Domains(ctx)
	if err != nil {
		return err
	}
	rows, err := i.cfg.Store.CertRows(ctx)
	if err != nil {
		return err
	}
	revs, err := i.cfg.Store.Revocations(ctx, now.Add(-RevokeRetry))
	if err != nil {
		return err
	}
	accounts, err := i.cfg.Store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	recent, err := i.cfg.Store.RecentOrders(ctx, now.Add(-7*24*time.Hour))
	if err != nil {
		return err
	}
	revoked := revokedSet(revs)
	var errs []error
	errs = append(errs, i.retireEnded(ctx, rows, d, now, revoked))
	errs = append(errs, i.refreshARI(ctx, st, accounts, rows, now))
	errs = append(errs, i.certAlerts(ctx, st, d, rows, revs, recent, now))
	if gateOpen(st, accounts, st.CA) {
		errs = append(errs, i.makeOrders(ctx, st, d, rows, revs, recent, now))
	}
	return errors.Join(errs...)
}

// makeOrders creates the due orders. No order is made while one of the set is open, nor within 6 hours of a failed one of
// the set, far under the CA's limit of 5 failures an hour for one name, unless a row of the set was revoked since.
func (i *Issuer) makeOrders(ctx context.Context, st Settings, d Domains, rows []CertRow, revs []Revocation, recent []Order, now time.Time) error {
	revoked := revokedSet(revs)
	var errs []error
	for _, w := range wantedSets(d, st, false) {
		mine := ordersOf(recent, w)
		open, failedAt, issuedFailedAt := false, time.Time{}, time.Time{}
		for _, o := range mine {
			if o.State.Open() {
				open = true
			}
			if o.State == OrderFailed && o.FinishedAt != nil && o.FinishedAt.After(failedAt) {
				failedAt = *o.FinishedAt
			}
			// acme_result_invalid only comes after the CA has issued (order.go), so it is the code of a failure that cost
			// a public certificate.
			if o.State == OrderFailed && o.ErrorCode == CodeResultInvalid && o.FinishedAt != nil && o.FinishedAt.After(issuedFailedAt) {
				issuedFailedAt = *o.FinishedAt
			}
		}
		if open || !i.due(rows, revoked, w, d, now) {
			continue
		}
		if !failedAt.IsZero() && now.Sub(failedAt) < FailurePause && !revokedSince(rows, revs, w, failedAt) {
			continue
		}
		// A failure after issuance is not retried by the clock: a persistent fault would issue two certificates every
		// pause, and the CA's duplicate-certificate limit would lock the real renewal out (5.8).
		if !issuedFailedAt.IsZero() && now.Sub(issuedFailedAt) < AfterIssuePause && !revokedSince(rows, revs, w, issuedFailedAt) {
			continue
		}
		purpose := PurposeIssue
		for _, r := range rows {
			if r.State == "active" && r.Source == SourceIssued && r.Kind == w.kind && coversSet(r, w) {
				purpose = PurposeRenew
				break
			}
		}
		_, err := i.cfg.Store.CreateOrder(ctx, NewOrder{Kind: w.kind, Purpose: purpose, Names: w.names})
		if err != nil && !errors.Is(err, ErrOrderOpen) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ordersOf are the orders of one set that are not tests: a test never stands in the way of a real order (3.2 item 2).
func ordersOf(orders []Order, w wanted) []Order {
	var out []Order
	for _, o := range orders {
		if o.Kind == w.kind && o.Purpose != PurposeTest && sameNames(o.Names, w.names) {
			out = append(out, o)
		}
	}
	return out
}

func coversSet(r CertRow, w wanted) bool {
	ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
	if err != nil {
		return false
	}
	return sameNames(ch[0].DNSNames, w.names) || len(ch[0].DNSNames) > 0 && covers(ch[0].DNSNames, w.names)
}

func covers(sans, want []string) bool {
	for _, n := range want {
		if !certcheck.CoversHost(sans, n) {
			return false
		}
	}
	return true
}

// revokedSince says a row of the set was named in certificate_revocations after the time.
func revokedSince(rows []CertRow, revs []Revocation, w wanted, t time.Time) bool {
	byID := map[uuid.UUID]CertRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	for _, rv := range revs {
		if r, ok := byID[rv.CertID]; ok && r.Kind == w.kind && rv.CreatedAt.After(t) && coversSet(r, w) {
			return true
		}
	}
	return false
}

// retireEnded retires an issued row past not_after only when a row with a later not_after that passes the row check covers its
// names, or when they belong to no zone or host of domain_settings, so a wrong panel clock retires nothing that is still
// needed (5.4).
func (i *Issuer) retireEnded(ctx context.Context, rows []CertRow, d Domains, now time.Time, revoked map[uuid.UUID]bool) error {
	var errs []error
	for _, r := range rows {
		if r.State != "active" || r.Source != SourceIssued {
			continue
		}
		ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
		if err != nil || now.Before(ch[0].NotAfter) {
			continue
		}
		if !i.successorCovers(r, ch[0].NotAfter, rows, revoked, d, now) {
			continue
		}
		if err := i.cfg.Store.SetCertState(ctx, r.ID, "retired"); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// successorCovers is the retirement condition for one ended row: every zone or host it covers has a later row that passes the
// check, or it covers none.
func (i *Issuer) successorCovers(r CertRow, end time.Time, rows []CertRow, revoked map[uuid.UUID]bool, d Domains, now time.Time) bool {
	ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
	if err != nil {
		return false
	}
	names := ch[0].DNSNames
	var others []CertRow
	for _, o := range rows {
		if o.ID != r.ID {
			others = append(others, o)
		}
	}
	var scopes []certcheck.Scope
	if r.Kind == certcheck.Wildcard {
		for _, z := range d.LiveZones {
			if certcheck.CoversZone(names, z) {
				scopes = append(scopes, certcheck.Scope{Zones: []string{z}})
			}
		}
	} else if h := d.Host(r.Kind); h != "" && certcheck.CoversHost(names, h) {
		scopes = append(scopes, certcheck.Scope{Host: h})
	}
	if len(scopes) == 0 {
		return true // belongs to no zone or host of domain_settings
	}
	for _, sc := range scopes {
		_, res, ok := certcheck.Choose(choiceRows(others, r.Kind, revoked), r.Kind, sc, now, certcheck.Options{Roots: i.cfg.Roots})
		if !ok || !res.NotAfter.After(end) {
			return false
		}
	}
	return true
}

// refreshARI reads the renewal information of the active issued rows once a day (5.4). It needs the account of the row's CA to
// be ready, and a CA with no ARI changes nothing.
func (i *Issuer) refreshARI(ctx context.Context, st Settings, accounts []Account, rows []CertRow, now time.Time) error {
	var errs []error
	for _, r := range rows {
		if r.State != "active" || r.Source != SourceIssued || r.ACMECA == "" {
			continue
		}
		if last, ok := i.lastARI[r.ID]; ok && now.Sub(last) < ARICheck {
			continue
		}
		a, ok := accountOf(accounts, r.ACMECA)
		if !ok || a.State != AccountReady || a.DeactivateRequested != nil {
			continue
		}
		i.lastARI[r.ID] = now
		key, err := i.openAccountKey(a)
		if err != nil {
			continue
		}
		sess, err := i.cfg.Connector.Session(ctx, a.CA, key, a.KidURL, nil)
		if err != nil {
			continue
		}
		at, ok, err := sess.RenewalStart(ctx, r.ChainPEM)
		if err != nil || !ok {
			continue
		}
		if err := i.cfg.Store.SetARIStart(ctx, r.ID, at); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// certAlerts keeps the alerts of 5.4 and 5.6 for each name set: renewal failing for 24 hours, a chosen row at a third and at
// a sixth of its lifetime left (which replace P4's 14 days for every row Choose picks, uploaded ones too), an order waiting
// for a node, and a chosen row the apply step has not picked up for 26 hours. The worker closes its own when the condition
// is gone (3.2 item 8).
func (i *Issuer) certAlerts(ctx context.Context, st Settings, d Domains, rows []CertRow, revs []Revocation, recent []Order, now time.Time) error {
	revoked := revokedSet(revs)
	var errs []error
	raise := func(sev, kind, key, version string, code Code) {
		p := map[string]string{"key": key}
		if version != "" {
			p["version"] = version
		}
		if code != "" {
			p["code"] = string(code)
		}
		errs = append(errs, i.cfg.Store.Raise(ctx, sev, kind, key, p))
	}
	closeAlert := func(kind, key string) { errs = append(errs, i.cfg.Store.Close(ctx, kind, key)) }

	for _, w := range wantedSets(d, st, true) {
		chosen, res, ok := certcheck.Choose(choiceRows(rows, w.kind, revoked), w.kind, w.scope(d), now, certcheck.Options{Roots: i.cfg.Roots})
		switch {
		case !ok:
			closeAlert(AlertExpiring, w.key)
			closeAlert(AlertCritical, w.key)
			closeAlert(AlertApplyLate, w.key)
		default:
			life, left := res.NotAfter.Sub(res.NotBefore), res.NotAfter.Sub(now)
			switch {
			case left <= life/6:
				raise("critical", AlertCritical, w.key, chosen.ID.String(), "")
				closeAlert(AlertExpiring, w.key)
			case left <= life/3:
				raise("warning", AlertExpiring, w.key, chosen.ID.String(), "")
				closeAlert(AlertCritical, w.key)
			default:
				closeAlert(AlertExpiring, w.key)
				closeAlert(AlertCritical, w.key)
			}
			if w.kind != certcheck.Wildcard {
				applied := d.AppliedPanelCert
				if w.kind == certcheck.Admin {
					applied = d.AppliedAdminCert
				}
				if (applied == nil || *applied != chosen.ID) && now.Sub(createdOf(rows, chosen.ID)) > ApplyLate {
					raise("warning", AlertApplyLate, w.key, chosen.ID.String(), "")
				} else {
					closeAlert(AlertApplyLate, w.key)
				}
			}
		}
		mine := ordersOf(recent, w)
		// A failure after the CA issued is raised at once: it holds the set for a week (AfterIssuePause), so waiting a day
		// for the alert would hide a fault the operator has to fix.
		if t, code, failing := failingSince(mine); failing && (now.Sub(t) >= RenewFailedAfter || code == CodeResultInvalid) {
			raise("warning", AlertRenewFailed, w.key, "", code)
		} else {
			closeAlert(AlertRenewFailed, w.key)
		}
		waiting := false
		for _, o := range mine {
			waiting = waiting || o.State == OrderWaitingNode
		}
		if waiting {
			raise("warning", AlertWaitingNode, w.key, "", CodeNodesNotReady)
		} else {
			closeAlert(AlertWaitingNode, w.key)
		}
	}
	return errors.Join(errs...)
}

func createdOf(rows []CertRow, id uuid.UUID) time.Time {
	for _, r := range rows {
		if r.ID == id {
			return r.CreatedAt
		}
	}
	return time.Time{}
}

// failingSince reports the start of the present run of failures of a set: the oldest failed order after the newest done one.
// orders are newest first, as RecentOrders returns them. A waiting order is not a failure and does not end the run.
func failingSince(orders []Order) (since time.Time, code Code, failing bool) {
	for _, o := range orders {
		switch o.State {
		case OrderDone:
			return since, code, failing
		case OrderFailed:
			if o.FinishedAt == nil {
				continue
			}
			if !failing {
				code = o.ErrorCode
			}
			failing, since = true, *o.FinishedAt
		}
	}
	return since, code, failing
}
