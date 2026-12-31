package acme

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// Renewal (5.4): every minute, for each wanted name set, an order is made when the choice rule finds nothing that is still
// before its renewal point. The same pass retires what has ended, reads ARI once a day and keeps the alerts.

// wanted is one name set of 5.1: a certificate per live zone, one of the panel and claim hosts, and one of the admin host, each while its switch is on.
type wanted struct {
	kind certcheck.Kind
	zone string
	// host is the site of a panel or admin set, the one the choice rule judges it by; names are all the names an order of it carries.
	host  string
	names []string
	key   string // the alert key of 6.6
	// beside is the panel host when the set is the claim page's, which is judged for its alerts and never ordered on its own: the
	// panel's order carries its name.
	beside string
}

func (w wanted) scope() certcheck.Scope {
	if w.kind == certcheck.Wildcard {
		return certcheck.Scope{Zones: []string{w.zone}}
	}
	return certcheck.Scope{Host: w.host}
}

// touches says the row serves the site of the set: the zone's three names, or the host alone. An uploaded certificate that names the
// panel host and not the claim host does not satisfy the panel's name set, and is still the one that serves the panel.
func (w wanted) touches(r CertRow) bool {
	if w.kind == certcheck.Wildcard {
		return coversSet(r, w)
	}
	ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
	return err == nil && certcheck.CoversHost(ch[0].DNSNames, w.host)
}

// wantedSets lists the name sets. For orders only the hosts whose automatic switch is on are wanted; for the alerts of an
// uploaded certificate every host that is set is (5.4: "uploaded ones too").
func wantedSets(d Domains, st Settings, forAlerts bool) []wanted {
	var out []wanted
	for _, z := range d.LiveZones {
		out = append(out, wanted{kind: certcheck.Wildcard, zone: z, names: certcheck.ZoneNames(z), key: alertKey(certcheck.Wildcard, z, d)})
	}
	if d.PanelHost != "" && (forAlerts || st.AutoPanel) {
		out = append(out, wanted{kind: certcheck.Panel, host: d.PanelHost, names: certcheck.HostNames(certcheck.Panel, d.PanelHost), key: string(certcheck.Panel)})
	}
	if d.PanelHost != "" && forAlerts {
		claim := certcheck.ClaimHost(d.PanelHost)
		out = append(out, wanted{kind: certcheck.Panel, host: claim, names: []string{claim}, key: keyClaim, beside: d.PanelHost})
	}
	if d.AdminHost != "" && (forAlerts || st.AutoAdmin) {
		out = append(out, wanted{kind: certcheck.Admin, host: d.AdminHost, names: certcheck.HostNames(certcheck.Admin, d.AdminHost), key: string(certcheck.Admin)})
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

// revocationsBack is how far back the planner and the class row read finished revocations: as far as the longest pause a
// revocation ends (pausedUntil). With less, a pause that a revocation had lifted would come back when the request left the list.
const revocationsBack = AfterIssuePause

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

// renewsAt is the rule of 5.4 read both ways: the set needs no order while the choice rule accepts a row outside certificate_revocations that names
// every host of a panel or admin set and is before its renewal point, and at is the latest such point, the time it needs one. So an uploaded row has
// its successor before it ends, and a fresh issued row beside a longer uploaded one is enough. The row the owner chose does not count: the issuer goes
// on renewing behind a choice, so that going back to automatic needs no wait (5.11 item 3).
func (i *Issuer) renewsAt(rows []CertRow, revoked map[uuid.UUID]bool, w wanted, d Domains, now time.Time) (at time.Time, ok bool) {
	chosen := d.Chosen(w.kind).ID
	for _, r := range rows {
		if r.Kind != w.kind || r.State != "active" || revoked[r.ID] || chosen != nil && *chosen == r.ID || (w.kind != certcheck.Wildcard && !coversSet(r, w)) {
			continue
		}
		ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
		if err != nil {
			continue
		}
		point := renewalPoint(ch[0].NotBefore, ch[0].NotAfter, r.ARIStart)
		if !now.Before(point) || !point.After(at) {
			continue
		}
		one := []certcheck.Row{{ID: r.ID, State: "active", ChainPEM: r.ChainPEM}}
		if _, _, pass := certcheck.Choose(one, w.kind, w.scope(), now, certcheck.Options{Roots: i.cfg.Roots}); pass {
			at, ok = point, true
		}
	}
	return at, ok
}

// due says the set needs an order now.
func (i *Issuer) due(rows []CertRow, revoked map[uuid.UUID]bool, w wanted, d Domains, now time.Time) bool {
	_, ok := i.renewsAt(rows, revoked, w, d, now)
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
	revs, err := i.cfg.Store.Revocations(ctx, now.Add(-revocationsBack))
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
	errs = append(errs, i.closeGone(ctx, wantedSets(d, st, true)))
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
		if _, open := openOrder(mine); open || !i.due(rows, revoked, w, d, now) {
			continue
		}
		if now.Before(pausedUntil(mine, rows, revs, w)) {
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

// openOrder is the newest order of the list that has not ended.
func openOrder(orders []Order) (Order, bool) {
	for _, o := range orders {
		if o.State.Open() {
			return o, true
		}
	}
	return Order{}, false
}

// pausedUntil is when the planner may next make an order for a set whose orders are mine, zero when nothing holds it back:
// ReorderFloor after a done one, 6 hours after a failed one, far under the CA's limit of 5 failures an hour for one name, and AfterIssuePause after one that failed with
// acme_result_invalid. That code only comes after the CA has issued (order.go), so it is a failure that cost a public certificate,
// and a persistent fault retried by the clock would issue two certificates every pause until the CA's duplicate-certificate limit
// locked the real renewal out (5.8). A row of the set that was revoked since ends each of these pauses.
//
// ReorderFloor holds only while the certificate of that done order is still in service. It is there for a certificate that is
// due again at once; one that was retired, revoked or deleted is a different matter, and a floor over it would leave the set
// with no public certificate for a day.
func pausedUntil(mine []Order, rows []CertRow, revs []Revocation, w wanted) time.Time {
	var doneAt, failedAt, issuedFailedAt time.Time
	var doneCert *uuid.UUID
	for _, o := range mine {
		if o.State == OrderDone && o.FinishedAt != nil && o.FinishedAt.After(doneAt) {
			doneAt, doneCert = *o.FinishedAt, o.CertID
		}
		if o.State != OrderFailed || o.FinishedAt == nil {
			continue
		}
		if o.FinishedAt.After(failedAt) {
			failedAt = *o.FinishedAt
		}
		if o.ErrorCode == CodeResultInvalid && o.FinishedAt.After(issuedFailedAt) {
			issuedFailedAt = *o.FinishedAt
		}
	}
	var until time.Time
	hold := func(from time.Time, d time.Duration) {
		if from.IsZero() || revokedSince(rows, revs, w, from) {
			return
		}
		if end := from.Add(d); end.After(until) {
			until = end
		}
	}
	if inService(rows, revokedSet(revs), doneCert) {
		hold(doneAt, ReorderFloor)
	}
	hold(failedAt, FailurePause)
	hold(issuedFailedAt, AfterIssuePause)
	return until
}

// inService says the row is there, active and not being revoked.
func inService(rows []CertRow, revoked map[uuid.UUID]bool, id *uuid.UUID) bool {
	if id == nil || revoked[*id] {
		return false
	}
	for _, r := range rows {
		if r.ID == *id {
			return r.State == "active"
		}
	}
	return false
}

// dueAtOnce says the set is due and the certificate of its newest done order, still in force, reached its renewal point within
// ReorderFloor of being issued: the panel's clock or the CA's renewal window is wrong. Only a young order counts, because a CA
// may move the window of an old certificate into the past to have it replaced, and that is an ordinary renewal. Young is twice
// the floor, so the alert does not close and open again between the floor running out and the next order.
func (i *Issuer) dueAtOnce(mine []Order, rows []CertRow, revoked map[uuid.UUID]bool, w wanted, d Domains, now time.Time) bool {
	var newest Order
	for _, o := range mine {
		if o.State == OrderDone && o.FinishedAt != nil && o.CertID != nil && (newest.FinishedAt == nil || o.FinishedAt.After(*newest.FinishedAt)) {
			newest = o
		}
	}
	if newest.FinishedAt == nil || now.Sub(*newest.FinishedAt) >= 2*ReorderFloor || !i.due(rows, revoked, w, d, now) {
		return false
	}
	for _, r := range rows {
		if r.ID != *newest.CertID || r.State != "active" || revoked[r.ID] {
			continue
		}
		ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
		return err == nil && renewalPoint(ch[0].NotBefore, ch[0].NotAfter, r.ARIStart).Before(newest.FinishedAt.Add(ReorderFloor))
	}
	return false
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
		if r, ok := byID[rv.CertID]; ok && r.Kind == w.kind && rv.CreatedAt.After(t) && w.touches(r) {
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
	} else {
		scopes = hostScopes(r.Kind, names, d)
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

// hostScopes are the sites of a panel or admin certificate that the leaf's names cover: what a later row has to serve before it
// stands in for this one. For the panel kind that is the claim host too.
func hostScopes(kind certcheck.Kind, names []string, d Domains) []certcheck.Scope {
	h := d.Host(kind)
	if h == "" {
		return nil
	}
	var out []certcheck.Scope
	for _, n := range certcheck.HostNames(kind, h) {
		if certcheck.CoversHost(names, n) {
			out = append(out, certcheck.Scope{Host: n})
		}
	}
	return out
}

// refreshARI reads the renewal information of the active issued rows once a day (5.4). It needs the account of the row's CA to
// be ready, and a CA with no ARI changes nothing.
func (i *Issuer) refreshARI(ctx context.Context, st Settings, accounts []Account, rows []CertRow, now time.Time) error {
	if !st.Enabled {
		return nil // with the switch off no CA is asked anything no person asked for (5.10 item 5)
	}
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

// certAlerts keeps the alerts of 5.4 and 5.6 for each name set: renewal failing or held for 24 hours, the row that ends last at a third and at a sixth
// of its lifetime left (which replace P4's 14 days for every row Choose picks, uploaded ones too), an order waiting for a node, and the row the apply
// step would pick not picked up for 26 hours. The worker closes its own when the condition is gone (3.2 item 8).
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

	// The sets that are ordered for: only those can be ordered again and again.
	ordered := map[string]bool{}
	if st.Enabled {
		for _, w := range wantedSets(d, st, false) {
			ordered[w.key+" "+w.zone] = true
		}
	}

	for _, w := range wantedSets(d, st, true) {
		level, row := i.expiryOf(rows, revoked, w, now)
		version := ""
		if row != uuid.Nil {
			version = row.String()
		}
		switch level {
		case expiryCritical:
			raise("critical", AlertCritical, w.key, version, "")
			closeAlert(AlertExpiring, w.key)
		case expiryNear:
			raise("warning", AlertExpiring, w.key, version, "")
			closeAlert(AlertCritical, w.key)
		default:
			closeAlert(AlertExpiring, w.key)
			closeAlert(AlertCritical, w.key)
		}
		if w.kind != certcheck.Wildcard {
			if late, is := i.applyLate(rows, revoked, w, d, now); is {
				raise("warning", AlertApplyLate, w.key, late.String(), "")
			} else {
				closeAlert(AlertApplyLate, w.key)
			}
		}
		if w.beside != "" {
			continue // no order is made for the claim host alone, so the order alerts are the panel set's
		}
		mine := ordersOf(recent, w)
		// A failure after the CA issued is raised at once: it holds the set for a week (AfterIssuePause), so waiting a day
		// for the alert would hide a fault the operator has to fix.
		// So is a certificate that is due again as soon as it is issued (ReorderFloor): it needs a person as much.
		if t, code, failing := failingSince(mine); failing && (now.Sub(t) >= RenewFailedAfter || code == CodeResultInvalid) {
			raise("warning", AlertRenewFailed, w.key, "", code)
		} else if o, open := openOrder(mine); open && o.ErrorCode == CodeCNAMEMissing && now.Sub(o.CreatedAt) >= RenewFailedAfter {
			// An order held for its CNAME never fails, so failingSince does not see it (5.11 item 2).
			raise("warning", AlertRenewFailed, w.key, "", CodeCNAMEMissing)
		} else if ordered[w.key+" "+w.zone] && i.dueAtOnce(mine, rows, revoked, w, d, now) {
			raise("warning", AlertRenewFailed, w.key, "", "")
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

// expiry is how near a name set is to having no valid certificate.
type expiry uint8

const (
	expiryFine expiry = iota
	expiryNear
	expiryCritical
)

// expiryOf judges one set, for its alerts and for the class row alike (5.4, 5.10 items 6 and 7): a third of the lifetime left of the row that ends
// last is near, a sixth is critical, and row is that one. The owner's choice is not asked: a chosen certificate near its end is no alarm while an
// issued one stands ready (5.11 item 6). With no row for the site, the level is critical while an ended row of the set has not been replaced, and row
// is that one: the alert must not end at the moment the certificate does, and Choose picks nothing from then on.
//
// The claim page's set speaks only where it differs from the panel's: one row for both hosts is the panel set's to report. With a row for the panel
// host and none for the claim host it is critical with no row, since every claim link press then fails on TLS and no other alert says so.
func (i *Issuer) expiryOf(rows []CertRow, revoked map[uuid.UUID]bool, w wanted, now time.Time) (level expiry, row uuid.UUID) {
	cand := choiceRows(rows, w.kind, revoked)
	last, res, ok := certcheck.Choose(cand, w.kind, w.scope(), now, certcheck.Options{Roots: i.cfg.Roots})
	var panel certcheck.Row
	served := false
	if w.beside != "" {
		panel, _, served = certcheck.Choose(cand, w.kind, certcheck.Scope{Host: w.beside}, now, certcheck.Options{Roots: i.cfg.Roots})
	}
	if !ok {
		if ended, is := endedRow(rows, revoked, w, now); is {
			return expiryCritical, ended
		}
		if served {
			return expiryCritical, uuid.Nil
		}
		return expiryFine, uuid.Nil
	}
	if served && panel.ID == last.ID {
		return expiryFine, uuid.Nil
	}
	life, left := res.NotAfter.Sub(res.NotBefore), res.NotAfter.Sub(now)
	switch {
	case left <= life/6:
		return expiryCritical, last.ID
	case left <= life/3:
		return expiryNear, last.ID
	}
	return expiryFine, last.ID
}

// endedRow is the ended row of a set that nothing has replaced: active, not being revoked, serving the set's site and past
// its not_after. The newest end wins, so the alert names the row the owner would look at.
func endedRow(rows []CertRow, revoked map[uuid.UUID]bool, w wanted, now time.Time) (uuid.UUID, bool) {
	var best uuid.UUID
	var end time.Time
	for _, r := range rows {
		if r.Kind != w.kind || r.State != "active" || revoked[r.ID] {
			continue
		}
		ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
		if err != nil || now.Before(ch[0].NotAfter) || !w.touches(r) {
			continue
		}
		if ch[0].NotAfter.After(end) {
			best, end = r.ID, ch[0].NotAfter
		}
	}
	return best, !end.IsZero()
}

// slot is the public host a web set is judged at.
func (w wanted) slot() Slot {
	switch {
	case w.kind == certcheck.Admin:
		return SlotAdmin
	case w.beside != "":
		return SlotClaim
	}
	return SlotPanel
}

// applyLate is the row the host of a web set should serve by now and does not: the one the apply step would pick, with the owner's choice, recorded on
// no run for more than ApplyLate (5.11 item 6). The time counts from the latest of the row's creation, the last change of the choice and the end of a
// choice, so that a row the owner just chose, or one that only now takes over, is not late at once. The claim page's set is silent where the same row
// is late at the panel host: the panel's alert says it.
func (i *Issuer) applyLate(rows []CertRow, revoked map[uuid.UUID]bool, w wanted, d Domains, now time.Time) (uuid.UUID, bool) {
	choice := d.Chosen(w.kind)
	in := choiceRows(rows, w.kind, revoked)
	var since time.Time
	if choice.At != nil {
		since = *choice.At
	}
	for n := range in {
		if choice.ID == nil || in[n].ID != *choice.ID {
			continue
		}
		in[n].Preferred = true
		if ch, err := certcheck.ParseChain([]byte(in[n].ChainPEM)); err == nil {
			if ended := ch[0].NotAfter.Add(-certcheck.ChoiceEnds); !now.Before(ended) && ended.After(since) {
				since = ended
			}
		}
	}
	pick, _, ok := certcheck.Choose(in, w.kind, w.scope(), now, certcheck.Options{Roots: i.cfg.Roots})
	if applied := d.Applied(w.slot()); !ok || applied != nil && *applied == pick.ID {
		return uuid.Nil, false
	}
	if w.beside != "" {
		panel, _, served := certcheck.Choose(in, w.kind, certcheck.Scope{Host: w.beside}, now, certcheck.Options{Roots: i.cfg.Roots})
		if applied := d.Applied(SlotPanel); served && panel.ID == pick.ID && (applied == nil || *applied != pick.ID) {
			return uuid.Nil, false
		}
	}
	from := createdOf(rows, pick.ID)
	if since.After(from) {
		from = since
	}
	return pick.ID, now.Sub(from) > ApplyLate
}

// alertKeys are the keys a name set can have (6.6).
func alertKeys() []string {
	return []string{string(certcheck.Wildcard), keyWildcardPrev, string(certcheck.Panel), keyClaim, string(certcheck.Admin)}
}

// closeGone closes the alerts of a key that no name set has: wildcard_prev after a transition, a host that was cleared
// (5.10 item 6). Nothing else would close them, because every other close is made for a set. It runs at the start of a run
// and when the list of such keys changes; a close that fails leaves it to run again.
func (i *Issuer) closeGone(ctx context.Context, sets []wanted) error {
	live := map[string]bool{}
	for _, w := range sets {
		live[w.key] = true
	}
	var gone []string
	for _, k := range alertKeys() {
		if !live[k] {
			gone = append(gone, k)
		}
	}
	sig := strings.Join(gone, ",")
	if i.goneClosed && sig == i.gone {
		return nil
	}
	var errs []error
	for _, k := range gone {
		// cert_revoke_pending is not here: processRevocations closes it for every key that has nothing pending.
		for _, kind := range []string{AlertExpiring, AlertCritical, AlertApplyLate, AlertRenewFailed, AlertWaitingNode, AlertCAAMissing} {
			errs = append(errs, i.cfg.Store.Close(ctx, kind, k))
		}
	}
	err := errors.Join(errs...)
	if err == nil {
		i.goneClosed, i.gone = true, sig
	}
	return err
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
