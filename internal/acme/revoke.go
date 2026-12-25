package acme

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// Revocation (5.5). The admin's route inserts certificate_revocations rows; this is the worker's half. It asks the CA to revoke
// an issued row when a newer one outside certificate_revocations covers its names, or one hour after the request (D31),
// whichever is first. Only the CA's answer ends it: success or alreadyRevoked, or a refusal whose Date header is past the row's
// not_after. Anything else is asked again every 6 hours, across restarts, with cert_revoke_pending open. A revocation still
// runs behind a closed gate, with the account of the row's CA.
func (i *Issuer) processRevocations(ctx context.Context, st Settings) error {
	now := i.now()
	revs, err := i.cfg.Store.Revocations(ctx, now)
	if err != nil {
		return err
	}
	rows, err := i.cfg.Store.CertRows(ctx)
	if err != nil {
		return err
	}
	accounts, err := i.cfg.Store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	d, err := i.cfg.Store.Domains(ctx)
	if err != nil {
		return err
	}
	byID := map[uuid.UUID]CertRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	revoked := revokedSet(revs)
	pending := map[string]bool{}
	var errs []error
	for _, rv := range revs {
		if rv.DoneAt != nil {
			continue
		}
		row, ok := byID[rv.CertID]
		if !ok {
			// The read is capped (400 rows), so a row missing from it is not a row that is gone: a deleted row takes its
			// revocation with it (ON DELETE CASCADE). Nothing ends here, whatever the row was.
			pending[string(certcheck.Wildcard)] = true
			continue
		}
		key := revokeKey(row, d)
		if row.State == "revoked" || row.State == "retired" && row.Source != SourceIssued {
			// An uploaded row is done when the admin retires it, because no CA is asked for it (5.5). An issued row ends
			// only by the CA's answer, and the CA's answer is what set `revoked`; a retired issued row (admin_retire takes
			// issued rows too) is still revoked at the CA, since its key may be in a thief's hands.
			errs = append(errs, i.finishRevocation(ctx, rv, now, ""))
			continue
		}
		if row.Source != SourceIssued {
			pending[key] = true // no CA is asked for an uploaded row: the owner revokes it at its own CA
			continue
		}
		if rv.NextTryAt.After(now) {
			pending[key] = true
			continue
		}
		if now.Sub(rv.CreatedAt) < RevokeAfter && !i.newerCovers(row, rows, revoked, d, now) {
			pending[key] = true
			continue
		}
		var done bool
		if safego.Run(i.cfg.Log, unitPass, func() { done, err = i.revokeAtCA(ctx, rv, row, accounts, now) }) {
			// Waits like a CA that did not answer, and does not stand in front of the revocations behind it.
			done, err = false, errors.Join(errPanicked, i.retryRevocation(ctx, rv, now, CodeRefused))
		}
		if err != nil {
			errs = append(errs, err)
		}
		if !done {
			pending[key] = true
		}
	}
	for k := range pending {
		errs = append(errs, i.cfg.Store.Raise(ctx, "warning", AlertRevokePending, k, map[string]string{"key": k}))
	}
	for _, k := range alertKeys() {
		if !pending[k] {
			errs = append(errs, i.cfg.Store.Close(ctx, AlertRevokePending, k))
		}
	}
	return errors.Join(errs...)
}

func revokeKey(r CertRow, d Domains) string {
	if r.Kind != certcheck.Wildcard {
		return string(r.Kind)
	}
	if ch, err := certcheck.ParseChain([]byte(r.ChainPEM)); err == nil {
		for _, z := range d.LiveZones {
			if z != d.CurrentZone && certcheck.CoversZone(ch[0].DNSNames, z) {
				return keyWildcardPrev
			}
		}
	}
	return string(certcheck.Wildcard)
}

// newerCovers says a row outside certificate_revocations that passes the check covers the names of this one and ends later.
func (i *Issuer) newerCovers(row CertRow, rows []CertRow, revoked map[uuid.UUID]bool, d Domains, now time.Time) bool {
	ch, err := certcheck.ParseChain([]byte(row.ChainPEM))
	if err != nil {
		return false
	}
	var cand []CertRow
	for _, o := range rows {
		if o.ID != row.ID && !revoked[o.ID] {
			cand = append(cand, o)
		}
	}
	var scopes []certcheck.Scope
	if row.Kind == certcheck.Wildcard {
		// An ended zone is not live, so the row's own names are the scope: every zone it covers that a candidate must cover.
		for _, z := range zonesOf(ch[0].DNSNames) {
			scopes = append(scopes, certcheck.Scope{Zones: []string{z}})
		}
	} else if h := d.Host(row.Kind); h != "" {
		// The host of the kind in any case, so that a row of another name (an older host) still waits for a successor of this one.
		scopes = append(scopes, certcheck.Scope{Host: h})
		if claim := certcheck.ClaimHost(h); row.Kind == certcheck.Panel && certcheck.CoversHost(ch[0].DNSNames, claim) {
			scopes = append(scopes, certcheck.Scope{Host: claim})
		}
	}
	if len(scopes) == 0 {
		return false
	}
	for _, sc := range scopes {
		_, res, ok := certcheck.Choose(choiceRows(cand, row.Kind, revoked), row.Kind, sc, now, certcheck.Options{Roots: i.cfg.Roots})
		if !ok || !res.NotAfter.After(ch[0].NotAfter) {
			return false
		}
	}
	return true
}

// zonesOf reads the zone of a wildcard leaf's names: the one name with no `*.` that is not under `verify.` (ZoneNames puts the
// zone itself in the certificate, so it is the shortest such name).
func zonesOf(names []string) []string {
	best := ""
	for _, n := range names {
		if len(n) > 0 && n[0] != '*' && (best == "" || len(n) < len(best)) {
			best = n
		}
	}
	if best == "" {
		return nil
	}
	return []string{best}
}

// revokeAtCA asks the CA with the present account of the row's CA (a row whose account is gone is revoked by it: the CA
// accepts that once an order of that account has validated the names, 5.5). It returns whether the revocation is ended.
func (i *Issuer) revokeAtCA(ctx context.Context, rv Revocation, row CertRow, accounts []Account, now time.Time) (bool, error) {
	a, ok := accountOf(accounts, row.ACMECA)
	if !ok || a.State != AccountReady || len(a.KeyCT) == 0 {
		return false, i.retryRevocation(ctx, rv, now, CodeNotReady)
	}
	key, err := i.openAccountKey(a)
	if err != nil {
		return false, i.retryRevocation(ctx, rv, now, CodeAccountLost)
	}
	sess, err := i.cfg.Connector.Session(ctx, a.CA, key, a.KidURL, nil)
	if err == nil {
		err = sess.Revoke(ctx, row.ChainPEM, rv.Reason)
	}
	var ce *CAError
	switch {
	case err == nil, errors.As(err, &ce) && ce.Kind == FailAlreadyRevoked:
		if serr := i.cfg.Store.SetCertState(ctx, row.ID, "revoked"); serr != nil {
			return false, serr
		}
		return true, i.finishRevocation(ctx, rv, now, "")
	case errors.As(err, &ce) && ce.aboutTheCertificate() && ce.endsAfter(row, now):
		// The CA answers about a certificate that has ended by its own clock (a refusal, or `unauthorized` for a certificate it
		// no longer serves): nothing is left to revoke.
		return true, i.finishRevocation(ctx, rv, now, "")
	}
	return false, i.retryRevocation(ctx, rv, now, codeOf(err))
}

// endsAfter says the CA's Date header is past the row's not_after.
func (e *CAError) endsAfter(row CertRow, _ time.Time) bool {
	if e.CADate.IsZero() {
		return false
	}
	ch, err := certcheck.ParseChain([]byte(row.ChainPEM))
	return err == nil && e.CADate.After(ch[0].NotAfter)
}

func (i *Issuer) finishRevocation(ctx context.Context, rv Revocation, now time.Time, code Code) error {
	rv.DoneAt, rv.ErrorCode = &now, code
	return i.cfg.Store.UpdateRevocation(ctx, rv)
}

func (i *Issuer) retryRevocation(ctx context.Context, rv Revocation, now time.Time, code Code) error {
	rv.NextTryAt, rv.ErrorCode = now.Add(RevokeRetry), code
	return i.cfg.Store.UpdateRevocation(ctx, rv)
}

// aboutTheCertificate says the answer may be the CA's way of saying the certificate has ended: any answer but an outage, a
// rate limit or alreadyRevoked. Boulder's problem type for an expired certificate is not one the panel can rely on (an
// `unauthorized` maps to a validation failure here), so the end-of-life rule of 5.5 applies to all of them, with the CA's own
// Date header as the clock.
func (e *CAError) aboutTheCertificate() bool {
	return e.Kind != FailUnreachable && e.Kind != FailRateLimited && e.Kind != FailAlreadyRevoked
}
