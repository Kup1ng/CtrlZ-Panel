package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"time"
)

// The account state machine of 5.2. The admin's half (accepting the terms, the EAB fields, the deactivation request) is
// written by the routes of O13; this file is the worker's half: it reads the terms, registers, deactivates, and marks an
// account lost.

const (
	// termsReadRetry is when a directory that did not answer is asked again, so a fresh install with no route to the CA
	// does not ask on every pass.
	termsReadRetry = 15 * time.Minute
	// termsCheckEvery is how often a ready account's terms are compared with the directory's.
	termsCheckEvery = 24 * time.Hour
)

func (i *Issuer) syncAccounts(ctx context.Context, st Settings) error {
	accounts, err := i.cfg.Store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, a := range accounts {
		if ctx.Err() != nil {
			break
		}
		if err := i.syncAccount(ctx, st, a); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (i *Issuer) syncAccount(ctx context.Context, st Settings, a Account) error {
	now := i.now()
	// An account whose key does not open under the present acme_key is lost, whatever else it is doing (5.2, "checked at
	// start": every pass costs one HPKE open and catches a key replaced while the worker ran).
	if len(a.KeyCT) > 0 {
		if _, err := i.cfg.Sealer.Open(a.KeyCT); err != nil {
			return i.markLost(ctx, a)
		}
	}
	switch {
	case a.DeactivateRequested != nil && a.State != AccountFailed:
		return i.deactivate(ctx, a)
	case a.State == AccountFailed:
		// Only a new acceptance of the terms ends a lost account: a new account is registered over the row (5.2).
		if a.AcceptedTermsURL != "" && a.AcceptedTermsURL == a.TermsURL {
			return i.register(ctx, a)
		}
		return nil
	case a.State == AccountNew:
		if !wantsDirectory(st, a.CA) || now.Sub(i.lastTerms[a.CA]) < termsReadRetry && !i.lastTerms[a.CA].IsZero() {
			return nil
		}
		i.lastTerms[a.CA] = now
		info, err := i.cfg.Connector.Directory(ctx, a.CA)
		if err != nil {
			a.ErrorCode = codeOf(err)
			return i.cfg.Store.SaveAccount(ctx, a)
		}
		if info.TermsURL == "" {
			a.ErrorCode = CodeRefused
			return i.cfg.Store.SaveAccount(ctx, a)
		}
		a.TermsURL, a.State, a.ErrorCode = info.TermsURL, AccountTerms, ""
		return i.cfg.Store.SaveAccount(ctx, a)
	case a.State == AccountTerms:
		if a.AcceptedTermsURL != "" && a.AcceptedTermsURL == a.TermsURL {
			return i.register(ctx, a)
		}
		return nil
	case a.State == AccountReady:
		return i.checkTerms(ctx, a)
	}
	return nil
}

// wantsDirectory says the worker reads this CA's directory: the chosen one, and always staging, because a `test` order
// uses it whatever CA is chosen (5.2).
func wantsDirectory(st Settings, ca CA) bool {
	if !st.CA.Valid() {
		return false
	}
	return ca == st.CA || ca == LetsEncryptStaging
}

// register makes the account (5.2): the key first, saved before the CA is asked, so a crash after registering never loses
// the key of an account that exists. A lost account (state failed, key cleared by markLost) gets its new key saved the same
// way and stays `failed` until the CA has registered it: a key in a failed row is the new one of this attempt and is used
// again by the next pass. Leaving `failed` early would let the pending deactivation of the old kid run with the new key.
func (i *Issuer) register(ctx context.Context, a Account) error {
	var key *ecdsa.PrivateKey
	if len(a.KeyCT) > 0 {
		der, err := i.cfg.Sealer.Open(a.KeyCT)
		if err != nil {
			return i.markLost(ctx, a)
		}
		k, err := x509.ParseECPrivateKey(der)
		clear(der)
		if err != nil {
			return i.markLost(ctx, a)
		}
		key = k
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return err
		}
		ct, err := i.cfg.Sealer.Seal(der)
		clear(der)
		if err != nil {
			return err
		}
		key, a.KeyCT = k, ct
		if err := i.cfg.Store.SaveAccount(ctx, a); err != nil {
			return err
		}
	}

	info, err := i.cfg.Connector.Directory(ctx, a.CA)
	if err != nil {
		a.ErrorCode = codeOf(err)
		return i.cfg.Store.SaveAccount(ctx, a)
	}
	if info.TermsURL != "" && info.TermsURL != a.AcceptedTermsURL {
		// The admin accepted other terms than the CA publishes now (or the row's own are old): the system accepts no CA
		// terms by itself (5.2), so it asks for a new acceptance and does not register.
		a.TermsURL, a.AcceptedTermsURL, a.State = info.TermsURL, "", stateAfterTermsMoved(a)
		return i.cfg.Store.SaveAccount(ctx, a)
	}
	var eab *EAB
	if info.EABRequired || a.EABKid != "" {
		if a.EABKid == "" || len(a.EABHMACCT) == 0 {
			a.ErrorCode = CodeEABNeeded
			return i.cfg.Store.SaveAccount(ctx, a)
		}
		h, err := i.cfg.Sealer.Open(a.EABHMACCT)
		if err != nil {
			a.ErrorCode = CodeEABNeeded
			return i.cfg.Store.SaveAccount(ctx, a)
		}
		eab = &EAB{Kid: a.EABKid, HMAC: string(h)}
		clear(h)
	}
	kid, err := i.cfg.Connector.Register(ctx, a.CA, key, eab)
	if err != nil {
		a.ErrorCode = codeOf(err)
		if a.ErrorCode == CodeTermsNeeded {
			// The terms moved under the acceptance: read them again and wait for a new one (5.3 errors).
			a.TermsURL, a.AcceptedTermsURL, a.State = info.TermsURL, "", stateAfterTermsMoved(a)
		}
		return i.cfg.Store.SaveAccount(ctx, a)
	}
	a.KidURL, a.State, a.ErrorCode, a.DeactivateRequested = kid, AccountReady, "", nil
	if err := i.cfg.Store.SaveAccount(ctx, a); err != nil {
		return err
	}
	return errors.Join(
		i.cfg.Store.Close(ctx, AlertRevokePending, string(a.CA)),
		i.cfg.Store.Close(ctx, AlertTermsChanged, string(a.CA)),
	)
}

// stateAfterTermsMoved is the state of an account whose acceptance was withdrawn: `terms`, except for a lost account, which
// stays `failed` (its pending deactivation is of the old kid and must not run with the new key).
func stateAfterTermsMoved(a Account) AccountState {
	if a.State == AccountFailed {
		return AccountFailed
	}
	return AccountTerms
}

// checkTerms compares a ready account's accepted terms with the directory's, once a day. A change raises
// acme_terms_changed and stops nothing (5.2); the admin's acceptance closes it.
func (i *Issuer) checkTerms(ctx context.Context, a Account) error {
	now := i.now()
	if last, ok := i.lastTerms[a.CA]; ok && now.Sub(last) < termsCheckEvery {
		return nil
	}
	i.lastTerms[a.CA] = now
	info, err := i.cfg.Connector.Directory(ctx, a.CA)
	if err != nil || info.TermsURL == "" {
		return nil // an unreachable CA is not a change of terms
	}
	if info.TermsURL == a.AcceptedTermsURL {
		return i.cfg.Store.Close(ctx, AlertTermsChanged, string(a.CA))
	}
	if a.TermsURL != info.TermsURL {
		a.TermsURL = info.TermsURL
		if err := i.cfg.Store.SaveAccount(ctx, a); err != nil {
			return err
		}
	}
	return i.cfg.Store.Raise(ctx, "warning", AlertTermsChanged, string(a.CA), map[string]string{"key": string(a.CA), "code": "acme_terms_changed"})
}

// deactivate asks the CA to deactivate the account, at once and then every 15 minutes (5.2), with cert_revoke_pending open.
func (i *Issuer) deactivate(ctx context.Context, a Account) error {
	now := i.now()
	if last, ok := i.lastDeact[a.CA]; ok && now.Sub(last) < DeactivateRetry {
		return nil
	}
	i.lastDeact[a.CA] = now
	if err := i.cfg.Store.Raise(ctx, "warning", AlertRevokePending, string(a.CA), map[string]string{"key": string(a.CA), "code": "account_deactivate"}); err != nil {
		return err
	}
	der, err := i.cfg.Sealer.Open(a.KeyCT)
	if err != nil {
		return i.markLost(ctx, a)
	}
	key, err := x509.ParseECPrivateKey(der)
	clear(der)
	if err != nil {
		return i.markLost(ctx, a)
	}
	sess, err := i.cfg.Connector.Session(ctx, a.CA, key, a.KidURL, nil)
	if err == nil {
		err = sess.Deactivate(ctx)
	}
	var ce *CAError
	switch {
	case err == nil, errors.As(err, &ce) && ce.Kind == FailAccountDeactivated:
		// Done at the CA: the account goes back to `new` and the request ends (5.2).
		a.KeyCT, a.KidURL, a.AcceptedTermsURL, a.DeactivateRequested = nil, "", "", nil
		a.State, a.ErrorCode = AccountNew, ""
		if err := i.cfg.Store.SaveAccount(ctx, a); err != nil {
			return err
		}
		return i.cfg.Store.Close(ctx, AlertRevokePending, string(a.CA))
	case errors.As(err, &ce) && ce.Kind == FailAccountMismatch:
		return i.markLost(ctx, a)
	}
	return nil // asked again in 15 minutes, with the alert still open
}

// markLost is the account lost of 5.2: key_ct and accepted_terms_url cleared, kid_url kept, a deactivation request set if
// there is none, state `failed`, and the alert stays open. Only a new acceptance of the terms ends it.
func (i *Issuer) markLost(ctx context.Context, a Account) error {
	a.KeyCT, a.AcceptedTermsURL = nil, ""
	if a.DeactivateRequested == nil {
		t := i.now()
		a.DeactivateRequested = &t
	}
	a.State, a.ErrorCode = AccountFailed, CodeAccountLost
	if err := i.cfg.Store.SaveAccount(ctx, a); err != nil {
		return err
	}
	return i.cfg.Store.Raise(ctx, "warning", AlertRevokePending, string(a.CA), map[string]string{"key": string(a.CA), "code": string(CodeAccountLost)})
}

// openAccountKey returns the signing key of a ready account.
func (i *Issuer) openAccountKey(a Account) (*ecdsa.PrivateKey, error) {
	der, err := i.cfg.Sealer.Open(a.KeyCT)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return x509.ParseECPrivateKey(der)
}
