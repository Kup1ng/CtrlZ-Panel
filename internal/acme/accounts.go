package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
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
	// A registration that gave no account is not tried again for registerRetry, and for registerRetryLimited when the CA said it
	// is rate limiting. Without the pause the row still asks for it at the next Tick, 5 s later, for as long as the cause stands
	// (a mistyped EAB value, a refusal, a route that is cut), which can get the panel's address blocked at the CA and takes
	// renewals and revocations with it.
	registerRetry        = termsReadRetry
	registerRetryLimited = time.Hour
)

// registerAsk is what a registration was asked with, as far as the admin can change it: the acceptance of the terms and the
// EAB values. A change ends the pause at once, so a correction acts at the next Tick. The sealed secret differs at every save,
// because the seal is randomized.
type registerAsk struct {
	terms      string
	acceptedAt int64
	eabKid     string
	eabHMAC    string
}

func registerAskOf(a Account) registerAsk {
	ask := registerAsk{terms: a.AcceptedTermsURL, eabKid: a.EABKid, eabHMAC: string(a.EABHMACCT)}
	if a.AcceptedAt != nil {
		ask.acceptedAt = a.AcceptedAt.UnixMicro() // as the database keeps it
	}
	return ask
}

// registerPause is one CA's last registration that did not end in an account.
type registerPause struct {
	ask   registerAsk
	until time.Time
}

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
	case !st.Enabled:
		// Nothing below was asked for by a person: with the switch off no CA is asked for a directory, for changed terms or to
		// register (5.10 item 5). The deactivation above runs whatever the switch says.
		return nil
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
		i.lastAsked = now
		next := a
		info, err := i.cfg.Connector.Directory(ctx, a.CA)
		switch {
		case err != nil:
			next.ErrorCode = codeOf(err)
		case info.TermsURL == "":
			next.ErrorCode = CodeRefused
		default:
			next.TermsURL, next.State, next.ErrorCode = info.TermsURL, AccountTerms, ""
		}
		return i.saveAccount(ctx, a, next)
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

// wantsDirectory says the worker reads this CA's directory: with the switch on, the chosen one, and staging as well, because
// a `test` order uses it whatever CA is chosen (5.2). With the switch off a fresh install calls no CA (5.10 item 5).
func wantsDirectory(st Settings, ca CA) bool {
	if !st.Enabled || !st.CA.Valid() {
		return false
	}
	return ca == st.CA || ca == LetsEncryptStaging
}

// register makes the account (5.2): the key first, saved before the CA is asked, so a crash after registering never loses
// the key of an account that exists. A lost account (state failed, key cleared by markLost) gets its new key saved the same
// way and stays `failed` until the CA has registered it: a key in a failed row is the new one of this attempt and is used
// again by the next pass. Leaving `failed` early would let the pending deactivation of the old kid run with the new key.
func (i *Issuer) register(ctx context.Context, a Account) error {
	// Here and not in the two callers, so no path to the CA goes round it.
	ask := registerAskOf(a)
	if p, ok := i.paused[a.CA]; ok && p.ask == ask && i.now().Before(p.until) {
		return nil
	}
	// read is the row as the store holds it, for SaveAccount: the key is saved before the CA is asked, so the writes after
	// it compare with that save and not with the row as this pass first saw it.
	read := a
	save := func() error {
		if err := i.saveAccount(ctx, read, a); err != nil {
			return err
		}
		read = a
		return nil
	}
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
		if err := save(); err != nil {
			return err
		}
	}

	i.lastAsked = i.now()
	// Set before the CA is asked and lifted only by an account: whatever else ends this attempt (a code, moved terms, a failed
	// write, a panic) waits.
	i.paused[a.CA] = registerPause{ask: ask, until: i.now().Add(registerRetry)}
	// refused keeps the code of an answer, and gives a CA that is rate limiting the longer pause.
	refused := func(err error) {
		if a.ErrorCode = codeOf(err); a.ErrorCode == CodeRateLimited {
			i.paused[a.CA] = registerPause{ask: ask, until: i.now().Add(registerRetryLimited)}
		}
	}
	info, err := i.cfg.Connector.Directory(ctx, a.CA)
	if err != nil {
		refused(err)
		return save()
	}
	if info.TermsURL != "" && info.TermsURL != a.AcceptedTermsURL {
		// The admin accepted other terms than the CA publishes now (or the row's own are old): the system accepts no CA
		// terms by itself (5.2), so it asks for a new acceptance and does not register.
		a.TermsURL, a.AcceptedTermsURL, a.State = info.TermsURL, "", stateAfterTermsMoved(a)
		return save()
	}
	var eab *EAB
	if info.EABRequired || a.EABKid != "" {
		if a.EABKid == "" || len(a.EABHMACCT) == 0 {
			a.ErrorCode = CodeEABNeeded
			return save()
		}
		h, err := i.cfg.Sealer.Open(a.EABHMACCT)
		if err != nil {
			a.ErrorCode = CodeEABNeeded
			return save()
		}
		eab = &EAB{Kid: a.EABKid, HMAC: secret.New(string(h))}
		clear(h)
	}
	kid, err := i.cfg.Connector.Register(ctx, a.CA, key, eab)
	if err != nil {
		refused(err)
		if a.ErrorCode == CodeTermsNeeded {
			// The terms moved under the acceptance: read them again and wait for a new one (5.3 errors).
			a.TermsURL, a.AcceptedTermsURL, a.State = info.TermsURL, "", stateAfterTermsMoved(a)
		}
		return save()
	}
	a.KidURL, a.State, a.ErrorCode, a.DeactivateRequested = kid, AccountReady, "", nil
	if err := save(); err != nil {
		return err // the CA has the account: asking again with the same key returns it, after the pause
	}
	delete(i.paused, a.CA)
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
		next := a
		next.TermsURL = info.TermsURL
		if err := i.saveAccount(ctx, a, next); err != nil {
			return err
		}
	}
	return i.cfg.Store.Raise(ctx, "warning", AlertTermsChanged, string(a.CA), map[string]string{"key": string(a.CA), "code": string(CodeTermsChanged)})
}

// deactivate asks the CA to deactivate the account, at once and then every 15 minutes (5.2), with cert_revoke_pending open.
func (i *Issuer) deactivate(ctx context.Context, a Account) error {
	now := i.now()
	if last, ok := i.lastDeact[a.CA]; ok && now.Sub(last) < DeactivateRetry {
		return nil
	}
	i.lastDeact[a.CA] = now
	if err := i.cfg.Store.Raise(ctx, "warning", AlertRevokePending, string(a.CA), map[string]string{"key": string(a.CA), "code": string(CodeAccountDeactivate)}); err != nil {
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
		next := a
		next.KeyCT, next.KidURL, next.AcceptedTermsURL, next.DeactivateRequested = nil, "", "", nil
		next.State, next.ErrorCode = AccountNew, ""
		if err := i.saveAccount(ctx, a, next); err != nil {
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
//
// The alert that a deactivation opened is closed first: an open alert is not written again, and the banner would go on saying that the CA is
// asked every 15 minutes although nothing is asked of a lost account (J46-trust3-2). The account is saved last, because the save clears the
// key and the key is all that leads back here: a worker that stops, or a database that fails, between these writes comes here again on a
// later pass, so the closed alert does not stay the last word (S46r4-1).
func (i *Issuer) markLost(ctx context.Context, read Account) error {
	if err := i.cfg.Store.Close(ctx, AlertRevokePending, string(read.CA)); err != nil {
		return err
	}
	if err := i.cfg.Store.Raise(ctx, "warning", AlertRevokePending, string(read.CA), map[string]string{"key": string(read.CA), "code": string(CodeAccountLost)}); err != nil {
		return err
	}
	next := read
	next.KeyCT, next.AcceptedTermsURL = nil, ""
	if next.DeactivateRequested == nil {
		t := i.now()
		next.DeactivateRequested = &t
	}
	next.State, next.ErrorCode = AccountFailed, CodeAccountLost
	return i.saveAccount(ctx, read, next)
}

// saveAccount is Store.SaveAccount, and has the class row judged again: an account's state and code are two of its sources.
func (i *Issuer) saveAccount(ctx context.Context, read, next Account) error {
	i.lastStatus = time.Time{}
	return i.cfg.Store.SaveAccount(ctx, read, next)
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
