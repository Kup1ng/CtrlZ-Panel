package session

import (
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/token"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// StepUpLife is how long a step-up token (p1-auth 3.5a, owner decision D88) can wait for the request it was made for. Short on purpose:
// it is a single request's proof, made a moment before the request in the same dialog, not a window.
const StepUpLife = 5 * time.Minute

// StepUp makes a token for one request of this session and writes its slot, replacing an unspent one. target is "METHOD /path". It
// writes neither reauth_at nor the session token: a token never opens or extends a window, and it lives only with the cookie it was made
// under, because a rotation or a refresh clears the slot in the same statement that moves token_hash. The token is returned once and only
// its hash is stored.
func (m *Manager) StepUp(tx store.Tx, session uuid.UUID, cookie []byte, target string) (secret.String, time.Time, error) {
	tok, err := token.New()
	if err != nil {
		return secret.String{}, time.Time{}, err
	}
	until := m.now().Add(StepUpLife)
	ok, err := tx.SessionStepUpPut(session, cookie, token.Hash(tok), target, until)
	if err != nil {
		return secret.String{}, time.Time{}, err
	}
	if !ok {
		return secret.String{}, time.Time{}, ErrGone
	}
	return tok, until, nil
}

// AdminStepUp is StepUp for an admin session.
func (m *Manager) AdminStepUp(g store.GlobalTx, session uuid.UUID, cookie []byte, target string) (secret.String, time.Time, error) {
	tok, err := token.New()
	if err != nil {
		return secret.String{}, time.Time{}, err
	}
	until := m.now().Add(StepUpLife)
	ok, err := g.AdminSessionStepUpPut(session, cookie, token.Hash(tok), target, until)
	if err != nil {
		return secret.String{}, time.Time{}, err
	}
	if !ok {
		return secret.String{}, time.Time{}, ErrGone
	}
	return tok, until, nil
}

// SpendStepUp consumes the session's token for target. A value that has not the shape of a token returns false with no statement, so
// junk in the header costs no database call; the real decision is the one UPDATE of the store, which compares the hash, the target, the
// session and the clock.
func (m *Manager) SpendStepUp(tx store.Tx, session uuid.UUID, tok, target string) (bool, error) {
	if !token.Valid(tok) {
		return false, nil
	}
	return tx.SessionStepUpSpend(session, token.HashString(tok), target, m.now())
}

// AdminSpendStepUp is SpendStepUp for an admin session.
func (m *Manager) AdminSpendStepUp(g store.GlobalTx, session uuid.UUID, tok, target string) (bool, error) {
	if !token.Valid(tok) {
		return false, nil
	}
	return g.AdminSessionStepUpSpend(session, token.HashString(tok), target, m.now())
}

// ReauthUntil is the end of the reauth window of a session whose last reauth was at, and nil when there is no open window. It mirrors
// AdminFreshUntil for GET /me (p1-auth 12.1): a step-up token does not move it.
func (m *Manager) ReauthUntil(at *time.Time) *time.Time {
	if !m.ReauthFresh(at) {
		return nil
	}
	u := at.Add(m.pol.Reauth)
	return &u
}

// PeekStepUp is SpendStepUp without the spend: whether the session holds a live token for target. A handler that spends for itself (the
// password change) asks it before any heavy work, so a made-up header costs one read and not a strength check and a hash.
func (m *Manager) PeekStepUp(tx store.Tx, session uuid.UUID, tok, target string) (bool, error) {
	if !token.Valid(tok) {
		return false, nil
	}
	return tx.SessionStepUpPeek(session, token.HashString(tok), target, m.now())
}
