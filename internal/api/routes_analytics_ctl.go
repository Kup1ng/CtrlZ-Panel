package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/proof"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/throttle"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/totp"
	"github.com/Kup1ng/CtrlZ-Panel/internal/credgen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Retention, Clear Analytics and Delete Account (docs/specs/p5-analytics.md 7.1, 7.2, 7.4). The three are tenant routes behind the
// reauth window; none is on the every-time list of D88.

func errConfirmRequired() *httpx.Error {
	return httpx.New(http.StatusUnprocessableEntity, httpx.CodeConfirmRequired)
}

// SetRetention is PUT /account/retention (7.1). Every change of a value, up or down, writes the account's floor at now minus the
// smaller of the old and the new value, so what a decrease hid stays hidden when a later increase, the owner's or a thief's, raises the
// value again. A decrease also opens a purge, because stored rows keep the TTL class they were written with, and drops the stored
// preview results. All of it is one transaction.
func (s *Server) SetRetention(ctx context.Context, req gen.SetRetentionRequestObject) (gen.SetRetentionResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	want := store.Retention{RawDays: int(req.Body.RawDays), AggMonths: int(req.Body.AggregateMonths)}
	if !validRawDays(want.RawDays) {
		return nil, errValidation("raw_days", "invalid")
	}
	if !validAggMonths(want.AggMonths) {
		return nil, errValidation("aggregate_months", "invalid")
	}
	var out store.Retention
	err = s.inTenant(ctx, p.TenantID, func(tx store.Tx) error {
		cur, err := tx.RetentionLock()
		if err != nil {
			return err
		}
		out = cur
		rawDown, aggDown := want.RawDays < cur.RawDays, want.AggMonths < cur.AggMonths
		if (rawDown || aggDown) && !req.Body.Confirm {
			return errConfirmRequired()
		}
		if want == cur {
			return nil
		}
		now := s.now()
		if err := tx.RetentionSet(want); err != nil {
			return err
		}
		if want.RawDays != cur.RawDays {
			if err := retentionStep(tx, store.FloorScopeRaw, now.AddDate(0, 0, -min(cur.RawDays, want.RawDays)), rawDown, now.AddDate(0, 0, cur.RawDays), now); err != nil {
				return err
			}
		}
		if want.AggMonths != cur.AggMonths {
			if err := retentionStep(tx, store.FloorScopeAll, now.AddDate(0, -min(cur.AggMonths, want.AggMonths), 0), aggDown, now.AddDate(0, cur.AggMonths, 0), now); err != nil {
				return err
			}
		}
		if rawDown || aggDown {
			if _, err := tx.PreviewResultsDelete(); err != nil {
				return err
			}
		}
		out = want
		return audit.Tenant(tx, p.UserID, httpx.ClientIPFrom(tx.Context()), audit.AnalyticsRetention{
			RawDays: want.RawDays, AggregateMonths: want.AggMonths, Decreased: rawDown || aggDown,
		})
	})
	if err != nil {
		return nil, err
	}
	return gen.SetRetention200JSONResponse{
		RawDays: gen.RetentionRawDays(out.RawDays), AggregateMonths: gen.RetentionAggregateMonths(out.AggMonths),
	}, nil
}

// retentionStep writes the floor of one changed value and, for a decrease, the purge that removes what the old TTL class still holds
// until the old value has passed (redoUntil).
func retentionStep(tx store.Tx, scope string, floor time.Time, decreased bool, redoUntil, now time.Time) error {
	if err := tx.FloorRaise(uuid.Nil, scope, floor); err != nil {
		return err
	}
	if !decreased {
		return nil
	}
	return tx.PurgeRaise(store.PurgeRaise{
		Scope: scope, Reason: store.PurgeReasonRetention, BeforeTS: floor, RedoUntil: redoUntil, RaisedAt: now,
	})
}

func validRawDays(d int) bool   { return d == 1 || d == 3 || d == 7 || d == 30 }
func validAggMonths(m int) bool { return m == 1 || m == 3 || m == 6 || m == 12 }

// ClearAccountAnalytics is POST /account/analytics/clear (7.2).
func (s *Server) ClearAccountAnalytics(ctx context.Context, req gen.ClearAccountAnalyticsRequestObject) (gen.ClearAccountAnalyticsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if !req.Body.Confirm {
		return nil, errConfirmRequired()
	}
	if err := s.inTenant(ctx, p.TenantID, func(tx store.Tx) error { return s.clearAnalytics(tx, p, uuid.Nil) }); err != nil {
		return nil, err
	}
	return gen.ClearAccountAnalytics204Response{}, nil
}

// ClearEndpointAnalytics is POST /endpoints/{id}/analytics/clear (7.2). An id that is not the tenant's is the answer of an unknown id.
func (s *Server) ClearEndpointAnalytics(ctx context.Context, req gen.ClearEndpointAnalyticsRequestObject) (gen.ClearEndpointAnalyticsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if !req.Body.Confirm {
		return nil, errConfirmRequired()
	}
	id := uuid.UUID(req.Id)
	err = s.inTenant(ctx, p.TenantID, func(tx store.Tx) error {
		if _, ok, err := tx.EndpointGetPlain(id); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		return s.clearAnalytics(tx, p, id)
	})
	if err != nil {
		return nil, err
	}
	return gen.ClearEndpointAnalytics204Response{}, nil
}

// clearAnalytics is the transaction of a Clear: the floor with the application time, the purge of scope all opened or raised, the
// stored preview results dropped and the audit row. Reads hide the data from that moment and the hub drops late rows (5.4); the
// nightly removal does the rest (7.3). The activity_heartbeat columns are not touched.
func (s *Server) clearAnalytics(tx store.Tx, p session.Principal, endpoint uuid.UUID) error {
	now := s.now()
	if err := tx.FloorRaise(endpoint, store.FloorScopeAll, now); err != nil {
		return err
	}
	if err := tx.PurgeRaise(store.PurgeRaise{
		Endpoint: endpoint, Scope: store.FloorScopeAll, Reason: store.PurgeReasonClear, BeforeTS: now, RaisedAt: now,
	}); err != nil {
		return err
	}
	if _, err := tx.PreviewResultsDelete(); err != nil {
		return err
	}
	return audit.Tenant(tx, p.UserID, httpx.ClientIPFrom(tx.Context()), audit.AnalyticsClear{EndpointID: endpoint})
}

// DeleteAccount is POST /account:delete (7.4). It asks for the phone, the password when the account has one and a code when TOTP is
// on, and a mismatch of any of the three is the same answer. An attempt charges reauth_session once, before any check, as POST
// /auth/reauth does, so a stolen cookie spends the same five tries there. The transaction ends the account for the user at once:
// status deleting, every session, token and link revoked, the stored preview results dropped, the Endpoint set marked for the compiler
// (which then drops the tenant's records from the nodes) and the audit row; the cookie is cleared. The worker removes the rest after a
// day (internal/worker/analytics).
func (s *Server) DeleteAccount(ctx context.Context, req gen.DeleteAccountRequestObject) (gen.DeleteAccountResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := *req.Body
	_, err = floored(ctx, floorVerify, func(ctx context.Context) (struct{}, error) { return struct{}{}, s.deleteAccount(ctx, p, b) })
	if err != nil {
		if store.IsAccountHeld(err) {
			return nil, httpx.New(http.StatusConflict, httpx.CodeAccountHeld)
		}
		return nil, apiError(err)
	}
	setCookies(ctx, session.ClearPanel()...)
	return gen.DeleteAccount204Response{}, nil
}

func (s *Server) deleteAccount(ctx context.Context, p session.Principal, b gen.DeleteAccountRequest) error {
	// One attempt, counted before any check: the phone, the password and the code are tried together and a mismatch of any of them is
	// the same refusal, so the five tries of the window are five tries of the whole request.
	who := throttle.Who{Session: p.SessionID}
	pwCharge, err := s.throttle.ChargeProof(ctx, throttle.ReauthSession, who)
	if err != nil {
		return err
	}
	f, err := s.reauthFacts(ctx, p)
	if err != nil {
		return err
	}
	ok := true
	// The phone is compared in constant time after the same normaliser every phone goes through; a number that does not parse is a
	// mismatch, not a different answer.
	if n, perr := phone.Normalize(b.Phone); perr != nil || subtle.ConstantTimeCompare([]byte(n), []byte(f.user.Phone)) != 1 {
		ok = false
	}
	if f.hasPassword {
		login, found, err := s.auth.UserByPhone(ctx, f.user.Phone)
		if err != nil {
			return err
		}
		stored := reauthHash(f.user.Stamp(), login, found)
		match, err := s.verifyStored(ctx, secret.New(deref(b.Password)), stored)
		if err != nil {
			if proof.Busy(err) {
				// The gate turned the request away and looked at no password: the try goes back, or five busy answers lock the
				// owner out of every reauth route for the window once the load has gone (tenant-r6-8, as POST /auth/reauth does).
				_ = s.throttle.Refund(context.WithoutCancel(ctx), throttle.ReauthSession, who)
			}
			return err
		}
		if !match {
			ok = false
		}
	}
	// The code is counted on the scope the password already counted on (chargeFactor with prior), and checked in the transaction.
	var fc factorCharge
	if f.hasTOTP {
		if deref(b.TotpCode) == "" {
			ok = false
		} else if fc, err = s.chargeFactor(ctx, throttle.ReauthSession, "", who, p.UserID, pwCharge, deref(b.TotpCode), ""); err != nil {
			return err
		}
	}
	if !ok {
		s.reauthFailed(ctx, p, audit.MethodUnknown)
		return errInvalidCredentials()
	}
	if f.hasTOTP {
		// The code is looked at before the account is touched, without being spent (rule proof-before-work): the transaction below
		// raises account_held before it checks the code, so without this look a caller who has the phone and the password and no
		// authenticator would learn from a 409 that the password is right and that an admin holds the account (C3-r1-8).
		if err := s.d.Store.WithTenant(ctx, p.TenantID, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
			return s.peekSecondFactor(tx, fc, p.UserID, deref(b.TotpCode), "")
		}); wrongSecondFactor(err) {
			s.reauthFailed(ctx, p, audit.MethodTOTP)
			return errInvalidCredentials()
		} else if err != nil {
			return err
		}
	}
	err = s.d.Store.WithTenant(ctx, p.TenantID, store.TxOpts{}, func(tx store.Tx) error {
		// The tenant row first (lock order, 3.3), then the user's.
		began, err := tx.TenantBeginDelete(!b.KeepAnalytics)
		if err != nil {
			return err
		}
		if !began {
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		}
		if _, okLock, err := tx.UserLockFor(p.UserID, f.user.Stamp()); errors.Is(err, credgen.ErrStale) {
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		} else if err != nil {
			return err
		} else if !okLock {
			return httpx.SessionExpired()
		}
		if f.hasTOTP {
			if _, err := s.secondFactor(tx, fc, p.UserID, deref(b.TotpCode), ""); err != nil {
				return err
			}
		}
		if _, err := tx.SessionsRevokeOthers(p.UserID, uuid.Nil, s.now()); err != nil {
			return err
		}
		if _, err := tx.APITokensRevoke(p.UserID); err != nil {
			return err
		}
		if err := tx.ShareLinksRevokeAll(); err != nil {
			return err
		}
		if err := tx.DownloadLinksDeleteAll(); err != nil {
			return err
		}
		if _, err := tx.PreviewResultsDelete(); err != nil {
			return err
		}
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID()); err != nil {
			return err
		}
		return audit.Tenant(tx, p.UserID, httpx.ClientIPFrom(tx.Context()), audit.AccountDelete{KeepAnalytics: b.KeepAnalytics})
	})
	if err != nil {
		// A spent step is a failed second factor in the log like a wrong code (13.2); only the answer differs.
		if isWrongProof(err) {
			s.reauthFailed(ctx, p, audit.MethodTOTP)
		}
		if wrongSecondFactor(err) {
			return errInvalidCredentials()
		}
		return err
	}
	fc.clear(ctx)
	_ = s.throttle.Clear(ctx, throttle.ReauthSession, who)
	return nil
}

// wrongSecondFactor says a code was refused as wrong, which this route answers as it answers a wrong password or phone.
func wrongSecondFactor(err error) bool {
	return errors.Is(err, totp.ErrInvalid)
}
