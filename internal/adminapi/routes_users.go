package adminapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ListUsers is GET /users (spec 10.6, p7-admin-ops 5.1). It selects named columns of users and tenants only: never a hash, a secret or a log
// row (D19, T-334). `q` is a phone prefix or an exact tenant or user id; the other filters and the order are the store's one query.
func (s *Server) ListUsers(ctx context.Context, req gen.ListUsersRequestObject) (gen.ListUsersResponseObject, error) {
	q := store.AdminUsersQuery{
		Status: string(deref(req.Params.Status)), Held: deref(req.Params.Held), Erasing: deref(req.Params.Erasing), Sort: string(deref(req.Params.Sort)),
	}
	if t := strings.TrimSpace(deref(req.Params.Q)); t != "" {
		if id, err := uuid.Parse(t); err == nil {
			q.ID = id
		} else if q.Prefix, err = phone.SearchPrefix(t); err != nil {
			return nil, errValidation("q", "invalid")
		}
	}
	if req.Params.PlanId != nil {
		q.Plan = uuid.UUID(*req.Params.PlanId)
	}
	var err error
	if q.Sort == "last_login_desc" {
		q.After, q.AfterLogin, err = loginCursor(req.Params.Cursor)
	} else {
		q.After, err = uuidCursor(req.Params.Cursor)
	}
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	q.Limit = limit + 1 // one more, to know whether a next page exists
	out := gen.AdminUserPage{Items: []gen.AdminUserRow{}}
	err = s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.AdminUsersPage(q)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			last := rows[len(rows)-1]
			if q.Sort == "last_login_desc" {
				out.NextCursor = ptr(loginCursorOf(last.UserID, last.LastLoginAt))
			} else {
				out.NextCursor = ptr(encodeKey(last.UserID.String()))
			}
		}
		for _, r := range rows {
			out.Items = append(out.Items, gen.AdminUserRow{
				TenantId: r.TenantID, UserId: r.UserID, PhoneE164: r.Phone, TenantStatus: r.TenantStatus,
				CreatedAt: r.CreatedAt, LastLoginAt: timePtr(r.LastLoginAt), OneTimePasswordExpiresAt: timePtr(r.OneTimePasswordExpiresAt),
				AdminHold: ptr(r.AdminHold), PlanId: ptr(openapi_types.UUID(r.PlanID)), PlanName: ptr(r.PlanName), HasOverrides: ptr(r.HasOverrides),
				ProfileCount: ptr(r.ProfileCount), EndpointCount: ptr(r.EndpointCount),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListUsers200JSONResponse(out), nil
}

// CreateUser is POST /users (spec 10.6). It works with no SMS gateway, which
// makes it the way in while SMS is unavailable.
func (s *Server) CreateUser(ctx context.Context, req gen.CreateUserRequestObject) (gen.CreateUserResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	e164, err := phone.Normalize(req.Body.Phone)
	if err != nil {
		return nil, errInvalidPhone()
	}
	locale := string(deref(req.Body.Locale))
	if locale != "" && locale != "fa" && locale != "en" {
		return nil, errValidation("locale", "invalid")
	}
	pw, err := s.d.NewOneTime()
	if err != nil {
		return nil, err
	}
	// Hashed outside the transaction, under the gate: Argon2 must not hold a
	// pool connection (10.6 step 1).
	hash, err := s.hasher.Hash(ctx, pw)
	if err != nil {
		return nil, adminError(err)
	}
	var plan uuid.UUID
	if req.Body.PlanId != nil {
		plan = uuid.UUID(*req.Body.PlanId)
	}
	var reg store.Registered
	err = s.global(ctx, func(g store.GlobalTx) error {
		if plan != uuid.Nil {
			// An unknown plan is refused before anything is made.
			if known, err := g.AdminPlanExists(plan); err != nil {
				return err
			} else if !known {
				return httpx.NotFound() // the contract says not_found: the plan is a thing the admin names, not a field value that is malformed
			}
		}
		r, ok, err := g.CreateUser(e164, hash, locale)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.New(http.StatusConflict, httpx.CodePhoneUnavailable)
		}
		reg = r
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.UserCreate{Tenant: r.TenantID})
		return err
	})
	if err != nil {
		return nil, err
	}
	// A plan other than the default is put on the new account in a transaction of its own: the global one cannot write a tenant row, and the
	// account has nothing yet that the plan could cut. If this step fails the account stands on the default plan and the answer is the error;
	// the administrator sets the plan on the account's page (setTenantPlan, package B4) and re-issues the password (p7-admin-ops 5.6).
	if plan != uuid.Nil {
		if err := s.tenantTx(ctx, reg.TenantID, func(tx store.Tx) error {
			ok, err := tx.AdminNewTenantPlan(plan)
			if err != nil {
				return err
			}
			if !ok {
				return httpx.NotFound()
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	// The one place the password is revealed: the JSON encoder writes it once.
	return gen.CreateUser201JSONResponse{TenantId: reg.TenantID, UserId: reg.UserID, OneTimePassword: pw.Reveal()}, nil
}

// ReissueOneTimePassword is POST /tenants/{tenant_id}/users/{user_id}/
// one-time-password (T-536, spec 10.7).
//
// It acts in one WithTenant transaction as ctrlz_admin on the tenant of the
// path, so tenant_isolation still applies to every statement and a user id from
// another tenant finds no row. The row lock comes first and the lock order is
// users, sessions, refresh tokens, the order the user's own password change and
// a login take, so none of them can deadlock with this route (10.7, 4.4, 5.7).
func (s *Server) ReissueOneTimePassword(ctx context.Context, req gen.ReissueOneTimePasswordRequestObject) (gen.ReissueOneTimePasswordResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	tenant, user := uuid.UUID(req.TenantId), uuid.UUID(req.UserId)
	pw, err := s.d.NewOneTime()
	if err != nil {
		return nil, err
	}
	// Argon2 under the gate, outside any transaction. A wait over 2 s is 503
	// server_busy before anything has changed.
	hash, err := s.hasher.Hash(ctx, pw)
	if err != nil {
		return nil, adminError(err)
	}
	out := gen.OneTimePasswordIssued{}
	err = adminError(s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		// The user's row first, then what ranks after it in the order of internal/lockrank: the tickets, the sessions and the refresh
		// tokens. The re-issue function below also writes the day's count (admin_action_days), which ranks after all three, so the
		// revokes cannot follow it (P7 3 lock order). They come before the eligibility check and are still undone by it: a refusal is
		// an error returned from this transaction, which rolls back, so a user who is not eligible keeps every session and ticket.
		if _, ok, err := tx.OneTimePasswordLock(user); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		// e. Open mfa and reset tickets: no ticket outlives the credential it was
		// issued against (3.7). First of the revokes, because tickets rank before sessions
		// (internal/lockrank).
		if err := tx.TicketsRevoke(user); err != nil {
			return err
		}
		// c, d. Every session and refresh token of the user.
		revoked, err := tx.RevokeUserSessions(user)
		if err != nil {
			return err
		}
		// a, b. The eligibility check and the update are one database function under
		// the row lock (ctrlz_fn.admin_reissue_one_time_password): ctrlz_admin has no
		// UPDATE on the password columns, so a user's own password cannot be replaced
		// by any other statement either. A missing user and a tenant being deleted
		// are 404; the reasons the user is not eligible are 409. Nothing is kept at
		// either (the transaction rolls back), and no audit row is written. The new
		// password has the same 72 hours as admin_create_user.
		re, err := tx.OneTimePasswordReissue(user, hash)
		if err != nil {
			return err
		}
		switch re.Outcome {
		case "ok":
		case "not_found":
			return httpx.NotFound()
		// p7-admin-ops 5.3: a TOTP or passkeys reset under 24 hours ago, and the 51st reset of a day, are their own refusals, not a
		// statement about the password: the admin page shows the wait or the limit instead of "not a one-time password". Returning
		// here rolls back the revokes above, like every other refusal.
		case "too_soon":
			return httpx.New(http.StatusConflict, httpx.CodeResetTooSoon)
		case "daily_limit":
			return httpx.New(http.StatusConflict, httpx.CodeResetDailyLimit)
		default:
			return httpx.New(http.StatusConflict, httpx.CodePasswordNotOneTime)
		}
		expires := re.ExpiresAt
		// f. The chained audit row, in this transaction: the change cannot commit
		// without it. It holds neither the password nor its expiry (13.3).
		if _, err := audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()), audit.UserPasswordReissue{
			Tenant: tenant, UserID: user, WasExpired: re.WasExpired, RevokedSessions: revoked,
		}); err != nil {
			return err
		}
		out.ExpiresAt, out.RevokedSessions = expires.UTC(), revoked
		return nil
	}))
	if err != nil {
		return nil, err
	}
	out.OneTimePassword = pw.Reveal()
	return gen.ReissueOneTimePassword200JSONResponse(out), nil
}
