package api

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// tenantStepUps is the pipeline's spender (httpx.StepUpSpender) for the tenant API: it spends the token of the caller's own session in
// the caller's own tenant, in a transaction of its own that commits before the handler runs, so a handler that fails afterwards has
// still used the token (p1-auth 3.5a; changePassword is the one handler that spends for itself).
type tenantStepUps struct {
	db *store.Store
	m  *session.Manager
}

func (s tenantStepUps) Spend(ctx context.Context, target, tok string) (bool, error) {
	p, ok := session.From(ctx)
	if !ok || p.SessionID == uuid.Nil {
		// A request with no session cannot hold a proof; the pipeline never asks it, so this is a refusal and not a fault.
		return false, errors.New("api: step-up spend without a session principal")
	}
	var spent bool
	err := s.db.WithTenant(ctx, p.TenantID, store.TxOpts{}, func(tx store.Tx) error {
		var err error
		spent, err = s.m.SpendStepUp(tx, p.SessionID, tok, target)
		return err
	})
	return spent, err
}

// stepUpTarget turns the `for` of a reauth call into the text a token is bound to ("METHOD /path") and the operation id the audit row
// carries. It runs before any proof is looked at (rule proof-before-work): a target that names no marked operation of this document is
// 422 validation_failed and costs no charge, no Argon2 run and no code. No `for` is no target: the reauth opens the window as before.
func (s *Server) stepUpTarget(f *gen.StepUpTarget) (target string, opID audit.StepUpFor, err error) {
	if f == nil {
		return "", "", nil
	}
	op, ok := apispec.MatchTarget(s.stepOps, string(f.Method), f.Path)
	if !ok {
		return "", "", errValidation("for", "invalid")
	}
	// A marked operation of the document is a member of the closed list (TestStepUpForListsTheMarkedOperations); a miss is our fault, not the client's.
	id, ok := audit.ParseStepUpFor(op.ID)
	if !ok {
		return "", "", errors.New("step-up operation is not a member of audit.StepUpFor")
	}
	return string(f.Method) + " " + f.Path, id, nil
}

// stepUpMade is the 201 body of a reauth that made a token.
func stepUpMade(tok secret.String, until time.Time) gen.StepUpMadeJSONResponse {
	return gen.StepUpMadeJSONResponse{Token: tok.Reveal(), ExpiresAt: until.UTC()}
}

// stepUp writes the token of a reauth call that named a request. A session that ended while the call ran has no slot to write.
func (s *Server) stepUp(tx store.Tx, p session.Principal, target string) (secret.String, time.Time, error) {
	tok, until, err := s.d.Sessions.StepUp(tx, p.SessionID, p.CookieHash, target)
	if errors.Is(err, session.ErrGone) {
		return secret.String{}, time.Time{}, httpx.SessionExpired()
	}
	return tok, until, err
}
