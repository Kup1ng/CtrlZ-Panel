package adminapi

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// adminStepUps is the pipeline's spender (httpx.StepUpSpender) of the admin API: it spends the token of the caller's own admin
// session in a transaction of its own that commits before the handler runs (p1-auth 3.5a).
type adminStepUps struct {
	db *store.Store
	m  *session.Manager
}

func (s adminStepUps) Spend(ctx context.Context, target, tok string) (bool, error) {
	p, ok := session.AdminFrom(ctx)
	if !ok || p.SessionID == uuid.Nil {
		return false, errors.New("adminapi: step-up spend without a session principal")
	}
	var spent bool
	err := s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		var err error
		spent, err = s.m.AdminSpendStepUp(g, p.SessionID, tok, target)
		return err
	})
	return spent, err
}

// stepUpTarget turns the `for` of a fresh call into the text a token is bound to ("METHOD /path") and the operation id the audit row
// carries. It runs before the code is counted (proof-before-work): a target that names no marked operation of the admin document is
// 422 validation_failed. No `for` is no target: the call opens the window as before.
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
