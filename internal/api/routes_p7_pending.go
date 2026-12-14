package api

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// The two P7 tenant routes whose contract is in api/openapi.yaml (package A0 of docs/specs/p7-admin-ops.md 15.1). Until their packages land
// the handlers, a request that passes the whole pipeline (session, class, schema, rate) answers 503 service_unavailable, the answer the
// services already give for a route whose backing piece is not wired. Nothing is read or written, so an unbuilt route cannot half work. A
// package that builds a route deletes its stub and its line of p7Pending in the same change.

// p7Pending maps the operationId of every unbuilt P7 route to the package that builds it. The two-tenant harness skips these ids, and
// TestP7PendingNamesOnlyStubs keeps the list equal to the stubs below, so a stub cannot outlive its package.
func p7Pending() map[string]string {
	return map[string]string{
		"getAccountPlan": "B4",
		"listFeedback":   "B5",
	}
}

// notBuilt is the answer of a stub.
func notBuilt() error { return httpx.Unavailable() }

// GetAccountPlan is GET /account/plan (p7-admin-ops 7.4).
func (s *Server) GetAccountPlan(_ context.Context, _ gen.GetAccountPlanRequestObject) (gen.GetAccountPlanResponseObject, error) {
	return nil, notBuilt()
}

// ListFeedback is GET /feedback (p7-admin-ops 8.2).
func (s *Server) ListFeedback(_ context.Context, _ gen.ListFeedbackRequestObject) (gen.ListFeedbackResponseObject, error) {
	return nil, notBuilt()
}
