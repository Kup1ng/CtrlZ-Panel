package adminapi

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// The P7 admin routes whose contract is in api/admin-openapi.yaml (package A0 of docs/specs/p7-admin-ops.md 15.1) and whose handlers are built
// by the packages named below. Until a package lands its handlers, a request that passes the whole pipeline (session, fresh window, step-up,
// schema) answers 503 service_unavailable, the answer this package already gives for a route whose backing piece is not wired. Nothing is read
// or written, so an unbuilt route cannot half work. A package that builds a route deletes its stub and its line of p7Pending in the same change.

// p7Pending maps the operationId of every unbuilt P7 route to the package that builds it. The tests that walk every operation of the
// document (the two-tenant harness) skip these ids, and TestP7PendingNamesOnlyStubs keeps the list equal to the stubs below, so a stub cannot
// outlive its package and an id cannot stay on the list after its handler is built.
func p7Pending() map[string]string {
	return map[string]string{
		"getOpsBackup":  "B6",
		"getOpsUpgrade": "C3",
	}
}

// notBuilt is the answer of a stub.
func notBuilt() error { return httpx.Unavailable() }

// Package B6: the backup page (p7-admin-ops 9.11).

func (s *Server) GetOpsBackup(_ context.Context, _ gen.GetOpsBackupRequestObject) (gen.GetOpsBackupResponseObject, error) {
	return nil, notBuilt()
}

// Package C3: the upgrade page (p7-admin-ops 10.7).

func (s *Server) GetOpsUpgrade(_ context.Context, _ gen.GetOpsUpgradeRequestObject) (gen.GetOpsUpgradeResponseObject, error) {
	return nil, notBuilt()
}
