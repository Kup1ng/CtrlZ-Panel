package adminapi

// The P7 admin routes whose contract is in api/admin-openapi.yaml (package A0 of docs/specs/p7-admin-ops.md 15.1) and whose handlers are built
// by the packages named below. Until a package lands its handlers, a request that passes the whole pipeline (session, fresh window, step-up,
// schema) answers 503 service_unavailable (httpx.Unavailable), the answer this package already gives for a route whose backing piece is not wired. Nothing is read
// or written, so an unbuilt route cannot half work. A package that builds a route deletes its stub and its line of p7Pending in the same change.
// Package C3 built the last one (GET /ops/upgrade, routes_ops_upgrade.go), so the list is empty now; it stays, with its test, for the next route
// a later phase adds to the document before its handler.

// p7Pending maps the operationId of every unbuilt P7 route to the package that builds it. The tests that walk every operation of the
// document (the two-tenant harness) skip these ids, and TestP7PendingNamesOnlyStubs keeps the list equal to the stubs below, so a stub cannot
// outlive its package and an id cannot stay on the list after its handler is built.
func p7Pending() map[string]string {
	return map[string]string{}
}
