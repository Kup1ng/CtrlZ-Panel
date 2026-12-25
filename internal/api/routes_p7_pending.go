package api

// The P7 tenant routes whose contract is in api/openapi.yaml (package A0 of docs/specs/p7-admin-ops.md 15.1) were stubs that answered 503
// service_unavailable until the package that builds each landed its handler. Both are built now (B4: GET /account/plan, B5: GET /feedback), so
// no stub is left. The list stays, empty, because the two-tenant harness and TestP7PendingNamesOnlyStubs read it: a later package that adds a
// route to the contract first as a stub puts its stub and its id here again, and deletes both in the change that builds it.

// p7Pending maps the operationId of every unbuilt P7 route to the package that builds it. The two-tenant harness skips these ids, and
// TestP7PendingNamesOnlyStubs keeps the list equal to the stubs of this file, so a stub cannot outlive its package.
func p7Pending() map[string]string {
	return map[string]string{}
}
