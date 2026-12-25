package apispec_test

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

func doc(op string) []byte { return []byte("paths:\n  /x/{id}:\n    post:\n" + op) }

func TestParseReadsBothExtensions(t *testing.T) {
	ops, err := apispec.Parse(doc("      operationId: doIt\n      x-ctrlz-auth: reauth\n      x-ctrlz-rate: sensitive\n      x-ctrlz-max-body: 65536\n"), ratelimit.Tenant)
	if err != nil || len(ops) != 1 {
		t.Fatalf("%v %v", ops, err)
	}
	o := ops[0]
	if o.ID != "doIt" || o.Method != "POST" || o.Path != "/x/{id}" || o.Auth != apispec.Reauth || o.Rate != "sensitive" || o.MaxBody != 65536 {
		t.Fatalf("%+v", o)
	}
	if o.Key() != "POST /x/{id}" {
		t.Fatal(o.Key())
	}
}

func TestParseRefusesWhatWouldGoLiveUnguarded(t *testing.T) {
	cases := map[string]string{
		"no operationId":    "      x-ctrlz-auth: none\n      x-ctrlz-rate: auth\n",
		"no auth":           "      operationId: a\n      x-ctrlz-rate: auth\n",
		"no rate":           "      operationId: a\n      x-ctrlz-auth: none\n",
		"unknown auth":      "      operationId: a\n      x-ctrlz-auth: sesion\n      x-ctrlz-rate: auth\n",
		"admin auth on api": "      operationId: a\n      x-ctrlz-auth: admin\n      x-ctrlz-rate: auth\n",
		"unknown rate":      "      operationId: a\n      x-ctrlz-auth: none\n      x-ctrlz-rate: fast\n",
		"admin rate on api": "      operationId: a\n      x-ctrlz-auth: none\n      x-ctrlz-rate: admin-login\n",
		"negative body":     "      operationId: a\n      x-ctrlz-auth: none\n      x-ctrlz-rate: auth\n      x-ctrlz-max-body: -1\n",
	}
	for name, op := range cases {
		if _, err := apispec.Parse(doc(op), ratelimit.Tenant); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	dup := "paths:\n  /a:\n    get: {operationId: same, x-ctrlz-auth: none, x-ctrlz-rate: auth}\n  /b:\n    get: {operationId: same, x-ctrlz-auth: none, x-ctrlz-rate: auth}\n"
	if _, err := apispec.Parse([]byte(dup), ratelimit.Tenant); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("a repeated operationId: %v", err)
	}
}

func TestHealthOperationsAreOutsideThePipeline(t *testing.T) {
	d := "paths:\n  /healthz:\n    get: {tags: [health], operationId: healthz}\n"
	ops, err := apispec.Parse([]byte(d), ratelimit.Tenant)
	if err != nil || len(ops) != 0 {
		t.Fatalf("%v %v", ops, err)
	}
}

func TestOtherKeysOfAPathItemAreNotOperations(t *testing.T) {
	d := "paths:\n  /a:\n    parameters: [{name: x, in: query}]\n    summary: s\n    get: {operationId: g, x-ctrlz-auth: none, x-ctrlz-rate: auth}\n"
	ops, err := apispec.Parse([]byte(d), ratelimit.Tenant)
	if err != nil || len(ops) != 1 {
		t.Fatalf("%v %v", ops, err)
	}
}

// The tests that matter most: the real documents. A new route without both
// extensions, or with a value the service does not know, fails here before it
// can be merged (spec 2.2, 18.1).
func TestRealDocumentsPass(t *testing.T) {
	tenant, err := apispec.Parse(api.Tenant(), ratelimit.Tenant)
	if err != nil {
		t.Fatalf("api/openapi.yaml: %v", err)
	}
	admin, err := apispec.Parse(api.Admin(), ratelimit.Admin)
	if err != nil {
		t.Fatalf("api/admin-openapi.yaml: %v", err)
	}
	if len(tenant) == 0 || len(admin) == 0 {
		t.Fatal("a document with no operations")
	}
	// Every route that reaches the user's own data or changes a credential must
	// not be 'none'. Today's list: the three session routes.
	for _, o := range tenant {
		switch o.ID {
		case "logout", "logoutAll":
			if o.Auth == apispec.None {
				t.Errorf("%s must need a session", o.ID)
			}
		}
	}
}

// TestAdminFreshListIsMarked walks the admin document for the operations spec
// 10.5 lists as needing a fresh TOTP check. Routes that do not exist yet are not
// failures; each one that does must carry the marker.
func TestAdminFreshListIsMarked(t *testing.T) {
	want := map[string]bool{
		"PUT /settings/registration":                                  true,
		"PUT /settings/webauthn":                                      true,
		"POST /tenants/{tenant_id}/users/{user_id}/one-time-password": true,
		"PUT /sms/gateways/{provider}":                                true,
		"PUT /sms/routing":                                            true,
		"PUT /sms/limits":                                             true,
		"POST /sms/gateways/{provider}/test":                          true,
		"PUT /sms/gateways/{provider}/templates/{key}/{locale}":       true,
	}
	admin, err := apispec.Parse(api.Admin(), ratelimit.Admin)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range admin {
		if want[o.Key()] && o.Auth != apispec.AdminFresh {
			t.Errorf("%s must be admin-fresh (spec 10.5), is %s", o.Key(), o.Auth)
		}
	}
}

// TestEveryTenantOperationDeclaresItsP2Extensions: x-ctrlz-token, x-ctrlz-lock and x-ctrlz-outbox are on every operation
// of the tenant document (P2 spec 8.1), with a value of their closed sets, and the lock and the outbox agree with what the
// operation is: a write that meets the lock says so, and a read writes nothing.
func TestEveryTenantOperationDeclaresItsP2Extensions(t *testing.T) {
	ops, err := apispec.Parse(api.Tenant(), ratelimit.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		if err := apispec.CheckP2(op); err != nil {
			t.Error(err)
		}
		if op.Method == "GET" && (op.Lock != "none" || op.Outbox != "none") {
			t.Errorf("%s is a read and declares lock %s and outbox %s", op.ID, op.Lock, op.Outbox)
		}
	}
}

func TestCheckP2RefusesAMissingOrUnknownValue(t *testing.T) {
	for name, op := range map[string]apispec.Operation{
		"no token":   {ID: "a", Lock: "none", Outbox: "none"},
		"bad lock":   {ID: "a", Token: "none", Lock: "gard", Outbox: "none"},
		"bad outbox": {ID: "a", Token: "none", Lock: "none", Outbox: "rule"},
	} {
		if apispec.CheckP2(op) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// freshExempt are the state-changing operations of the ready admin that do not need a fresh code, with
// the reason. The one entry is how a session gets a fresh code at all.
var freshExempt = map[string]string{
	"POST /auth/totp/fresh": "it is the call that proves a code and opens the window",
}

// TestEveryStateChangingAdminOperationIsFresh is the rule of admin-r18-3 and admin-r18-10 by
// construction: an operation of the ready admin (class `admin`) that is not a read needs a code of the
// last two hours (session.ProofWindow, D88), so a copied cookie without the authenticator changes nothing. The set is not a list
// of names: it is every operation of the document, a route added later is judged the day it is added, and
// an exemption needs a reason here. (Before round 18 the list was by hand and left out creating a user or
// an invite, the text of an OTP message, revoking an invite and silencing an alert.)
func TestEveryStateChangingAdminOperationIsFresh(t *testing.T) {
	admin, err := apispec.Parse(api.Admin(), ratelimit.Admin)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, o := range admin {
		if o.Auth != apispec.Admin || o.Method == "GET" {
			continue
		}
		if _, ok := freshExempt[o.Key()]; ok {
			seen[o.Key()] = true
			continue
		}
		t.Errorf("%s changes state with a plain admin session; it must be admin-fresh, or exempt with a reason", o.Key())
	}
	for k := range freshExempt {
		if !seen[k] {
			t.Errorf("exemption %q matches no operation", k)
		}
	}
}

// TestEveryOperationOfBothDocumentsDeclaresItsTokenRule is the x-ctrlz-token rule of P3 6.5 over the tenant and the admin
// documents: a value on every operation, none on every admin one, and on an operation an API token may call a session class, a GET
// for a read token and exactly one group tag.
func TestEveryOperationOfBothDocumentsDeclaresItsTokenRule(t *testing.T) {
	for _, tc := range []struct {
		svc ratelimit.Service
		doc []byte
	}{{ratelimit.Tenant, api.Tenant()}, {ratelimit.Admin, api.Admin()}} {
		ops, err := apispec.Parse(tc.doc, tc.svc)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range ops {
			if op.Token == "" {
				t.Errorf("%s %s has no x-ctrlz-token", tc.svc, op.ID)
				continue
			}
			if err := apispec.CheckToken(tc.svc, op); err != nil {
				t.Errorf("%s: %v", tc.svc, err)
			}
		}
	}
}

func TestCheckTokenRefusesWhatATokenCannotDo(t *testing.T) {
	good := apispec.Operation{ID: "a", Method: "GET", Auth: apispec.Session, Token: "read", Tags: []string{"profiles"}}
	if err := apispec.CheckToken(ratelimit.Tenant, good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*apispec.Operation){
		"no value":          func(o *apispec.Operation) { o.Token = "" },
		"unknown value":     func(o *apispec.Operation) { o.Token = "rw" },
		"a reauth class":    func(o *apispec.Operation) { o.Auth = apispec.Reauth },
		"no session":        func(o *apispec.Operation) { o.Auth = apispec.None },
		"a read on a POST":  func(o *apispec.Operation) { o.Method = "POST" },
		"no group tag":      func(o *apispec.Operation) { o.Tags = []string{"auth"} },
		"two group tags":    func(o *apispec.Operation) { o.Tags = []string{"profiles", "options"} },
		"a tag with a case": func(o *apispec.Operation) { o.Tags = []string{"Profiles"} },
	} {
		o := good
		mutate(&o)
		if apispec.CheckToken(ratelimit.Tenant, o) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if apispec.CheckToken(ratelimit.Admin, good) == nil {
		t.Error("the admin service accepted an operation that takes a token")
	}
	adminNone := apispec.Operation{ID: "a", Method: "POST", Auth: apispec.Admin, Token: "none"}
	if err := apispec.CheckToken(ratelimit.Admin, adminNone); err != nil {
		t.Error(err)
	}
}

// stepUpIDs is the list of D88 (p1-auth 3.5a), by operationId. deleteTenant is its "delete user", which waited for P7.
var stepUpIDs = map[string]bool{
	"changePassword": true, "totpDisable": true, "regenerateRecoveryCodes": true, "passkeyFinish": true, "deletePasskey": true,
	"createApiToken": true, "revealXrayConfig": true, "uploadCertificate": true, "reissueOneTimePassword": true,
	"putDomainSettings": true, "putWebauthn": true, "approveNode": true, "revokeNode": true, "deleteTenant": true,
	// P8 (p7-admin-ops 5.11 and 5.12): the move of an account to another number, and the taking back of a deletion.
	"changeUserPhone": true, "undeleteTenant": true,
}

// TestTheEachTimeListIsD88s holds the marked operations of both documents equal to the owner's list: a route cannot ask for a
// proof every time by accident, and one on the list cannot lose the marker.
func TestTheEachTimeListIsD88s(t *testing.T) {
	got := map[string]bool{}
	for _, tc := range []struct {
		svc ratelimit.Service
		doc []byte
	}{{ratelimit.Tenant, api.Tenant()}, {ratelimit.Admin, api.Admin()}} {
		ops, err := apispec.Parse(tc.doc, tc.svc)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range ops {
			if o.StepUp {
				got[o.ID] = true
			}
			if o.ID == "passkeyBegin" && o.Auth != apispec.Session {
				t.Errorf("passkeyBegin is %s; it is session since AU2 (the proof is asked for at finish)", o.Auth)
			}
		}
	}
	for id := range stepUpIDs {
		if !got[id] {
			t.Errorf("%s is on D88's list and has no x-ctrlz-step-up", id)
		}
	}
	for id := range got {
		if !stepUpIDs[id] {
			t.Errorf("%s carries x-ctrlz-step-up and is not on D88's list", id)
		}
	}
}

// TestTheEachTimeMarkerIsChecked: Parse refuses every marker that cannot work, and GateAuth steps down one class only with the marker.
func TestTheEachTimeMarkerIsChecked(t *testing.T) {
	opOn := func(rate, method, auth, id, extra string) []byte {
		return []byte("paths:\n  /x/{id}:\n    " + method + ":\n      operationId: " + id + "\n      x-ctrlz-auth: " + auth + "\n      x-ctrlz-rate: " + rate + "\n" + extra)
	}
	op := func(method, auth, id, extra string) []byte { return opOn("sensitive", method, auth, id, extra) }
	bad := map[string][]byte{
		"another value":         op("post", "reauth", "a", "      x-ctrlz-step-up: always\n"),
		"a GET":                 op("get", "reauth", "a", "      x-ctrlz-step-up: each\n"),
		"class none":            op("post", "none", "a", "      x-ctrlz-step-up: each\n"),
		"class session":         op("post", "session", "a", "      x-ctrlz-step-up: each\n"),
		"session-setup, not it": op("post", "session-setup", "a", "      x-ctrlz-step-up: each\n"),
		"token read":            op("post", "reauth", "a", "      x-ctrlz-step-up: each\n      x-ctrlz-token: read\n"),
		"token write":           op("post", "reauth", "a", "      x-ctrlz-step-up: each\n      x-ctrlz-token: write\n"),
	}
	for name, d := range bad {
		if _, err := apispec.Parse(d, ratelimit.Tenant); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, auth := range []string{"admin", "admin-setup", "none"} {
		if _, err := apispec.Parse(op("post", auth, "a", "      x-ctrlz-step-up: each\n"), ratelimit.Admin); err == nil {
			t.Errorf("admin class %s: accepted", auth)
		}
	}
	for _, c := range []struct {
		svc  ratelimit.Service
		auth string
		id   string
		mark bool
		want apispec.Auth
	}{
		{ratelimit.Tenant, "reauth", "a", true, apispec.Session},
		{ratelimit.Tenant, "reauth", "a", false, apispec.Reauth},
		{ratelimit.Tenant, "session-setup", "changePassword", true, apispec.SessionSetup},
		{ratelimit.Admin, "admin-fresh", "a", true, apispec.Admin},
		{ratelimit.Admin, "admin-fresh", "a", false, apispec.AdminFresh},
	} {
		extra := ""
		if c.mark {
			extra = "      x-ctrlz-step-up: each\n"
		}
		rate := "sensitive"
		if c.svc == ratelimit.Admin {
			rate = "admin-write"
		}
		ops, err := apispec.Parse(opOn(rate, "post", c.auth, c.id, extra), c.svc)
		if err != nil || len(ops) != 1 {
			t.Fatalf("%+v: %v", c, err)
		}
		if ops[0].StepUp != c.mark || ops[0].GateAuth() != c.want {
			t.Errorf("%+v: StepUp=%v GateAuth=%s", c, ops[0].StepUp, ops[0].GateAuth())
		}
	}
}

// TestMatchTargetIsTheInverseOfFill: for every marked operation, a path filled with sample ids names the same operation again, and the
// shapes that must not match do not.
func TestMatchTargetIsTheInverseOfFill(t *testing.T) {
	for _, tc := range []struct {
		svc ratelimit.Service
		doc []byte
	}{{ratelimit.Tenant, api.Tenant()}, {ratelimit.Admin, api.Admin()}} {
		ops, err := apispec.Parse(tc.doc, tc.svc)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, o := range ops {
			if !o.StepUp {
				continue
			}
			n++
			p := apispec.Fill(o.Path, func(name string) string { return "0193f0e2-7c1a-7d00-8000-" + name })
			if strings.ContainsAny(p, "{}") {
				t.Errorf("%s: Fill left a parameter in %q", o.ID, p)
			}
			got, ok := apispec.MatchTarget(ops, o.Method, p)
			if !ok || got.ID != o.ID {
				t.Errorf("%s: %s %s matched %q (%v)", o.ID, o.Method, p, got.ID, ok)
			}
			if _, ok := apispec.MatchTarget(ops, "GET", p); ok {
				t.Errorf("%s: a GET matched", o.ID)
			}
			if _, ok := apispec.MatchTarget(ops, o.Method, p+"/extra"); ok {
				t.Errorf("%s: an extra segment matched", o.ID)
			}
			if _, ok := apispec.MatchTarget(ops, o.Method, p+"/"); ok {
				t.Errorf("%s: a trailing slash matched", o.ID)
			}
			if strings.Contains(o.Path, "{") {
				for _, evil := range []string{"%2F", "..", "a%2Fb", "a/b", "."} {
					q := apispec.Fill(o.Path, func(string) string { return evil })
					if _, ok := apispec.MatchTarget(ops, o.Method, q); ok {
						t.Errorf("%s: %q matched", o.ID, q)
					}
				}
			}
		}
		if n == 0 {
			t.Fatal("no marked operation in a document")
		}
		// A route without the marker is never a target, a path of the other document never matches, and a missing segment does not.
		for _, bad := range []struct{ m, p string }{
			{"POST", "/account/phone/change"}, {"POST", "/account"}, {"POST", ""}, {"POST", "account/password"}, {"DELETE", "/users"},
		} {
			if o, ok := apispec.MatchTarget(ops, bad.m, bad.p); ok {
				t.Errorf("%s %s matched %s", bad.m, bad.p, o.ID)
			}
		}
	}
	tenant, _ := apispec.Parse(api.Tenant(), ratelimit.Tenant)
	if _, ok := apispec.MatchTarget(tenant, "PUT", "/settings/webauthn"); ok {
		t.Error("an admin path matched in the tenant document")
	}
	if _, ok := apispec.MatchTarget(tenant, "POST", "/account/password"); !ok {
		t.Error("changePassword is a target")
	}
}

// TestStepUpForListsTheMarkedOperations: the audit rows of a step-up proof carry the operation id as a closed value (audit.StepUpFor), so
// the list of that type is exactly the operations marked x-ctrlz-step-up in the two documents. A route marked later without a member would
// make the audit write of its own proof refuse the row, and the proof would answer 500.
func TestStepUpForListsTheMarkedOperations(t *testing.T) {
	marked := map[string]bool{}
	for svc, b := range map[ratelimit.Service][]byte{ratelimit.Tenant: api.Tenant(), ratelimit.Admin: api.Admin()} {
		ops, err := apispec.Parse(b, svc)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range ops {
			if o.StepUp {
				marked[o.ID] = true
			}
		}
	}
	listed := map[string]bool{}
	for _, f := range audit.StepUpForIDs() {
		if !f.Valid() || f == "" {
			t.Errorf("%q is in the list and is not a member", f)
		}
		listed[string(f)] = true
	}
	for id := range marked {
		if !listed[id] {
			t.Errorf("the operation %s is marked x-ctrlz-step-up and is not in audit.StepUpForIDs", id)
		}
	}
	for id := range listed {
		if !marked[id] {
			t.Errorf("audit.StepUpForIDs names %s, which no document marks", id)
		}
	}
	if audit.StepUpFor("deleteEverything").Valid() {
		t.Error("an id off the list is a member")
	}
}

// x-ctrlz-pool (p5-analytics 6.2): ordinary when absent, the three others by name, and nothing else; a pool other than the ordinary one
// is a tenant's, so a route with no session cannot have one, and the real document names a pool on each analytics operation.
func TestPoolIsParsedAndChecked(t *testing.T) {
	op := func(pool string) string {
		return "      operationId: a\n      x-ctrlz-auth: session\n      x-ctrlz-rate: user-read\n" + pool
	}
	for _, c := range []struct{ pool, want string }{
		{"", apispec.PoolOrdinary}, {"      x-ctrlz-pool: ordinary\n", apispec.PoolOrdinary}, {"      x-ctrlz-pool: place\n", apispec.PoolPlace},
		{"      x-ctrlz-pool: analytics\n", apispec.PoolAnalytics}, {"      x-ctrlz-pool: stream\n", apispec.PoolStream},
	} {
		ops, err := apispec.Parse(doc(op(c.pool)), ratelimit.Tenant)
		if err != nil || len(ops) != 1 || ops[0].Pool != c.want {
			t.Errorf("pool %q: %v %+v", c.pool, err, ops)
		}
	}
	for name, pool := range map[string]string{"unknown": "      x-ctrlz-pool: fast\n", "wrong case": "      x-ctrlz-pool: Place\n"} {
		if _, err := apispec.Parse(doc(op(pool)), ratelimit.Tenant); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	noSession := "      operationId: a\n      x-ctrlz-auth: none\n      x-ctrlz-rate: auth\n      x-ctrlz-pool: analytics\n"
	if _, err := apispec.Parse(doc(noSession), ratelimit.Tenant); err == nil {
		t.Error("a pool on a route with no session was accepted")
	}
	ops, err := apispec.Parse(api.Tenant(), ratelimit.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"GET /analytics/status": apispec.PoolOrdinary, "GET /analytics/summary": apispec.PoolAnalytics, "GET /analytics/series": apispec.PoolAnalytics,
		"GET /analytics/top": apispec.PoolAnalytics, "GET /analytics/logs": apispec.PoolAnalytics, "GET /analytics/logs/export": apispec.PoolPlace,
		"GET /analytics/logs/stream": apispec.PoolStream,
	}
	for _, o := range ops {
		if w, ok := want[o.Key()]; ok {
			if o.Pool != w {
				t.Errorf("%s is in pool %q, want %q", o.Key(), o.Pool, w)
			}
			delete(want, o.Key())
		} else if strings.HasPrefix(o.Path, "/analytics/") {
			t.Errorf("%s has no pool in this test", o.Key())
		}
	}
	for k := range want {
		t.Errorf("%s is not in the document", k)
	}
}

// x-ctrlz-audit (p7-admin-ops 13.2 X1) is read into Operation.Audit and refused wherever it cannot be true.
func TestAuditIsParsedAndChecked(t *testing.T) {
	op := func(method, auth, extra string) []byte {
		return []byte("paths:\n  /x/{id}:\n    " + method + ":\n      operationId: a\n      x-ctrlz-auth: " + auth + "\n      x-ctrlz-rate: admin-write\n" + extra)
	}
	ok, err := apispec.Parse(op("post", "admin-fresh", "      x-ctrlz-audit: plan.update\n"), ratelimit.Admin)
	if err != nil || len(ok) != 1 || ok[0].Audit != "plan.update" {
		t.Fatalf("a good declaration: %+v %v", ok, err)
	}
	none, err := apispec.Parse(op("post", "admin-fresh", ""), ratelimit.Admin)
	if err != nil || none[0].Audit != "" {
		t.Fatalf("no declaration: %+v %v", none, err)
	}
	for name, d := range map[string][]byte{
		"no dot":               op("post", "admin-fresh", "      x-ctrlz-audit: planupdate\n"),
		"upper case":           op("post", "admin-fresh", "      x-ctrlz-audit: Plan.update\n"),
		"a space":              op("post", "admin-fresh", "      x-ctrlz-audit: plan. update\n"),
		"two dots":             op("post", "admin-fresh", "      x-ctrlz-audit: a.b.c\n"),
		"any character":        op("post", "admin-fresh", "      x-ctrlz-audit: plan-update\n"),
		"a GET":                op("get", "admin-fresh", "      x-ctrlz-audit: plan.list\n"),
		"a plain admin route":  op("post", "admin", "      x-ctrlz-audit: plan.update\n"),
		"a setup route":        op("post", "admin-setup", "      x-ctrlz-audit: plan.update\n"),
		"a route with no auth": op("post", "none", "      x-ctrlz-audit: plan.update\n"),
	} {
		if _, err := apispec.Parse(d, ratelimit.Admin); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The tenant document has no such extension: its trail is written by the flow.
	tenant := []byte("paths:\n  /x/{id}:\n    post:\n      operationId: a\n      x-ctrlz-auth: reauth\n      x-ctrlz-rate: sensitive\n      x-ctrlz-audit: plan.update\n")
	if _, err := apispec.Parse(tenant, ratelimit.Tenant); err == nil {
		t.Error("the tenant document accepted x-ctrlz-audit")
	}
}

// TestEveryAdminMutationDeclaresItsAuditEvent is X1 (p7-admin-ops 13.2) over every tag of the admin document: an operation that is not a read
// declares the one audit event its flow writes, or is named in apispec.AuditExempt with the reason it cannot. The two are held apart (an
// operation that does both fails), an event is declared by one operation unless apispec.AuditShared names the operations that share it, and
// the declared events are the typed events of internal/auth/audit and every typed admin event has a writer: a route, an exemption or the
// host command. The flow test of internal/adminapi (x1_test.go) holds the real rows to the same table.
func TestEveryAdminMutationDeclaresItsAuditEvent(t *testing.T) {
	ops, err := apispec.Parse(api.Admin(), ratelimit.Admin)
	if err != nil {
		t.Fatal(err)
	}
	typed := map[string]bool{}
	for _, ev := range audit.AdminEvents() {
		typed[ev.Action()] = true
	}
	exempt, shared, host := apispec.AuditExempt(), apispec.AuditShared(), apispec.AuditHostSide()
	byEvent := map[string][]string{}
	mutations, declared, exemptSeen := 0, 0, map[string]bool{}
	// X1: every mutation is admin-fresh, and the ones that are not are these seven (p1-auth 10.5: no session yet, or the account is in setup, or
	// the call is the proof itself) and nothing else. An operation added with auth admin or admin-setup, or an admin-fresh one put in the table
	// under a false "not admin-fresh" reason, makes the set differ.
	notFresh := []string{}
	for _, o := range ops {
		if o.Method == "GET" {
			if o.Audit != "" {
				t.Errorf("%s is a read and declares %s", o.ID, o.Audit)
			}
			continue
		}
		mutations++
		if o.Auth != apispec.AdminFresh {
			notFresh = append(notFresh, o.ID)
		}
		ex, isExempt := exempt[o.ID]
		switch {
		case o.Audit != "" && isExempt:
			t.Errorf("%s declares %s and is also exempt (%s): it is one or the other", o.ID, o.Audit, ex.Reason)
		case o.Audit == "" && !isExempt:
			t.Errorf("%s (%s) changes state and declares no x-ctrlz-audit and has no exemption", o.ID, o.Key())
		case isExempt:
			exemptSeen[o.ID] = true
			if strings.TrimSpace(ex.Reason) == "" {
				t.Errorf("the exemption of %s has no reason", o.ID)
			}
			for _, a := range ex.Writes {
				if !typed[a] {
					t.Errorf("the exemption of %s names %q, which is no typed admin event", o.ID, a)
				}
			}
		default:
			declared++
			if !typed[o.Audit] {
				t.Errorf("%s declares %q, which is no typed admin event of internal/auth/audit", o.ID, o.Audit)
			}
			byEvent[o.Audit] = append(byEvent[o.Audit], o.ID)
		}
	}
	sort.Strings(notFresh)
	wantNotFresh := []string{"ackAdminNotices", "adminLogin", "adminLogout", "adminTotpConfirm", "adminTotpFresh", "adminTotpSetup", "changeAdminPassword"}
	if !slices.Equal(notFresh, wantNotFresh) {
		t.Errorf("the mutations that are not admin-fresh are %v, X1 allows %v", notFresh, wantNotFresh)
	}
	for id := range exempt {
		if !exemptSeen[id] {
			t.Errorf("the exemption %q matches no mutation of the document", id)
		}
	}
	for ev, ids := range byEvent {
		sort.Strings(ids)
		want, isShared := shared[ev]
		switch {
		case len(ids) > 1 && !isShared:
			t.Errorf("%s is declared by %v: an event is declared once unless apispec.AuditShared names the operations", ev, ids)
		case isShared && !slices.Equal(ids, want):
			t.Errorf("%s is declared by %v, apispec.AuditShared says %v", ev, ids, want)
		}
	}
	for ev := range shared {
		if len(byEvent[ev]) < 2 {
			t.Errorf("apispec.AuditShared lists %s, which fewer than two operations declare", ev)
		}
	}
	// A route taken out of the document fails here before a page is left calling it. The count is 97 mutations: 26 audited by P7, 53 by this
	// rule, 18 exempt (seven that are not admin-fresh, four that write no row, seven that write one row for each item). The floor went from 95 to 96
	// with addIpClaimRange (CLAIMROUTE, p7-admin-ops 6.5, audit claim.admin_add): a tightening, so a route taken out later is still caught, and to 97 with
	// deleteIpClaimRange (p7-admin-ops 6.4, audit claim.admin_delete).
	if mutations != declared+len(exemptSeen) || mutations < 97 {
		t.Errorf("%d mutations, %d declared and %d exempt (97 at the last count)", mutations, declared, len(exemptSeen))
	}
	// The events the P7 spec itself names.
	p7 := map[string]string{"user.reset": "resetUser", "user.logout": "logoutUser", "profile.unlock_admin": "unlockProfile",
		"plan.create": "createPlan", "plan.update": "updatePlan", "plan.default": "makeDefaultPlan", "plan.delete": "deletePlan", "tenant.plan_change": "setTenantPlan",
		"tenant.caps_change": "setTenantEntitlements", "feedback.status": "setFeedbackStatus", "feedback.reply": "replyFeedback", "tenant.delete": "deleteTenant"}
	for want, id := range p7 {
		if !slices.Equal(byEvent[want], []string{id}) {
			t.Errorf("%s should be declared by %s alone, has %v", want, id, byEvent[want])
		}
	}
	// The other direction: every typed admin event has a writer.
	for a := range typed {
		_, hostSide := host[a]
		named := len(byEvent[a]) > 0 || hostSide
		for _, ex := range exempt {
			named = named || slices.Contains(ex.Writes, a)
		}
		if !named {
			t.Errorf("the admin event %s is declared by no route, named by no exemption and not in apispec.AuditHostSide", a)
		}
	}
	for a := range host {
		if !typed[a] {
			t.Errorf("apispec.AuditHostSide names %q, which is no typed admin event", a)
		}
		if len(byEvent[a]) > 0 {
			t.Errorf("%s is host side and also declared by %v", a, byEvent[a])
		}
	}
}

// The rule is judged over what it reads: a document with a mutation that has neither a declaration nor an exemption must not pass. The
// real document is the evidence above; this pins that Parse hands the mutations over with the field the rule reads.
func TestAuditDeclarationsAreReadFromTheRealDocument(t *testing.T) {
	ops, err := apispec.Parse(api.Admin(), ratelimit.Admin)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, o := range ops {
		if o.Method != "GET" && o.Audit != "" {
			n++
		}
	}
	if n < 77 {
		t.Errorf("%d operations declare an audit event, want at least 77", n)
	}
}
