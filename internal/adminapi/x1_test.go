package adminapi

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
)

// X1 of p7-admin-ops 13.2 (T-332), the part that needs a database. The document side (every mutation declares its event or is exempt with a
// reason, the events are the typed ones) is internal/apispec TestEveryAdminMutationDeclaresItsAuditEvent, and the read-only side (every GET
// opens a read-only transaction) is internal/apispec TestEveryAdminGetReachesTheStoreReadOnly. The two tests here are what only a running
// service can say:
//
//	TestX1AStaleWindowOrAMissingTokenWritesNothing: each admin-fresh operation, sent with a session whose fresh window ended, is 403
//	  totp_fresh_required (step-up operations: 403 step_up_required, with a fresh window too, because they never read the window), and the
//	  database is as it was.
//	TestX1EveryMutationWritesItsDeclaredRow: each operation's success case of the isolation harness leaves exactly the audit row its
//	  document declares, and a read leaves none.

// x1Fingerprint is a digest of every table of the schema but admin_sessions, which the session gate itself touches (last seen). A refused
// call that changed any other row, or added one, changes it, and the table is named.
func (r *rig) x1Fingerprint(t *testing.T) map[string]string {
	t.Helper()
	var tables []string
	r.env.Scan(t, `SELECT coalesce(array_agg(c.relname::text ORDER BY c.relname), '{}') FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
	  WHERE n.nspname = 'ctrlz' AND c.relkind = 'r' AND c.relname <> 'admin_sessions'`, nil, &tables)
	if len(tables) < 50 {
		t.Fatalf("only %d tables in the schema: the fingerprint would prove nothing", len(tables))
	}
	out := make(map[string]string, len(tables))
	for _, name := range tables {
		var h string
		r.env.Scan(t, fmt.Sprintf(`SELECT count(*)::text || ':' || coalesce(md5(string_agg(x::text, '|' ORDER BY x::text)), '') FROM ctrlz."%s" x`, name), nil, &h)
		out[name] = h
	}
	return out
}

func x1Diff(before, after map[string]string) []string {
	var changed []string
	for k, v := range after {
		if before[k] != v {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

func TestX1AStaleWindowOrAMissingTokenWritesNothing(t *testing.T) {
	r := newRig(t)
	seed := r.setupAdmin(t, true)
	b := r.browser()
	b.mustLogin(seed)
	// The browser would make the token of an every-time route by itself; the question here is what the gate says to a request with none.
	b.noStepUp = true
	// The walk is more than 60 writes from one session, so the rig's clock moves as the other walks of this package do.
	writes := 0
	pace := func(op apispec.Operation) {
		if op.Rate == "admin-write" {
			if writes++; writes%50 == 0 {
				r.ck.add(time.Minute)
			}
		}
		r.ck.add(2 * time.Second)
	}
	audits := func() int { return r.count(t, `SELECT count(*) FROM ctrlz.audit_log`) }
	// idle is the sliding idle limit of the live session. The session gate slides it (one pool ask of its own, AdminTouch) on the first call
	// after the touch margin has passed, whatever the route is, so a call that moved it asked the pool once for the gate and not for a handler.
	idle := func() time.Time {
		var at time.Time
		r.env.Scan(t, `SELECT max(idle_expires_at) FROM ctrlz.admin_sessions WHERE revoked_at IS NULL`, nil, &at)
		return at
	}

	type refusal struct {
		op    apispec.Operation
		asked uint64
	}
	walk := func(label string, steps func(op apispec.Operation) bool, wantCode func(op apispec.Operation) string) []refusal {
		var done []refusal
		for _, op := range adminOps(t) {
			if op.Auth != apispec.AdminFresh || !steps(op) {
				continue
			}
			p, body := sampleRequest(t, op)
			pace(op)
			rows, asked0, idle0 := audits(), r.adm.Asked(), idle()
			res := b.call(op.Method, p, body, sampleHeader(t, op))
			asked := r.adm.Asked() - asked0
			if !idle().Equal(idle0) {
				asked-- // the gate's own touch, not a handler's ask
			}
			res.want(403, wantCode(op))
			if n := audits(); n != rows {
				t.Errorf("%s %s: the refused call left %d audit rows", label, op.Key(), n-rows)
			}
			done = append(done, refusal{op, asked})
		}
		return done
	}
	stepUp := func(op apispec.Operation) bool { return op.StepUp }
	all := func(apispec.Operation) bool { return true }
	freshOrToken := func(op apispec.Operation) string {
		if op.StepUp {
			return "step_up_required"
		}
		return "totp_fresh_required"
	}

	// 1. A window that ended 3 hours ago: every admin-fresh operation, with its own refusal.
	r.env.Exec(t, `UPDATE ctrlz.admin_sessions SET totp_verified_at = now() - interval '3 hours' WHERE revoked_at IS NULL`)
	before := r.x1Fingerprint(t)
	stale := walk("stale window", all, freshOrToken)
	if len(stale) < 60 {
		t.Fatalf("only %d admin-fresh operations were walked", len(stale))
	}
	// 2. A window that is live: the step-up operations still refuse, since a live window does not serve them (p1-auth 3.5a).
	r.env.Exec(t, `UPDATE ctrlz.admin_sessions SET totp_verified_at = now() WHERE revoked_at IS NULL`)
	live := walk("live window, no token", stepUp, func(apispec.Operation) string { return "step_up_required" })
	if len(live) < 8 {
		t.Fatalf("only %d step-up operations were walked", len(live))
	}
	if diff := x1Diff(before, r.x1Fingerprint(t)); len(diff) > 0 {
		t.Errorf("the refused calls changed %s", strings.Join(diff, ", "))
	}
	// Before any statement: the gate costs the same number of pool asks whatever the handler behind it would have done. A handler that ran
	// would ask the pool at least once more, so an operation with a larger count than the cheapest one is one whose handler ran.
	for _, set := range [][]refusal{stale, live} {
		// A step-up operation is refused by another check than a window one, so each kind is compared with its own kind.
		floors := map[bool]uint64{}
		for _, x := range set {
			if f, ok := floors[x.op.StepUp]; !ok || x.asked < f {
				floors[x.op.StepUp] = x.asked
			}
		}
		for _, x := range set {
			if floor := floors[x.op.StepUp]; x.asked != floor {
				t.Errorf("%s asked the pool %d times when refused, the gate alone asks %d: the handler ran", x.op.Key(), x.asked, floor)
			}
		}
	}
}

// x1Hooks are the hooks of the isolation harness that judge the audit rows of a call: Before notes the last row, After reads what the call
// added. The harness runs one fixture for every operation of the document, so a route added later is held to its declaration by being in it.
// hooks are the hooks of TestIsolation without the audit ones.
func (e *admIso) hooks() isolation.Hooks {
	return isolation.Hooks{
		Reset:   func(w isolation.Who) { e.db.Reset(w, "") },
		Digest:  e.db.Digest,
		Shape:   e.db.Shape,
		Leaks:   func() []string { return nil },
		ACookie: func() string { return "" },
	}
}

func (e *admIso) x1Hooks(byID map[string]apispec.Operation) isolation.Hooks {
	t := e.t()
	exempt := apispec.AuditExempt()
	h := e.hooks()
	h.Before = func(isolation.Who) any {
		var last int64
		e.r.env.Scan(t, `SELECT coalesce(max(id), 0) FROM ctrlz.audit_log`, nil, &last)
		return last
	}
	h.After = func(id string, _ isolation.Who, before any, _ isolation.Result) []string {
		var got []string
		e.r.env.Scan(t, `SELECT coalesce(array_agg(action ORDER BY id), '{}') FROM ctrlz.audit_log WHERE id > $1`, []any{before.(int64)}, &got)
		op, ok := byID[id]
		if !ok {
			return []string{fmt.Sprintf("%s is no operation of the document", id)}
		}
		switch {
		case op.Method == "GET":
			if len(got) > 0 {
				return []string{fmt.Sprintf("%s is a read and left audit rows %v", id, got)}
			}
		case op.Audit != "":
			// A step-up operation is called through a token that its own call made (POST /auth/totp/fresh {for}), which writes the
			// row of that proof: it belongs to the proof and not to the operation.
			if op.StepUp {
				got = slices.DeleteFunc(got, func(a string) bool { return a == "admin.totp_fresh" })
			}
			if !slices.Equal(got, []string{op.Audit}) {
				return []string{fmt.Sprintf("%s declares %s and its call left the audit rows %v", id, op.Audit, got)}
			}
		default:
			ex, ok := exempt[id]
			if !ok {
				return []string{fmt.Sprintf("%s declares no event and has no exemption", id)}
			}
			if op.StepUp {
				got = slices.DeleteFunc(got, func(a string) bool { return a == "admin.totp_fresh" })
			}
			// An exemption lets an operation write other rows than one, not none: a per-item operation whose call changed an item leaves a row.
			if ex.PerItem && len(got) == 0 {
				return []string{fmt.Sprintf("%s is exempt as a per-item operation (%v) and its call left no audit row", id, ex.Writes)}
			}
			for _, a := range got {
				if !slices.Contains(ex.Writes, a) {
					return []string{fmt.Sprintf("%s is exempt for writing %v and its call left %s", id, ex.Writes, a)}
				}
			}
		}
		return nil
	}
	return h
}

func TestX1EveryMutationWritesItsDeclaredRow(t *testing.T) {
	r := newRig(t)
	e := &admIso{r: r}
	e.db = &isolation.Tenants{Env: r.env, T: t, Phones: func(w isolation.Who) []string {
		if w == isolation.A {
			return []string{r.env.A.Phone}
		}
		return []string{r.env.B.Phone}
	}}
	byID := map[string]apispec.Operation{}
	var ops []isolation.Op
	for _, op := range adminOps(t) {
		byID[op.ID] = op
		if _, pending := p7Pending()[op.ID]; pending {
			continue
		}
		ops = append(ops, isolation.Op{ID: op.ID, Method: op.Method})
	}
	fixtures := e.fixtures()
	for id, f := range e.noticeFixtures() {
		fixtures[id] = f
	}
	isolation.Run(t, ops, fixtures, e.x1Hooks(byID))
}
