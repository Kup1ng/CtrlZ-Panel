package catalogtest_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Tests of migration 0211 (p7-admin-ops 5.11): a deleted account has 168 hours in which it can be brought back, and nothing of it is erased
// inside them. They need Postgres 18 and run on GitHub Actions (D69). Every case that sits on a clock edge runs in one transaction, where
// now() does not move, so "one second before", "exactly" and "one second after" are exact.

// graceArrange is a tenant whose grace ends offset from the now() of the transaction: "1 second" is a second still to go, "0 seconds" is the
// moment itself, "-1 second" is a second over. It has its purge sequence and the open erasure row of an administrator, and no number to
// settle, which would refuse the way back (9.7).
func graceArrange(tenant, offset string) []string {
	return []string{
		`DELETE FROM ctrlz.restore_phones WHERE tenant_id = '` + tenant + `'`,
		`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '` + tenant + `'`,
		`UPDATE ctrlz.tenants SET deleted_at = now() - ctrlz.account_grace() + interval '` + offset + `', purge_seq = 1 WHERE id = '` + tenant + `'`,
		`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ('` + tenant + `', 'admin', false)`,
	}
}

// deletedAgo is graceArrange for an age of the deletion.
func deletedAgo(tenant, ago string) []string {
	a := graceArrange(tenant, "0 seconds")
	a[2] = `UPDATE ctrlz.tenants SET deleted_at = now() - interval '` + ago + `', purge_seq = 1 WHERE id = '` + tenant + `'`
	return a
}

// TestP8GraceEdges: with T = deleted_at + account_grace(), the undo works only while now() < T, the purges only once now() > T, and neither at
// T itself. Catches: a >= or <= in place of > or < in any of the three functions and the status trigger, and a purge that runs early.
func TestP8GraceEdges(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	undo := `SELECT ctrlz_fn.admin_undo_delete()`
	purge := `SELECT ctrlz_fn.worker_purge_tenant('` + b + `')`
	traces := `SELECT ctrlz_fn.worker_purge_tenant_traces('` + b + `')`
	invite := `INSERT INTO ctrlz.invites (token_hash, phone_e164, expires_at, accepted_tenant_id, used_at)
		VALUES (sha256('p8-edge'::bytea), '+989150000077', now() + interval '1 day', '` + b + `', now())`
	invites := `SELECT count(*)::text FROM ctrlz.invites WHERE accepted_tenant_id = '` + b + `'`
	restore := `UPDATE ctrlz.tenants SET status = 'active', deleted_at = NULL, purge_seq = NULL WHERE id = $1`

	for _, c := range []struct {
		offset, when string
		undo         string
		purge, code  string
		invitesLeft  string
		restored     int64
		restoreCode  string
	}{
		{"1 second", "a second before the end", "ok", "", "CZ003", "1", 1, ""},
		{"0 seconds", "at the end itself", "not_undoable", "", "CZ003", "1", 0, "42501"},
		{"-1 second", "a second after the end", "not_undoable", "true", "", "0", 0, "42501"},
	} {
		got, code := h.p5Run("admin", &b, graceArrange(b, c.offset), undo)
		wantVal(t, "undo "+c.when, got, code, c.undo, "")
		got, code = h.p5Run("worker", nil, graceArrange(b, c.offset), purge)
		wantVal(t, "purge "+c.when, got, code, c.purge, c.code)
		got, code = h.p5Then("worker", nil, traces, invites, append(graceArrange(b, c.offset), invite)...)
		wantVal(t, "the invites after the trace purge "+c.when, got, code, c.invitesLeft, "")
		// The trigger on the status holds the same edge by itself, for a function that would forget to ask.
		n, code := h.p5Rows("scoped", &b, graceArrange(b, c.offset), restore, b)
		if n != c.restored || code != c.restoreCode {
			t.Errorf("the status write of ctrlz_scoped %s: %d rows, SQLSTATE %q, want %d and %q", c.when, n, code, c.restored, c.restoreCode)
		}
	}
	// The other tenant is as it was through an undo and through a purge of B.
	others := fmt.Sprintf(`SELECT (SELECT status FROM ctrlz.tenants WHERE id = '%[1]s') || '/' || (SELECT count(*) FROM ctrlz.users WHERE tenant_id = '%[1]s')::text`, a)
	got, code := h.p5Then("admin", &b, undo, others, graceArrange(b, "1 second")...)
	wantVal(t, "A after the undo of B", got, code, "active/1", "")
	got, code = h.p5Then("worker", nil, purge, others, graceArrange(b, "-1 second")...)
	wantVal(t, "A after the purge of B", got, code, "active/1", "")
	// A's context cannot bring back B.
	got, code = h.p5Run("admin", &a, graceArrange(b, "1 second"), undo)
	wantVal(t, "an undo in A's context while B is deleting", got, code, "not_undoable", "")
}

// TestP8GraceIsHoursNotDays: the length is 168 hours in every session, also across a clock change. Catches: interval '7 days', which is 167
// hours in the week that Europe/Berlin moves its clocks forward.
func TestP8GraceIsHoursNotDays(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	for _, zone := range []string{"UTC", "Europe/Berlin", "Asia/Tehran"} {
		got, code := h.p5Run("worker", nil, []string{`SET LOCAL TimeZone = '` + zone + `'`},
			`SELECT extract(epoch FROM (timestamptz '2027-03-31 12:00:00+00' - (timestamptz '2027-03-31 12:00:00+00' - ctrlz.account_grace())))::int::text`)
		wantVal(t, "the grace in "+zone, got, code, "604800", "")
	}
}

// TestP8TheOldWorkerCannotEraseEarly: the worker of the previous release asks after 24 hours in its own SQL, and the restore replays the
// erasures as the superuser. Inside the grace neither gets a purge of the analytics, and the old worker cannot write the stamp that would end
// the undo. Catches: either trigger of 0211 dropped, disabled or narrowed.
func TestP8TheOldWorkerCannotEraseEarly(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	open := `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason) VALUES ($1, 'all', now() + interval '1 day', 'account')`
	stamp := `UPDATE ctrlz.account_erasures SET nodes_cleared_at = now() WHERE tenant_id = '` + b + `'`
	stamped := `SELECT (nodes_cleared_at IS NOT NULL)::text FROM ctrlz.account_erasures WHERE tenant_id = '` + b + `'`

	for _, c := range []struct {
		ago     string
		rows    int64
		stamped string
		undo    string
	}{
		{"25 hours", 0, "false", "ok"},
		{"167 hours", 0, "false", "ok"},
		{"169 hours", 1, "true", "not_undoable"},
	} {
		n, code := h.p5Rows("worker", nil, deletedAgo(b, c.ago), open, b)
		if code != "" || n != c.rows {
			t.Errorf("an account purge of a deletion %s old: %d rows, SQLSTATE %q, want %d and no error", c.ago, n, code, c.rows)
		}
		got, code := h.p5Then("worker", nil, stamp, stamped, deletedAgo(b, c.ago)...)
		wantVal(t, "the nodes stamp of a deletion "+c.ago+" old", got, code, c.stamped, "")
		got, code = h.p5Run("admin", &b, deletedAgo(b, c.ago), `SELECT ctrlz_fn.admin_undo_delete()`)
		wantVal(t, "an undo of a deletion "+c.ago+" old", got, code, c.undo, "")
	}
	// An account that is not ending takes its purge and its stamp as before, and so does another tenant while B waits.
	n, code := h.p5Rows("worker", nil, deletedAgo(b, "25 hours"), open, a)
	if code != "" || n != 1 {
		t.Errorf("a purge row of A while B waits: %d rows, SQLSTATE %q", n, code)
	}

	// The superuser, as the replay of a restore is (9.6 step 9).
	for _, s := range deletedAgo(b, "25 hours") {
		h.exec(s)
	}
	h.exec(open, b)
	if got := h.str(`SELECT count(*)::text FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'account'`, b); got != "0" {
		t.Errorf("a superuser opened %s account purges inside the grace, want none", got)
	}
}

// TestP8AccountsWaitingAtTheUpgrade: the migration rewrites no date, so an account deleted before it gets the rest of 168 hours from its own
// deleted_at. One whose erasure had already begun (nodes_cleared_at written by the old worker) is not brought back, and is purged when its
// grace ends like any other.
func TestP8AccountsWaitingAtTheUpgrade(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := h.B.Tenant.String()
	begun := func(ago string) []string {
		return append(deletedAgo(b, ago), `UPDATE ctrlz.account_erasures SET nodes_cleared_at = now() - interval '1 minute' WHERE tenant_id = '`+b+`'`)
	}
	got, code := h.p5Run("admin", &b, begun("25 hours"), `SELECT ctrlz_fn.admin_undo_delete()`)
	wantVal(t, "an undo after the erasure began", got, code, "not_undoable", "")
	got, code = h.p5Run("worker", nil, begun("25 hours"), `SELECT ctrlz_fn.worker_purge_tenant('`+b+`')`)
	wantVal(t, "a purge of it inside the grace", got, code, "", "CZ003")
	got, code = h.p5Run("worker", nil, begun("169 hours"), `SELECT ctrlz_fn.worker_purge_tenant('`+b+`')`)
	wantVal(t, "a purge of it after the grace", got, code, "true", "")
}

// TestP8UndoOfTheUsersOwnDeletion: the user's own deletion comes back on the sixth day. The DNS of the account is marked to be built again;
// what the deletion ended stays ended.
func TestP8UndoOfTheUsersOwnDeletion(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := h.B.Tenant.String()
	got, code := h.p5Then("admin", &b, `SELECT ctrlz_fn.admin_undo_delete()`, fmt.Sprintf(`SELECT
		(SELECT status || '/' || (deleted_at IS NULL)::text FROM ctrlz.tenants WHERE id = '%[1]s') || '/' ||
		(SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = '%[1]s' AND revoked_at IS NULL)::text || '/' ||
		(SELECT count(*) FROM ctrlz.api_tokens WHERE tenant_id = '%[1]s' AND revoked_at IS NULL)::text || '/' ||
		(SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = '%[1]s' AND aggregate_type = 'endpoint_set')::text`, b),
		`DELETE FROM ctrlz.restore_phones WHERE tenant_id = '`+b+`'`,
		`SELECT pg_catalog.set_config('ctrlz.tenant_id', '`+b+`', true)`,
		`SELECT ctrlz_fn.tenant_begin_delete(false)`,
		// What the route of the deletion ends beside the function (P5 7.4).
		`UPDATE ctrlz.sessions SET revoked_at = now() WHERE tenant_id = '`+b+`' AND revoked_at IS NULL`,
		`UPDATE ctrlz.api_tokens SET revoked_at = now() WHERE tenant_id = '`+b+`' AND revoked_at IS NULL`,
		`UPDATE ctrlz.tenants SET deleted_at = now() - interval '144 hours' WHERE id = '`+b+`'`,
		`DELETE FROM ctrlz.policy_outbox WHERE tenant_id = '`+b+`'`)
	wantVal(t, "the undo of the user's own deletion", got, code, "active/true/0/0/1", "")
}

// TestP8AStampThatArrivesDuringAnUndoTakesItBack: an undo that began before the end of the grace can still be running when the worker starts
// the erasure. The undo waits for the tenant row, the stamp is committed meanwhile, and the whole undo is rolled back. Catches: the last
// UPDATE of admin_undo_delete without its condition on nodes_cleared_at, or a function that keeps the status change after that UPDATE found
// no row.
func TestP8AStampThatArrivesDuringAnUndoTakesItBack(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := h.B.Tenant.String()
	for _, s := range deletedAgo(b, "1 hour") {
		h.exec(s)
	}
	worker, err := h.fresh().Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Rollback(h.ctx)
	if _, err := worker.Exec(h.ctx, `SELECT 1 FROM ctrlz.tenants WHERE id = $1 FOR UPDATE`, b); err != nil {
		t.Fatal(err)
	}
	undo := h.guardSession("admin", &b)
	wait := h.startBlocked(h.fresh(), undo, "the undo", func() (string, error) { return h.outcomeOf(undo, `SELECT ctrlz_fn.admin_undo_delete()`) })
	// As the superuser, which the trigger account_erasure_waits lets through: the clock of this test cannot be moved past T under the undo.
	if _, err := worker.Exec(h.ctx, `UPDATE ctrlz.account_erasures SET nodes_cleared_at = now() WHERE tenant_id = $1`, b); err != nil {
		t.Fatal(err)
	}
	if err := worker.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := wait(); err != nil || out != "not_undoable" {
		t.Fatalf("the undo answered %q (%v), want not_undoable", out, err)
	}
	if err := undo.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	got := h.str(fmt.Sprintf(`SELECT (SELECT status FROM ctrlz.tenants WHERE id = '%[1]s') || '/' ||
		(SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = '%[1]s' AND undone_at IS NOT NULL)::text || '/' ||
		(SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = '%[1]s' AND action = 'account.undelete')::text || '/' ||
		(SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = '%[1]s' AND kind = 'account_undeleted')::text`, b))
	if got != "deleting/0/0/0" {
		t.Errorf("after the refused undo: %q, want deleting/0/0/0", got)
	}
}

// graceLiteral finds a comparison of the time a deletion began with a length written in place.
var graceLiteral = regexp.MustCompile(`(?is)\b(deleted_at|requested_at)\b\s*(<=|>=|<|>)[^;]{0,80}?\binterval\b`)

// TestP8TheGraceIsWrittenOnce reads the live body of every function that touches a deletion. Catches: a later migration that writes a body
// out again with its own '24 hours' or '7 days', which would purge early or end the undo early without any other test of that function
// noticing until the next edge.
func TestP8TheGraceIsWrittenOnce(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	rows, err := h.super.Query(h.ctx, `SELECT n.nspname || '.' || p.proname, p.prosrc FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname IN ('ctrlz', 'ctrlz_fn') AND p.prosrc ~ '\m(deleted_at|account_erasures)\M' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	calls := map[string]bool{}
	for rows.Next() {
		var name, body string
		if err := rows.Scan(&name, &body); err != nil {
			t.Fatal(err)
		}
		if found := graceLiteral.FindString(body); found != "" {
			t.Errorf("%s compares a deletion's time with a length of its own (%q): use ctrlz.account_grace()", name, found)
		}
		if strings.Contains(body, "ctrlz.account_grace()") {
			calls[name] = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ctrlz.tenants_status_moves", "ctrlz.account_purge_waits", "ctrlz.account_erasure_waits",
		"ctrlz_fn.admin_undo_delete", "ctrlz_fn.worker_purge_tenant", "ctrlz_fn.worker_purge_tenant_traces"} {
		if !calls[name] {
			t.Errorf("%s does not call ctrlz.account_grace()", name)
		}
	}
}

// TestP8AnUndoPutsBackWhatTheDeletionEnded: an administrator's deletion ends the suspension, the hold of the account, the holds of its
// Endpoints and its suspended claims; taking it back returns all of them but the claims, which stay released and are only recorded
// (review ACCOUNT-S4-1). Tenant A holds an Endpoint of its own through both calls and must still be active and hold it. Catches: the
// status written back as 'active', a hold not restored, a hold put on an account or an Endpoint that had none, a suspended claim revived,
// the facts left out of the record, and a change that reaches the other tenant.
func TestP8AnUndoPutsBackWhatTheDeletionEnded(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	both := `SELECT ctrlz_fn.admin_begin_delete(false); SELECT ctrlz_fn.admin_undo_delete()`
	after := fmt.Sprintf(`SELECT
		(SELECT status || '/' || admin_hold::text FROM ctrlz.tenants WHERE id = '%[1]s') || '/' ||
		(SELECT bool_and(admin_hold)::text || ',' || bool_or(admin_hold)::text FROM ctrlz.endpoints WHERE tenant_id = '%[1]s') || '/' ||
		(SELECT string_agg(DISTINCT state, ',') FROM ctrlz.ip_claims WHERE tenant_id = '%[1]s') || '/' ||
		(SELECT was_suspended::text || ',' || was_held::text || ',' || had_suspended_claim::text || ',' ||
		        (cardinality(held_endpoint_ids) = (SELECT count(*) FROM ctrlz.endpoints e WHERE e.tenant_id = x.tenant_id AND e.admin_hold))::text
		   FROM ctrlz.account_erasures x WHERE x.tenant_id = '%[1]s' AND x.undone_at IS NOT NULL AND x.done_at IS NULL) || '/' ||
		(SELECT status || ',' || (SELECT bool_and(admin_hold)::text FROM ctrlz.endpoints e WHERE e.tenant_id = t.id) FROM ctrlz.tenants t WHERE t.id = '%[2]s')`, b, a)
	base := []string{
		`DELETE FROM ctrlz.restore_phones WHERE tenant_id = '` + b + `'`,
		`UPDATE ctrlz.endpoints SET admin_hold = true WHERE tenant_id = '` + a + `'`,
	}
	for _, c := range []struct {
		what    string
		arrange []string
		want    string
	}{
		{
			"suspended with every hold",
			[]string{
				`UPDATE ctrlz.tenants SET status = 'suspended', admin_hold = true WHERE id = '` + b + `'`,
				`UPDATE ctrlz.endpoints SET admin_hold = true WHERE tenant_id = '` + b + `'`,
				`UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE tenant_id = '` + b + `'`,
			},
			"suspended/true/true,true/released/true,true,true,true/active,true",
		},
		{
			"suspended with DNS left running",
			[]string{`UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = '` + b + `'`},
			"suspended/false/false,false/active/true,false,false,true/active,true",
		},
		{"an active account", nil, "active/false/false,false/active/false,false,false,true/active,true"},
	} {
		got, code := h.p5Then("admin", &b, both, after, append(append([]string{}, base...), c.arrange...)...)
		wantVal(t, c.what, got, code, c.want, "")
	}
}

// TestP8TheSweepLeavesADeletingAccountAndAnUndoStartsItsDaysAgain (J46-data2-1): A's and B's claims have auto_delete on and have been quiet
// for eight days. While B is being deleted the sweep releases A's alone, since nobody can query an address of an account that compiles to
// nothing; after B's undo its seven days start again, and the next sweep still releases A's alone. Catches: a sweep that does not read the
// account's status, an undo that leaves the claims' old date, and an undo that dates the other tenant's claims.
func TestP8TheSweepLeavesADeletingAccountAndAnUndoStartsItsDaysAgain(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	// Written past the trigger that dates every update.
	quiet := []string{
		`SET LOCAL session_replication_role = replica`,
		`UPDATE ctrlz.ip_claims SET auto_delete = true, last_seen_at = NULL, proven_at = now() - interval '8 days', updated_at = now() - interval '8 days'
			WHERE tenant_id IN ('` + a + `', '` + b + `')`,
		`SET LOCAL session_replication_role = origin`,
	}
	sweep := `SELECT released FROM ctrlz_fn.ip_claim_sweep(extract(epoch FROM now() - interval '7 days')::bigint, 1000, gen_random_uuid())`
	states := fmt.Sprintf(`SELECT (SELECT string_agg(DISTINCT state, ',') FROM ctrlz.ip_claims WHERE tenant_id = '%[1]s') || '/' ||
		(SELECT string_agg(DISTINCT state, ',') FROM ctrlz.ip_claims WHERE tenant_id = '%[2]s') || '/' ||
		(SELECT status FROM ctrlz.tenants WHERE id = '%[2]s')`, a, b)
	deleting := append(append([]string{}, quiet...), graceArrange(b, "24 hours")...)
	undone := append(append([]string{}, deleting...),
		`SELECT pg_catalog.set_config('ctrlz.tenant_id', '`+b+`', true)`,
		`SELECT ctrlz_fn.admin_undo_delete()`)

	got, code := h.p5Then("worker", nil, sweep, states, deleting...)
	wantVal(t, "a sweep while B is being deleted", got, code, "released/active/deleting", "")
	got, code = h.p5Then("worker", nil, sweep, states, undone...)
	wantVal(t, "a sweep after B's undo", got, code, "released/active/active", "")
	// The undo dates B's claims and no other's.
	got, code = h.p5Then("admin", &b, `SELECT ctrlz_fn.admin_undo_delete()`, fmt.Sprintf(`SELECT
		(SELECT bool_and(updated_at = now())::text FROM ctrlz.ip_claims WHERE tenant_id = '%[2]s') || '/' ||
		(SELECT bool_or(updated_at = now())::text FROM ctrlz.ip_claims WHERE tenant_id = '%[1]s')`, a, b), deleting...)
	wantVal(t, "the dates after B's undo", got, code, "true/false", "")
}
