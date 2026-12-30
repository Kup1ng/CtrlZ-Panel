package catalogtest_test

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Shared/identity"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Tests of migration 0108 (P5 A3, docs/specs/p5-analytics.md 3.3 and 11.1). Every grant, policy, constraint and function has a case that must
// be refused and one that must pass, as the role that really writes; the tenant tables (analytics_purges, domain_tests, filter_preview_results,
// analytics_read_floors) have two tenants, and the two functions that end an account have one case for each of their conditions. They need
// Postgres 18 and run on GitHub Actions (D69).

// p5Run runs the arrange statements as the superuser, then query as role with the tenant setting guc (nil: none), in one transaction that is
// rolled back. It returns the first column of the first row as text ("" for no row) and the SQLSTATE of the first failure.
func (h *harness) p5Run(role string, guc *string, arrange []string, query string, args ...any) (string, string) {
	h.t.Helper()
	tx, err := h.super.Begin(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Rollback(h.ctx)
	for _, s := range arrange {
		if _, err := tx.Exec(h.ctx, s); err != nil {
			h.t.Fatalf("arrange: %v\n%s", err, s)
		}
	}
	if role != "" {
		if _, err := tx.Exec(h.ctx, "SET LOCAL ROLE "+pgx.Identifier{"ctrlz_" + role}.Sanitize()); err != nil {
			h.t.Fatalf("set role %s: %v", role, err)
		}
	}
	if guc != nil {
		if _, err := tx.Exec(h.ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", *guc); err != nil {
			h.t.Fatal(err)
		}
	}
	var out any
	if err := tx.QueryRow(h.ctx, query, args...).Scan(&out); err != nil {
		if err == pgx.ErrNoRows {
			return "", ""
		}
		if pe := pgErr(err); pe != nil {
			return "", pe.Code
		}
		h.t.Fatalf("%s: %v", query, err)
	}
	if out == nil {
		return "", ""
	}
	return fmt.Sprint(out), ""
}

// p5Then runs call as role (with the tenant setting guc), then check as the superuser in the same transaction, and returns the first column of
// the check. It shows what a call wrote, which one statement cannot (it reads the snapshot of its start).
func (h *harness) p5Then(role string, guc *string, call, check string, arrange ...string) (string, string) {
	h.t.Helper()
	tx, err := h.super.Begin(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Rollback(h.ctx)
	for _, s := range arrange {
		if _, err := tx.Exec(h.ctx, s); err != nil {
			h.t.Fatalf("arrange: %v\n%s", err, s)
		}
	}
	if _, err := tx.Exec(h.ctx, "SET LOCAL ROLE "+pgx.Identifier{"ctrlz_" + role}.Sanitize()); err != nil {
		h.t.Fatalf("set role %s: %v", role, err)
	}
	if guc != nil {
		if _, err := tx.Exec(h.ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", *guc); err != nil {
			h.t.Fatal(err)
		}
	}
	if _, err := tx.Exec(h.ctx, call); err != nil {
		if pe := pgErr(err); pe != nil {
			return "", pe.Code
		}
		h.t.Fatalf("%s: %v", call, err)
	}
	if _, err := tx.Exec(h.ctx, "RESET ROLE"); err != nil {
		h.t.Fatal(err)
	}
	var out any
	if err := tx.QueryRow(h.ctx, check).Scan(&out); err != nil {
		h.t.Fatalf("%s: %v", check, err)
	}
	return fmt.Sprint(out), ""
}

// p5Rows runs one statement as role and returns the rows it touched and the SQLSTATE of its failure.
func (h *harness) p5Rows(role string, guc *string, arrange []string, sql string, args ...any) (int64, string) {
	h.t.Helper()
	tx, err := h.super.Begin(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Rollback(h.ctx)
	for _, s := range arrange {
		if _, err := tx.Exec(h.ctx, s); err != nil {
			h.t.Fatalf("arrange: %v\n%s", err, s)
		}
	}
	if _, err := tx.Exec(h.ctx, "SET LOCAL ROLE "+pgx.Identifier{"ctrlz_" + role}.Sanitize()); err != nil {
		h.t.Fatalf("set role %s: %v", role, err)
	}
	if guc != nil {
		if _, err := tx.Exec(h.ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", *guc); err != nil {
			h.t.Fatal(err)
		}
	}
	tag, err := tx.Exec(h.ctx, sql, args...)
	if err != nil {
		if pe := pgErr(err); pe != nil {
			return 0, pe.Code
		}
		h.t.Fatalf("%s: %v", sql, err)
	}
	return tag.RowsAffected(), ""
}

func wantVal(t *testing.T, what, got, gotCode, wantV, wantCode string) {
	t.Helper()
	if gotCode != wantCode {
		t.Errorf("%s: SQLSTATE %q, want %q", what, gotCode, wantCode)
		return
	}
	if wantCode == "" && got != wantV {
		t.Errorf("%s: answered %q, want %q", what, got, wantV)
	}
}

// TestP5ClientLabelHash is the golden test of spec 3.3 item 11: the SQL helper and the stored column are identity.ClientHash.
func TestP5ClientLabelHash(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	for _, label := range []string{"default", "a", "my-phone", "a1b2c3", strings.Repeat("x", 36)} {
		want := identity.ClientHash(label)
		got, code := h.p5Run("", nil, nil, `SELECT encode(ctrlz.client_label_hash($1), 'hex')`, label)
		wantVal(t, "ClientHash of "+label, got, code, hex.EncodeToString(want[:]), "")
	}
	// The seeded client of each tenant is labelled default: the stored column is the helper over the label.
	for _, ids := range []string{h.A.Tenant.String(), h.B.Tenant.String()} {
		want := identity.ClientHash("default")
		got, code := h.p5Run("tenant", &ids, nil, `SELECT encode(label_hash, 'hex') FROM ctrlz.clients WHERE label = 'default'`)
		wantVal(t, "the stored label_hash of the seeded client", got, code, hex.EncodeToString(want[:]), "")
	}
	// A client of the tenant is made with its label and gets its hash; the column is never written by a role.
	ins := fmt.Sprintf(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label) VALUES ('%s', '%s', 'kitchen')`, h.A.Tenant, h.A.Endpoint)
	a := h.A.Tenant.String()
	want(t, "a tenant makes a client", h.seq("tenant", &a, ins), "")
	want(t, "a hub makes a client", h.seq("hub", &a, fmt.Sprintf(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, source, first_seen_at, last_seen_at) VALUES ('%s', '%s', 'den', 'auto', now(), now())`, h.A.Tenant, h.A.Endpoint)), "")
	// A generated column takes no written value, whoever asks (428C9 is raised before any privilege is looked at).
	want(t, "a role writes label_hash", h.seq("tenant", &a, fmt.Sprintf(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, label_hash) VALUES ('%s', '%s', 'attic', '\x00')`, h.A.Tenant, h.A.Endpoint)), "428C9")
	want(t, "the worker reads the hash column", h.seq("worker", &a, `SELECT label_hash FROM ctrlz.clients`), "")
	want(t, "the compiler reads the hash column", h.seq("compiler", &a, `SELECT label_hash FROM ctrlz.clients`), "42501")
}

// TestP5BeginDelete: tenant_begin_delete ends the account of the call and no other, from active only, and never while an admin holds it.
func TestP5BeginDelete(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	status := func(id string) string {
		var s string
		if err := h.super.QueryRow(h.ctx, `SELECT status || '/' || delete_analytics::text || '/' || (deleted_at IS NOT NULL)::text FROM ctrlz.tenants WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	// The success call, in a transaction the harness commits nothing of: B ends, A is as it was.
	got, code := h.p5Run("tenant", &b, nil, `SELECT ctrlz_fn.tenant_begin_delete(false)`)
	wantVal(t, "B begins to delete", got, code, "true", "")
	if status(a) != "active/true/false" || status(b) != "active/true/false" {
		t.Errorf("a rolled back call changed a tenant: A %s, B %s", status(a), status(b))
	}
	// The effect of the call, read in the same transaction as the call.
	got, code = h.p5Then("tenant", &b, `SELECT ctrlz_fn.tenant_begin_delete(false)`, fmt.Sprintf(`SELECT status || '/' || delete_analytics::text || '/' || (deleted_at IS NOT NULL)::text FROM ctrlz.tenants WHERE id = '%s'`, b))
	wantVal(t, "the row after the call", got, code, "deleting/false/true", "")
	// The second call of one transaction finds a deleting tenant and does nothing.
	got, code = h.p5Run("tenant", &b, nil, `SELECT ctrlz_fn.tenant_begin_delete(true) AND ctrlz_fn.tenant_begin_delete(true)`)
	wantVal(t, "a deleting account begins again", got, code, "false", "")
	// A suspended account is the admin's: the function refuses it by returning false.
	got, code = h.p5Run("tenant", &b, []string{fmt.Sprintf(`UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = '%s'`, b)}, `SELECT ctrlz_fn.tenant_begin_delete(true)`)
	wantVal(t, "a suspended account", got, code, "false", "")
	// No setting, no account.
	got, code = h.p5Run("tenant", nil, nil, `SELECT ctrlz_fn.tenant_begin_delete(true)`)
	wantVal(t, "no tenant setting", got, code, "false", "")
	// The three holds.
	for name, arrange := range map[string]string{
		"a hold on the account": fmt.Sprintf(`UPDATE ctrlz.tenants SET admin_hold = true WHERE id = '%s'`, b),
		"a hold on an Endpoint": fmt.Sprintf(`UPDATE ctrlz.endpoints SET admin_hold = true WHERE tenant_id = '%s'`, b),
		"a suspended claim":     fmt.Sprintf(`UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE tenant_id = '%s'`, b),
	} {
		got, code = h.p5Run("tenant", &b, []string{arrange}, `SELECT ctrlz_fn.tenant_begin_delete(true)`)
		wantVal(t, name, got, code, "", "CZ002")
	}
	// B's hold does not stop A, and A's call does not touch B.
	got, code = h.p5Run("tenant", &a, []string{fmt.Sprintf(`UPDATE ctrlz.tenants SET admin_hold = true WHERE id = '%s'`, b)}, `SELECT ctrlz_fn.tenant_begin_delete(true)`)
	wantVal(t, "A while B is held", got, code, "true", "")
	// A purge_seq left from an earlier deletion (an admin put the tenant back to active) does not survive the next begin: the purge of the
	// new deletion waits for its own sequence (review P5C-r1-8).
	got, code = h.p5Then("tenant", &b, `SELECT ctrlz_fn.tenant_begin_delete(true)`, fmt.Sprintf(`SELECT (purge_seq IS NULL)::text FROM ctrlz.tenants WHERE id = '%s'`, b), fmt.Sprintf(`UPDATE ctrlz.tenants SET purge_seq = 5 WHERE id = '%s'`, b))
	wantVal(t, "a stale purge_seq at the next begin", got, code, "true", "")
	// The same case with the trigger tenants_deleting_stamp off (session_replication_role = replica skips ordinary triggers and takes no table
	// lock). The clear is kept in the function on purpose as a second line, and with the trigger doing it too the case above cannot tell if the
	// function's own `purge_seq = NULL` or ctrlz_scoped's UPDATE(purge_seq) grant were dropped (review P5C-r3-1). Here only the function can do it.
	got, code = h.p5Then("tenant", &b, `SELECT ctrlz_fn.tenant_begin_delete(true)`, fmt.Sprintf(`SELECT (purge_seq IS NULL)::text FROM ctrlz.tenants WHERE id = '%s'`, b),
		`SET LOCAL session_replication_role = replica`, fmt.Sprintf(`UPDATE ctrlz.tenants SET purge_seq = 5 WHERE id = '%s'`, b))
	wantVal(t, "a stale purge_seq at the next begin, trigger off", got, code, "true", "")
	// The role itself cannot write the columns of the end of an account.
	want(t, "tenant writes status", h.seq("tenant", &b, `UPDATE ctrlz.tenants SET status = 'deleting'`), "42501")
	want(t, "tenant writes deleted_at", h.seq("tenant", &b, `UPDATE ctrlz.tenants SET deleted_at = now()`), "42501")
	want(t, "tenant writes delete_analytics", h.seq("tenant", &b, `UPDATE ctrlz.tenants SET delete_analytics = false`), "42501")
	want(t, "tenant writes purge_seq", h.seq("tenant", &b, `UPDATE ctrlz.tenants SET purge_seq = 1`), "42501")
	want(t, "tenant reads purge_seq", h.seq("tenant", &b, `SELECT purge_seq FROM ctrlz.tenants`), "42501")
	want(t, "tenant deletes its account", h.seq("tenant", &b, `DELETE FROM ctrlz.tenants`), "42501")
}

// TestP5PurgeTenant: worker_purge_tenant is one DELETE whose WHERE holds every condition, and it raises when it deleted nothing.
func TestP5PurgeTenant(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	// Two statements (the arrange list runs them as one simple-protocol call): the trigger tenants_deleting_stamp stamps a status that moves into
	// 'deleting' with now() and no sequence, so the account past its grace and its sequence is set after it.
	ready := fmt.Sprintf(`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '%[1]s'; UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 7 WHERE id = '%[1]s'; INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ('%[1]s', 'user', true)`, b)
	purge := `SELECT ctrlz_fn.worker_purge_tenant($1::uuid)`

	got, code := h.p5Run("worker", nil, []string{ready}, purge, b)
	wantVal(t, "a tenant that is deleting, past its grace and its sequence and not held", got, code, "true", "")

	// The effect, in one transaction: B is gone with its rows, A is whole, and the purge record the seed made for B (no foreign key) is still there.
	got, code = h.p5Run("", nil, []string{ready, `SELECT ctrlz_fn.worker_purge_tenant('` + b + `')`}, fmt.Sprintf(`SELECT
		(SELECT count(*) FROM ctrlz.tenants WHERE id = '%[1]s')::text || '/' || (SELECT count(*) FROM ctrlz.users WHERE tenant_id = '%[1]s')::text || '/' ||
		(SELECT count(*) FROM ctrlz.tenants WHERE id = '%[2]s')::text || '/' || (SELECT count(*) FROM ctrlz.users WHERE tenant_id = '%[2]s')::text || '/' ||
		(SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = '%[1]s')::text`, b, a))
	wantVal(t, "the rows after the purge", got, code, "0/0/1/1/1", "")

	for name, c := range map[string]struct {
		arrange []string
		code    string
	}{
		"an active tenant":             {nil, "CZ003"},
		"a suspended tenant":           {[]string{`UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = '` + b + `'`}, "CZ003"},
		"deleting for an hour only":    {[]string{ready, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '1 hour' WHERE id = '` + b + `'`}, "CZ003"},
		"deleting for six days":        {[]string{ready, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '144 hours' WHERE id = '` + b + `'`}, "CZ003"},
		"no purge sequence":            {[]string{ready, `UPDATE ctrlz.tenants SET purge_seq = NULL WHERE id = '` + b + `'`}, "CZ003"},
		"a hold on the account":        {[]string{ready, `UPDATE ctrlz.tenants SET admin_hold = true WHERE id = '` + b + `'`}, "CZ002"},
		"a hold on an Endpoint":        {[]string{ready, `UPDATE ctrlz.endpoints SET admin_hold = true WHERE tenant_id = '` + b + `'`}, "CZ002"},
		"a suspended claim":            {[]string{ready, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE tenant_id = '` + b + `'`}, "CZ002"},
		"a tenant that does not exist": {[]string{ready, `DELETE FROM ctrlz.tenants WHERE id = '` + b + `'`}, "CZ003"},
	} {
		got, code := h.p5Run("worker", nil, c.arrange, purge, b)
		wantVal(t, name, got, code, "", c.code)
	}
	// A's id with B's row ready: the function deletes the tenant it is named, and only when that one is ready (A is active).
	got, code = h.p5Run("worker", &b, []string{ready}, purge, a)
	wantVal(t, "A's id while only B is ready", got, code, "", "CZ003")
	// Nobody but the function deletes a tenant.
	for _, role := range []string{"worker", "tenant", "hub", "compiler", "admin", "keytool", "domain_apply"} {
		_, code := h.p5Rows(role, &b, []string{ready}, `DELETE FROM ctrlz.tenants`)
		want(t, role+" deletes a tenant", code, "42501")
	}
	// The function is the worker's alone.
	for _, role := range []string{"tenant", "hub", "compiler", "admin", "keytool"} {
		_, code := h.p5Run(role, &b, []string{ready}, purge, b)
		want(t, role+" calls the purge", code, "42501")
	}
	// The sequence is the worker's to set, on a tenant that is deleting.
	// No tenant setting: the policy worker_purge_seq is the only one that shows the worker a row, and it shows deleting accounts alone.
	n, code := h.p5Rows("worker", nil, []string{ready}, `UPDATE ctrlz.tenants SET purge_seq = 9 WHERE id = $1`, b)
	if code != "" || n != 1 {
		t.Errorf("the worker sets purge_seq of a deleting tenant: %d rows, SQLSTATE %q", n, code)
	}
	n, code = h.p5Rows("worker", nil, nil, `UPDATE ctrlz.tenants SET purge_seq = 9 WHERE id = $1`, a)
	if code != "" || n != 0 {
		t.Errorf("the worker sets purge_seq of an active tenant: %d rows, SQLSTATE %q (the policy shows it no row)", n, code)
	}
	// With a tenant setting tenant_isolation shows the worker the row of its own tenant whatever its status, and the restrictive policy
	// worker_purge_seq_bound is what still keeps purge_seq off an active tenant (review P5C-r1-4, P5C-r1-8).
	n, code = h.p5Rows("worker", &a, nil, `UPDATE ctrlz.tenants SET purge_seq = 9 WHERE id = $1`, a)
	if code != "" || n != 0 {
		t.Errorf("the worker sets purge_seq of an active tenant under its own tenant setting: %d rows, SQLSTATE %q", n, code)
	}
	n, code = h.p5Rows("worker", &b, []string{ready}, `UPDATE ctrlz.tenants SET purge_seq = 9 WHERE id = $1`, b)
	if code != "" || n != 1 {
		t.Errorf("the worker sets purge_seq of a deleting tenant under its own tenant setting: %d rows, SQLSTATE %q", n, code)
	}
	_, code = h.p5Rows("worker", nil, []string{ready}, `UPDATE ctrlz.tenants SET status = 'active'`)
	want(t, "the worker sets the status", code, "42501")
}

// TestP5PurgeTenantTraces: worker_purge_tenant_traces removes the invite, the notice SMS (by the user's phone and by the id of the tenant's
// notification, for a phone the user changed) of a tenant that is ready for the purge, and nothing for one that is not ready or that an
// admin holds (T314-r2-4, T314-r2-5). Another tenant's rows are never touched.
func TestP5PurgeTenantTraces(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	ready := fmt.Sprintf(`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '%[1]s'; UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 7 WHERE id = '%[1]s'`, b)
	// For each tenant: the invite it registered through, a notice to the phone of its user, and a notice to a phone no user has, which only
	// the id of the tenant's notification ties to it.
	seed := func(tenant, tag string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.invites (token_hash, phone_e164, expires_at, accepted_tenant_id, used_at)
			VALUES (sha256('t314-%[2]s'::bytea), '+98915000000%[2]s', now() + interval '1 day', '%[1]s', now());
			INSERT INTO ctrlz.sms_outbox (kind, phone_e164, template_key, locale)
			SELECT 'notice', u.phone_e164, 'notice_passkey', 'fa' FROM ctrlz.users u WHERE u.tenant_id = '%[1]s';
			INSERT INTO ctrlz.sms_outbox (id, kind, phone_e164, template_key, locale)
			SELECT n.id, 'notice', '+98916000000%[2]s', 'notice_recovery', 'fa' FROM ctrlz.notifications n WHERE n.tenant_id = '%[1]s' ORDER BY n.id LIMIT 1`, tenant, tag)
	}
	both := seed(a, "1") + "; " + seed(b, "2")
	call := `SELECT ctrlz_fn.worker_purge_tenant_traces('` + b + `')`
	// invites / notices of B / notices of A, each counted by what names the tenant.
	count := fmt.Sprintf(`SELECT (SELECT count(*) FROM ctrlz.invites WHERE accepted_tenant_id = '%[1]s')::text || '/' ||
		(SELECT count(*) FROM ctrlz.sms_outbox WHERE phone_e164 IN ('+98916000000' || '2') OR phone_e164 IN (SELECT phone_e164 FROM ctrlz.users WHERE tenant_id = '%[1]s'))::text || '/' ||
		(SELECT count(*) FROM ctrlz.invites WHERE accepted_tenant_id = '%[2]s')::text || '/' ||
		(SELECT count(*) FROM ctrlz.sms_outbox WHERE phone_e164 IN ('+98916000000' || '1') OR phone_e164 IN (SELECT phone_e164 FROM ctrlz.users WHERE tenant_id = '%[2]s'))::text`, b, a)

	got, code := h.p5Run("", nil, []string{ready, both}, count)
	wantVal(t, "the seed: one invite and two notices for each tenant", got, code, "1/2/1/2", "")
	got, code = h.p5Run("", nil, []string{ready, both, call}, count)
	wantVal(t, "a tenant that is ready loses its invite and both notices, and the other tenant keeps its own", got, code, "0/0/1/2", "")
	for name, arrange := range map[string]string{
		"deleting for an hour only": `UPDATE ctrlz.tenants SET deleted_at = now() - interval '1 hour' WHERE id = '` + b + `'`,
		"no purge sequence":         `UPDATE ctrlz.tenants SET purge_seq = NULL WHERE id = '` + b + `'`,
		"a hold on the account":     `UPDATE ctrlz.tenants SET admin_hold = true WHERE id = '` + b + `'`,
		"a hold on an Endpoint":     `UPDATE ctrlz.endpoints SET admin_hold = true WHERE tenant_id = '` + b + `'`,
		"a suspended claim":         `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE tenant_id = '` + b + `'`,
	} {
		got, code = h.p5Run("", nil, []string{ready, both, arrange, call}, count)
		wantVal(t, name+": nothing is removed", got, code, "1/2/1/2", "")
	}
	// A tenant that is gone (the worker runs the function once more after the purge, T314C-r1-2): a login code that a request stamped with
	// its id in the gap between the first run and the purge's commit, and a ticket, are removed by id alone. A tenant that is still there
	// and not ready keeps its own, and so does another tenant's.
	const gone = "00000000-0000-4000-8000-0000000000a1"
	plant := func(tenant, tag string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.otp_challenges (phone_e164, purpose, code_hash, expires_at, tenant_id)
			VALUES ('+98915999000%[2]s', 'login', sha256('t314-code-%[2]s'::bytea), now() + interval '5 minutes', '%[1]s');
			INSERT INTO ctrlz.auth_tickets (token_hash, kind, subject_tenant, expires_at)
			VALUES (sha256('t314-gone-%[2]s'::bytea), 'mfa', '%[1]s', now() + interval '5 minutes')`, tenant, tag)
	}
	named := fmt.Sprintf(`SELECT (SELECT count(*) FROM ctrlz.otp_challenges WHERE tenant_id = '%[1]s')::text || '/' ||
		(SELECT count(*) FROM ctrlz.auth_tickets WHERE subject_tenant = '%[1]s')::text || '/' ||
		(SELECT count(*) FROM ctrlz.otp_challenges WHERE tenant_id = '%[2]s')::text`, gone, a)
	goneCall := `SELECT ctrlz_fn.worker_purge_tenant_traces('` + gone + `')`
	arrange := []string{plant(gone, "1"), plant(a, "2")}
	got, code = h.p5Run("", nil, arrange, named)
	wantVal(t, "the seed of a gone tenant: one code and one ticket, and one code of a live tenant", got, code, "1/1/1", "")
	got, code = h.p5Run("", nil, append(append([]string{}, arrange...), goneCall), named)
	wantVal(t, "a tenant that is gone loses the code and the ticket that name its id, and a live tenant's code stays", got, code, "0/0/1", "")
	got, code = h.p5Run("", nil, append(append([]string{}, arrange...), `SELECT ctrlz_fn.worker_purge_tenant_traces('`+a+`')`), named)
	wantVal(t, "a live tenant that is not ready loses nothing", got, code, "1/1/1", "")

	// The function is the worker's alone.
	for _, role := range []string{"tenant", "hub", "compiler", "admin", "keytool"} {
		_, code := h.p5Run(role, &b, []string{ready}, `SELECT ctrlz_fn.worker_purge_tenant_traces($1::uuid)`, b)
		want(t, role+" calls the trace purge", code, "42501")
	}
}

// TestP5PurgeTracesReadsOnlyEndingTenants: ctrlz_auth reads the ids of notifications only to find the notice SMS rows of a tenant that is
// ending, so the policy auth_purge_notices shows it no row of a live tenant (T314-r3-1). A policy of USING (true) would be ORed with
// tenant_isolation and show every tenant's notification ids to every function ctrlz_auth owns, the tenant-callable definers included.
func TestP5PurgeTracesReadsOnlyEndingTenants(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	deleting := fmt.Sprintf(`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '%s'`, b)
	// What ctrlz_auth sees with no tenant setting (a function it owns acts for no one tenant): whether it reads a row of A, then of B.
	seen := fmt.Sprintf(`SELECT (count(*) FILTER (WHERE tenant_id = '%s') > 0)::text || '/' || (count(*) FILTER (WHERE tenant_id = '%s') > 0)::text FROM ctrlz.notifications`, a, b)
	// The superuser must see both, or the cases below would pass on an empty table (the trace purge test relies on the same seed rows).
	got, code := h.p5Run("", nil, nil, seen)
	wantVal(t, "the seed holds notifications of both tenants", got, code, "true/true", "")
	got, code = h.p5Run("auth", nil, nil, seen)
	wantVal(t, "while both tenants are live ctrlz_auth reads no notification of either", got, code, "false/false", "")
	got, code = h.p5Run("auth", nil, []string{deleting}, seen)
	wantVal(t, "a tenant that is deleting shows its notification ids and the live tenant stays hidden", got, code, "false/true", "")
}

// TestP5DeletingStampsTheClock: every way a tenant becomes 'deleting' starts a new deletion. A tenant that was put back to active keeps the
// deleted_at and the purge_seq of its first deletion, and the caller that sets the status again must not
// find the purge ready at once: the trigger tenants_deleting_stamp sets the clock to now() and clears the sequence (review P5C-r2-2). Since
// 0139 only ctrlz_scoped (and a superuser session) may set deleting, so the cases run as ctrlz_scoped; the admin is refused in TestP7StatusMoves.
func TestP5DeletingStampsTheClock(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := h.B.Tenant.String()
	left := fmt.Sprintf(`UPDATE ctrlz.tenants SET deleted_at = now() - interval '30 days', purge_seq = 7 WHERE id = '%s'`, b)
	setStatus := func(status string) string {
		return fmt.Sprintf(`UPDATE ctrlz.tenants SET status = '%s' WHERE id = '%s'`, status, b)
	}
	fresh := fmt.Sprintf(`SELECT (deleted_at > now() - interval '1 minute')::text || '/' || (purge_seq IS NULL)::text FROM ctrlz.tenants WHERE id = '%s'`, b)
	kept := fmt.Sprintf(`SELECT (deleted_at < now() - interval '1 day')::text || '/' || (purge_seq = 7)::text FROM ctrlz.tenants WHERE id = '%s'`, b)

	// The values of an earlier deletion are left on an active (or a suspended) tenant; the admin ends the account with a plain UPDATE.
	got, code := h.p5Then("scoped", &b, setStatus("deleting"), fresh, left)
	wantVal(t, "ctrlz_scoped sets deleting on an active tenant that holds an old deletion", got, code, "true/true", "")
	got, code = h.p5Then("scoped", &b, setStatus("deleting"), fresh, setStatus("suspended"), left)
	wantVal(t, "ctrlz_scoped sets deleting on a suspended tenant that holds an old deletion", got, code, "true/true", "")
	// A status that stays 'deleting' is not a new deletion: the clock and the sequence stay.
	got, code = h.p5Then("scoped", &b, setStatus("deleting"), kept, setStatus("deleting"), left)
	wantVal(t, "ctrlz_scoped sets deleting on a tenant that is deleting already", got, code, "true/true", "")
	// Any other status leaves both columns alone.
	got, code = h.p5Then("admin", &b, setStatus("suspended"), kept, left)
	wantVal(t, "the admin suspends a tenant that holds an old deletion", got, code, "true/true", "")
}

// TestP5Purges: analytics_purges, the one open row of a kind, the raise on conflict, the columns each side writes, and the janitor's reach.
func TestP5Purges(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	ins := func(tenant, scope, reason string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, redo_until) VALUES ('%s', '%s', now(), '%s', now())`, tenant, scope, reason)
	}
	// The seed made one open clear purge per tenant (endpoint-wide). A second of the same kind is refused, another kind is not.
	want(t, "a second open clear of the same Endpoint", h.seq("tenant", &b,
		fmt.Sprintf(`INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason) VALUES ('%s', '%s', 'all', now(), 'clear')`, b, h.B.Endpoint)), "23505")
	want(t, "an account-wide open row twice", h.seq("tenant", &b, ins(b, "raw", "retention"), ins(b, "raw", "retention")), "23505")
	want(t, "another scope", h.seq("tenant", &b, ins(b, "raw", "retention"), ins(b, "all", "retention")), "")
	want(t, "a scope that is neither", h.seq("tenant", &b, ins(b, "some", "clear")), "23514")
	want(t, "a reason that is none of the three", h.seq("tenant", &b, ins(b, "raw", "other")), "23514")
	want(t, "another tenant's row", h.seq("tenant", &b, ins(a, "raw", "retention")), "42501")
	// The raise: the request repeated raises the open row and its raised_at.
	upsert := fmt.Sprintf(`INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason)
		VALUES ('%s', '%s', 'all', now() + interval '1 hour', 'clear')
		ON CONFLICT (tenant_id, endpoint_id, scope, reason) WHERE masked_at IS NULL
		DO UPDATE SET before_ts = GREATEST(ctrlz.analytics_purges.before_ts, EXCLUDED.before_ts), raised_at = now()`, b, h.B.Endpoint)
	want(t, "a repeated request raises the open row", h.seq("tenant", &b, upsert), "")
	// What each side may write.
	want(t, "tenant marks a purge masked", h.seq("tenant", &b, `UPDATE ctrlz.analytics_purges SET masked_at = now()`), "42501")
	want(t, "tenant marks a purge done on insert", h.seq("tenant", &b, fmt.Sprintf(`INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, done_at) VALUES ('%s', 'all', now(), 'clear', now())`, b)), "42501")
	want(t, "tenant deletes a purge", h.seq("tenant", &b, `DELETE FROM ctrlz.analytics_purges`), "42501")
	want(t, "the worker marks a purge masked", h.seq("worker", &b, `UPDATE ctrlz.analytics_purges SET masked_at = now(), applied_ts = now()`), "")
	want(t, "the worker changes the scope", h.seq("worker", &b, `UPDATE ctrlz.analytics_purges SET scope = 'raw'`), "42501")
	// After the removal a new open row is allowed.
	want(t, "an open row after the first was masked", h.seq("worker", &b,
		`UPDATE ctrlz.analytics_purges SET masked_at = now()`,
		fmt.Sprintf(`INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason) VALUES ('%s', '%s', 'all', now(), 'clear')`, b, h.B.Endpoint)), "")
	// The janitor works across tenants; a tenant sees its own.
	got, code := h.p5Run("worker", nil, nil, `SELECT count(*)::text FROM ctrlz.analytics_purges`)
	wantVal(t, "the worker sees every tenant's purges", got, code, "2", "")
	got, code = h.p5Run("tenant", &b, nil, `SELECT count(*)::text FROM ctrlz.analytics_purges`)
	wantVal(t, "a tenant sees its own purges", got, code, "1", "")
	got, code = h.p5Run("tenant", &a, nil, `SELECT count(*)::text FROM ctrlz.analytics_purges WHERE tenant_id = '`+b+`'`)
	wantVal(t, "A asks for B's purges", got, code, "0", "")
	// A purge outlives its tenant: the table has no foreign key to tenants.
	got, code = h.p5Run("", nil, []string{`DELETE FROM ctrlz.tenants WHERE id = '` + b + `'`}, `SELECT count(*)::text FROM ctrlz.analytics_purges WHERE tenant_id = '`+b+`'`)
	wantVal(t, "the purge record of a deleted tenant", got, code, "1", "")
}

// TestP5ReadFloors: the scope, the key, the greater cleared_at, the floor that outlives its Endpoint, the hub's and the worker's reach.
func TestP5ReadFloors(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := h.B.Tenant.String()
	// The seed floor is an Endpoint floor of scope all. The same Endpoint may hold a floor of scope raw too, but not two of one scope.
	rawFloor := fmt.Sprintf(`INSERT INTO ctrlz.analytics_read_floors (tenant_id, endpoint_id, scope, cleared_at) VALUES ('%s', '%s', 'raw', now())`, b, h.B.Endpoint)
	want(t, "a floor of the other scope", h.seq("tenant", &b, rawFloor), "")
	want(t, "two floors of one scope", h.seq("tenant", &b, rawFloor, rawFloor), "23505")
	want(t, "an account floor twice", h.seq("tenant", &b,
		fmt.Sprintf(`INSERT INTO ctrlz.analytics_read_floors (tenant_id, scope) VALUES ('%s', 'all')`, b),
		fmt.Sprintf(`INSERT INTO ctrlz.analytics_read_floors (tenant_id, scope) VALUES ('%s', 'all')`, b)), "23505")
	want(t, "a scope that is neither", h.seq("tenant", &b, fmt.Sprintf(`INSERT INTO ctrlz.analytics_read_floors (tenant_id, scope) VALUES ('%s', 'some')`, b)), "23514")
	// A write never lowers the floor.
	got, code := h.p5Run("tenant", &b, []string{fmt.Sprintf(`UPDATE ctrlz.analytics_read_floors SET cleared_at = now() + interval '1 day' WHERE tenant_id = '%s'`, b)},
		`WITH u AS (UPDATE ctrlz.analytics_read_floors SET cleared_at = now() - interval '1 day' RETURNING cleared_at) SELECT (cleared_at > now() + interval '1 hour')::text FROM u`)
	wantVal(t, "a lower cleared_at", got, code, "true", "")
	// A write cannot move the key of a floor: a scope turned from all to raw, or a floor of an Endpoint turned into the account's, would show
	// again what the Clear hid (review P5C-r1-5, P5C-r1-11).
	got, code = h.p5Then("tenant", &b, fmt.Sprintf(`UPDATE ctrlz.analytics_read_floors SET scope = 'raw', endpoint_id = NULL WHERE tenant_id = '%s' AND endpoint_id = '%s' AND scope = 'all'`, b, h.B.Endpoint),
		fmt.Sprintf(`SELECT count(*)::text FROM ctrlz.analytics_read_floors WHERE tenant_id = '%s' AND endpoint_id = '%s' AND scope = 'all'`, b, h.B.Endpoint))
	wantVal(t, "a floor whose key was written", got, code, "1", "")
	// The floor stays when its Endpoint goes: no foreign key.
	got, code = h.p5Run("", nil, []string{fmt.Sprintf(`DELETE FROM ctrlz.endpoints WHERE tenant_id = '%s'`, b)},
		fmt.Sprintf(`SELECT count(*)::text FROM ctrlz.analytics_read_floors WHERE tenant_id = '%s'`, b))
	wantVal(t, "the floor of a deleted Endpoint", got, code, "1", "")
	// The hub reads the floors of every tenant, and cannot write them; the worker deletes under a tenant.
	got, code = h.p5Run("hub", nil, nil, `SELECT count(*)::text FROM ctrlz.analytics_read_floors`)
	wantVal(t, "the hub reads every floor", got, code, "2", "")
	want(t, "the hub writes a floor", h.seq("hub", nil, `UPDATE ctrlz.analytics_read_floors SET cleared_at = now()`), "42501")
	n, code := h.p5Rows("worker", &b, nil, `DELETE FROM ctrlz.analytics_read_floors`)
	if code != "" || n != 1 {
		t.Errorf("the worker deletes the floors of one tenant: %d rows, SQLSTATE %q", n, code)
	}
}

// TestP5HubReads: the hub's reach on tenants, the tables of its bookkeeping, and the columns of Endpoints.
func TestP5HubReads(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a := h.A.Tenant.String()
	got, code := h.p5Run("hub", nil, nil, `SELECT count(*)::text FROM (SELECT id, status, raw_retention_days, aggregate_retention_months FROM ctrlz.tenants) x`)
	wantVal(t, "the hub reads the retention of every tenant", got, code, "2", "")
	want(t, "the hub reads the hold of a tenant", h.seq("hub", nil, `SELECT admin_hold FROM ctrlz.tenants`), "42501")
	want(t, "the hub writes a tenant", h.seq("hub", nil, `UPDATE ctrlz.tenants SET raw_retention_days = 1`), "42501")
	// Ingest state and coverage.
	want(t, "the hub writes the ingest state", h.seq("hub", nil,
		`INSERT INTO ctrlz.analytics_ingest_state (stream, state) VALUES ('logs', 'ok')`,
		`UPDATE ctrlz.analytics_ingest_state SET state = 'delayed', backlog_bytes = 10, disk_free_pct = 40`), "")
	want(t, "an unknown stream", h.seq("hub", nil, `INSERT INTO ctrlz.analytics_ingest_state (stream) VALUES ('other')`), "23514")
	want(t, "an unknown state", h.seq("hub", nil, `INSERT INTO ctrlz.analytics_ingest_state (stream, state) VALUES ('logs', 'gone')`), "23514")
	want(t, "a disk of 140 percent", h.seq("hub", nil, `INSERT INTO ctrlz.analytics_ingest_state (stream, disk_free_pct) VALUES ('logs', 140)`), "23514")
	want(t, "the tenant writes the ingest state", h.seq("tenant", &a, `INSERT INTO ctrlz.analytics_ingest_state (stream) VALUES ('logs')`), "42501")
	want(t, "the tenant reads the ingest state", h.seq("tenant", &a, `SELECT * FROM ctrlz.analytics_ingest_state`), "")
	want(t, "the admin reads the ingest state", h.seq("admin", nil, `SELECT * FROM ctrlz.analytics_ingest_state`), "")
	want(t, "the hub marks a gap", h.seq("hub", nil, fmt.Sprintf(`INSERT INTO ctrlz.analytics_gaps (node_id, bucket) VALUES ('%s', now())`, nodeC1)), "")
	want(t, "the hub removes a gap", h.seq("hub", nil, `DELETE FROM ctrlz.analytics_gaps`), "42501")
	gn, gcode := h.p5Rows("worker", nil, []string{fmt.Sprintf(`INSERT INTO ctrlz.analytics_gaps (node_id, bucket) VALUES ('%s', now())`, nodeC1)}, `DELETE FROM ctrlz.analytics_gaps`)
	if gcode != "" || gn != 1 {
		t.Errorf("the worker removes a gap: %d rows, SQLSTATE %q", gn, gcode)
	}
	want(t, "the hub counts a check", h.seq("hub", nil,
		`INSERT INTO ctrlz.activity_coverage (hour, checks) VALUES (date_trunc('hour', now()), 3)`,
		`UPDATE ctrlz.activity_coverage SET checks = 4`), "")
	want(t, "a negative count", h.seq("hub", nil, `INSERT INTO ctrlz.activity_coverage (hour, checks) VALUES (date_trunc('hour', now()), -1)`), "23514")
	want(t, "the worker sweeps coverage", h.seq("worker", nil, `DELETE FROM ctrlz.activity_coverage WHERE hour < now()`), "")
	// activity_lossy_at: the hub writes it, the worker reads it, the tenant has neither.
	want(t, "the hub marks an Endpoint lossy", h.seq("hub", nil, `UPDATE ctrlz.endpoints SET activity_lossy_at = now()`), "")
	want(t, "the worker marks an Endpoint lossy", h.seq("worker", &a, `UPDATE ctrlz.endpoints SET activity_lossy_at = now()`), "42501")
	want(t, "the worker reads it", h.seq("worker", &a, `SELECT activity_lossy_at FROM ctrlz.endpoints`), "")
	want(t, "the tenant reads it", h.seq("tenant", &a, `SELECT activity_lossy_at FROM ctrlz.endpoints`), "42501")
}

// TestP5DomainTests: the table is UNLOGGED, the tenant asks and reads, the hub dispatches across tenants, the worker removes the old.
func TestP5DomainTests(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	for _, tbl := range []string{"domain_tests", "filter_preview_results"} {
		got, code := h.p5Run("", nil, nil, `SELECT relpersistence::text FROM pg_class WHERE oid = $1::regclass`, "ctrlz."+tbl)
		wantVal(t, tbl+" is unlogged", got, code, "u", "")
	}
	got, code := h.p5Run("", nil, nil, `SELECT relpersistence::text FROM pg_class WHERE oid = 'ctrlz.analytics_purges'::regclass`)
	wantVal(t, "analytics_purges is logged", got, code, "p", "")

	ins := func(tenant, endpoint, qname string, qtype int) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.domain_tests (tenant_id, endpoint_id, qname, qtype) VALUES ('%s', '%s', '%s', %d)`, tenant, endpoint, qname, qtype)
	}
	want(t, "a test", h.seq("tenant", &b, ins(b, h.B.Endpoint.String(), "example.org", 28)), "")
	want(t, "a qtype that is not A or AAAA", h.seq("tenant", &b, ins(b, h.B.Endpoint.String(), "example.org", 15)), "23514")
	want(t, "an empty name", h.seq("tenant", &b, ins(b, h.B.Endpoint.String(), "", 1)), "23514")
	want(t, "a name of 1101 characters", h.seq("tenant", &b, ins(b, h.B.Endpoint.String(), strings.Repeat("a", 1101), 1)), "23514")
	want(t, "a name of 1100 characters", h.seq("tenant", &b, ins(b, h.B.Endpoint.String(), strings.Repeat("a", 1100), 1)), "")
	want(t, "an Endpoint of another tenant", h.seq("tenant", &b, ins(b, h.A.Endpoint.String(), "example.org", 1)), "23503")
	want(t, "a row of another tenant", h.seq("tenant", &b, ins(a, h.A.Endpoint.String(), "example.org", 1)), "42501")
	want(t, "the tenant writes the state", h.seq("tenant", &b, `UPDATE ctrlz.domain_tests SET state = 'done'`), "42501")
	want(t, "the tenant inserts a result", h.seq("tenant", &b, fmt.Sprintf(`INSERT INTO ctrlz.domain_tests (tenant_id, endpoint_id, qname, qtype, result) VALUES ('%s', '%s', 'x.org', 1, '{}')`, b, h.B.Endpoint)), "42501")
	want(t, "the tenant deletes a test", h.seq("tenant", &b, `DELETE FROM ctrlz.domain_tests`), "42501")

	// Two tenants: each reads its own, the hub reads both and answers both.
	got, code = h.p5Run("tenant", &a, nil, `SELECT count(*)::text FROM ctrlz.domain_tests`)
	wantVal(t, "A reads its tests", got, code, "1", "")
	got, code = h.p5Run("tenant", &a, nil, `SELECT count(*)::text FROM ctrlz.domain_tests WHERE tenant_id = '`+b+`'`)
	wantVal(t, "A asks for B's tests", got, code, "0", "")
	got, code = h.p5Run("hub", nil, nil, `SELECT count(*)::text FROM ctrlz.domain_tests`)
	wantVal(t, "the hub reads every test", got, code, "2", "")
	n, code := h.p5Rows("hub", nil, nil, `UPDATE ctrlz.domain_tests SET state = 'sent', node_id = $1`, nodeC1)
	if code != "" || n != 2 {
		t.Errorf("the hub marks every test sent: %d rows, SQLSTATE %q", n, code)
	}
	want(t, "the hub writes the name", h.seq("hub", nil, `UPDATE ctrlz.domain_tests SET qname = 'other.org'`), "42501")
	want(t, "a result of 131073 bytes", h.seq("hub", nil, `UPDATE ctrlz.domain_tests SET result = to_jsonb(repeat('x', 131100))`), "23514")
	want(t, "a result of 100000 bytes", h.seq("hub", nil, `UPDATE ctrlz.domain_tests SET result = to_jsonb(repeat('x', 100000)), state = 'done'`), "")
	want(t, "a state that is none", h.seq("hub", nil, `UPDATE ctrlz.domain_tests SET state = 'lost'`), "23514")

	// The sweep: a young test is not the worker's to delete, a test of 11 minutes is, whichever tenant it names.
	n, code = h.p5Rows("worker", &b, nil, `DELETE FROM ctrlz.domain_tests`)
	if code != "" || n != 0 {
		t.Errorf("the worker deletes a test just asked: %d rows, SQLSTATE %q", n, code)
	}
	n, code = h.p5Rows("worker", &b, []string{`UPDATE ctrlz.domain_tests SET created_at = now() - interval '11 minutes'`}, `DELETE FROM ctrlz.domain_tests`)
	if code != "" || n != 1 {
		t.Errorf("the worker deletes the old test of one tenant: %d rows, SQLSTATE %q", n, code)
	}
	// A test follows its Endpoint and its tenant.
	got, code = h.p5Run("", nil, []string{`DELETE FROM ctrlz.endpoints WHERE tenant_id = '` + b + `'`}, `SELECT count(*)::text FROM ctrlz.domain_tests WHERE tenant_id = '`+b+`'`)
	wantVal(t, "the tests of a deleted Endpoint", got, code, "0", "")
}

// TestP5PreviewResults: the result of a preview is the worker's, the tenant reads and deletes it, and it follows its job.
func TestP5PreviewResults(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	// The seed made one result per tenant. Each tenant reads its own.
	got, code := h.p5Run("tenant", &b, nil, `SELECT count(*)::text FROM ctrlz.filter_preview_results`)
	wantVal(t, "B reads its result", got, code, "1", "")
	got, code = h.p5Run("tenant", &a, nil, `SELECT count(*)::text FROM ctrlz.filter_preview_results WHERE tenant_id = '`+b+`'`)
	wantVal(t, "A asks for B's result", got, code, "0", "")
	n, code := h.p5Rows("tenant", &b, nil, `DELETE FROM ctrlz.filter_preview_results`)
	if code != "" || n != 1 {
		t.Errorf("the tenant deletes its result: %d rows, SQLSTATE %q", n, code)
	}
	want(t, "the tenant writes a result", h.seq("tenant", &b, `UPDATE ctrlz.filter_preview_results SET result = '[]'`), "42501")
	want(t, "the worker writes a result", h.seq("worker", &b, `DELETE FROM ctrlz.filter_preview_results`,
		fmt.Sprintf(`INSERT INTO ctrlz.filter_preview_results (tenant_id, job_id, result) SELECT tenant_id, id, '{"names": []}'::jsonb FROM ctrlz.filter_preview_jobs WHERE tenant_id = '%s'`, b)), "")
	want(t, "a result of a job that does not exist", h.seq("worker", &b, fmt.Sprintf(`INSERT INTO ctrlz.filter_preview_results (tenant_id, job_id, result) VALUES ('%s', gen_random_uuid(), '{}')`, b)), "23503")
	want(t, "a result over a mebibyte", h.seq("worker", &b, `DELETE FROM ctrlz.filter_preview_results`,
		fmt.Sprintf(`INSERT INTO ctrlz.filter_preview_results (tenant_id, job_id, result) SELECT tenant_id, id, to_jsonb(repeat('x', 1100000)) FROM ctrlz.filter_preview_jobs WHERE tenant_id = '%s'`, b)), "23514")
	// The result follows its job.
	got, code = h.p5Run("", nil, []string{`DELETE FROM ctrlz.filter_preview_jobs WHERE tenant_id = '` + b + `'`}, `SELECT count(*)::text FROM ctrlz.filter_preview_results WHERE tenant_id = '`+b+`'`)
	wantVal(t, "the result of a deleted job", got, code, "0", "")
	// The job has an error and no result_ref.
	got, code = h.p5Run("", nil, nil, `SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'ctrlz' AND table_name = 'filter_preview_jobs' AND column_name IN ('error', 'result_ref')`)
	wantVal(t, "the columns of the job", got, code, "1", "")
}

// TestP5TenantSettings: the cleanup days, the context of a feedback message and the kinds it carries.
func TestP5TenantSettings(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := h.B.Tenant.String()
	for _, col := range []string{"client_cleanup_days", "ip_cleanup_days"} {
		for _, v := range []string{"30", "60", "90", "180", "365", "NULL"} {
			want(t, col+" "+v, h.seq("tenant", &b, fmt.Sprintf(`UPDATE ctrlz.tenants SET %s = %s`, col, v)), "")
		}
		for _, v := range []string{"0", "7", "45", "366"} {
			want(t, col+" "+v, h.seq("tenant", &b, fmt.Sprintf(`UPDATE ctrlz.tenants SET %s = %s`, col, v)), "23514")
		}
		want(t, "the worker reads "+col, h.seq("worker", &b, fmt.Sprintf(`SELECT %s FROM ctrlz.tenants`, col)), "")
		want(t, "the worker writes "+col, h.seq("worker", &b, fmt.Sprintf(`UPDATE ctrlz.tenants SET %s = 30`, col)), "42501")
	}
	want(t, "the worker reads the choice of the account", h.seq("worker", &b, `SELECT delete_analytics, purge_seq FROM ctrlz.tenants`), "")
	for _, kind := range []string{"feature", "contact", "false_positive", "false_negative"} {
		want(t, "feedback "+kind, h.seq("tenant", &b, fmt.Sprintf(`INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, context) VALUES ('%s', '%s', 'x', '{"domain": "a.org"}')`, b, kind)), "")
	}
	want(t, "a kind that is none", h.seq("tenant", &b, fmt.Sprintf(`INSERT INTO ctrlz.feedback_items (tenant_id, kind, body) VALUES ('%s', 'rant', 'x')`, b)), "23514")
	want(t, "a context of 4096 bytes", h.seq("tenant", &b, fmt.Sprintf(`INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, context) VALUES ('%s', 'contact', 'x', to_jsonb(repeat('x', 4090)))`, b)), "")
	want(t, "a context over 4096 bytes", h.seq("tenant", &b, fmt.Sprintf(`INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, context) VALUES ('%s', 'contact', 'x', to_jsonb(repeat('x', 4100)))`, b)), "23514")
	// The policy-outbox and audit reads of the worker's jobs (spec 3.3 item 10).
	want(t, "the worker reads the outbox of a tenant", h.seq("worker", &b, `SELECT tenant_id, id FROM ctrlz.policy_outbox`), "")
	want(t, "the worker reads the aggregate of an outbox row", h.seq("worker", &b, `SELECT aggregate_id FROM ctrlz.policy_outbox`), "42501")
	want(t, "the worker reads the address of an audit row", h.seq("worker", &b, `SELECT ip FROM ctrlz.tenant_audit_log`), "")
}
