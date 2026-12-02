package catalogtest_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The tests in this file belong to the P0 gate review. Each one fails against
// the database as it was before migration 0010, or, for a review finding that
// was only a gap in the tests, against the mutant the finding names.

// outboxBatches returns the batch ids of the endpoint_set rows of a tenant.
func (l *claimLab) outboxBatches(tenant uuid.UUID) []uuid.UUID {
	l.t.Helper()
	rows, err := l.h.super.Query(l.h.ctx, "SELECT batch_id FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set' ORDER BY id", tenant)
	if err != nil {
		l.t.Fatal(err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var b uuid.UUID
		if err := rows.Scan(&b); err != nil {
			l.t.Fatal(err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		l.t.Fatal(err)
	}
	return out
}

// rawTx opens a transaction on a connection of its own, as a role, with the
// tenant setting made. It is for the tests that need two transactions at once.
func (l *claimLab) rawTx(role string, tenant uuid.UUID) (tx pgx.Tx, pid int) {
	l.t.Helper()
	conn, err := l.h.db.Super(l.h.ctx)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { conn.Close(context.Background()) })
	tx, err = conn.Begin(l.h.ctx)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if err := tx.QueryRow(l.h.ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		l.t.Fatal(err)
	}
	if role != "" {
		if _, err := tx.Exec(l.h.ctx, "SET LOCAL ROLE ctrlz_"+role); err != nil {
			l.t.Fatal(err)
		}
	}
	if tenant != uuid.Nil {
		if _, err := tx.Exec(l.h.ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", tenant.String()); err != nil {
			l.t.Fatal(err)
		}
	}
	return tx, pid
}

// waitForLock waits until the backend is waiting for a lock.
func (l *claimLab) waitForLock(pid int) {
	l.t.Helper()
	for i := 0; i < 200; i++ {
		var n int
		if err := l.h.super.QueryRow(l.h.ctx, "SELECT count(*) FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock'", pid).Scan(&n); err != nil {
			l.t.Fatal(err)
		}
		if n == 1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	l.t.Fatal("the backend never waited for a lock")
}

// inBackground runs a call that is expected to block on a lock, on a
// connection of its own, and reports its single text result on a channel.
func (l *claimLab) inBackground(role string, tenant uuid.UUID, sql string, args ...any) (pid int, result chan string) {
	l.t.Helper()
	tx, pid := l.rawTx(role, tenant)
	result = make(chan string, 1)
	go func() {
		var out string
		if err := tx.QueryRow(l.h.ctx, sql, args...).Scan(&out); err != nil {
			result <- "error: " + err.Error()
			return
		}
		if err := tx.Commit(l.h.ctx); err != nil {
			result <- "commit: " + err.Error()
			return
		}
		result <- out
	}()
	return pid, result
}

func (l *claimLab) await(result chan string) string {
	l.t.Helper()
	select {
	case out := <-result:
		return out
	case <-time.After(20 * time.Second):
		l.t.Fatal("the call did not finish")
		return ""
	}
}

// TestIPClaimTakeNeedsABatch (D1): the batch id comes from the caller's
// transaction, and a call without one is refused before it reads anything.
func TestIPClaimTakeNeedsABatch(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	bStr := h.B.Tenant.String()
	var out string
	h.inTx(h.super, "tenant", &bStr, func(tx pgx.Tx) {
		if err := tx.QueryRow(h.ctx, "SELECT outcome FROM ctrlz_fn.ip_claim_take($1, NULL, NULL)", h.B.Claim).Scan(&out); err != nil {
			t.Fatal(err)
		}
	})
	if out != "invalid_batch" {
		t.Errorf("a take without a batch: %q, want invalid_batch", out)
	}
}

// TestAuthMayWriteOnlyEndpointSetRows (D1): the policy that lets
// ip_claim_take write a victim's row is as narrow as the function needs.
func TestAuthMayWriteOnlyEndpointSetRows(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant
	insert := "INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, $2, $3, gen_random_uuid())"
	for _, c := range []struct {
		what      string
		typ       string
		aggregate uuid.UUID
		ok        bool
	}{
		{"the endpoint_set of another tenant", "endpoint_set", b, true},
		{"a profile aggregate of another tenant", "profile", h.B.Profile, false},
		{"another tenant's row naming a different aggregate", "endpoint_set", h.A.Tenant, false},
	} {
		h.inTx(h.super, "auth", &a, func(tx pgx.Tx) {
			_, err := tx.Exec(h.ctx, insert, b, c.typ, c.aggregate)
			if c.ok && err != nil {
				t.Errorf("%s: %v", c.what, err)
			}
			if !c.ok && !isRLSViolation(err) {
				t.Errorf("%s: %v, want a row-level security violation", c.what, err)
			}
		})
	}
	// It reads nothing there: the policy is for INSERT only.
	h.inTx(h.super, "auth", &a, func(tx pgx.Tx) {
		if _, err := tx.Exec(h.ctx, "SELECT count(*) FROM ctrlz.policy_outbox"); !errors.Is(storeErr(err), store.ErrPermission) {
			t.Errorf("auth read the outbox: %v", err)
		}
	})
}

// storeErr maps a raw pgx error the way the store would.
func storeErr(err error) error {
	if pe := pgErr(err); pe != nil && pe.Code == "42501" {
		return store.ErrPermission
	}
	return err
}

// purgeTenant deletes a tenant the way the P5 purge will: by a role that is not the
// tenant role, in a transaction scoped to that tenant, and lets the foreign keys
// cascade. It used to run as ctrlz_worker; the worker holds no DELETE on tenants any
// more (migration 0026, db-r5-6: that grant was the root of every cascade through a
// tenant's credentials and trail), and the purge will be a definer function. The table
// owner is bound by the same FORCE ROW LEVEL SECURITY, so the hold_blocks_delete policy
// (which names the tenant role) is exercised exactly as the worker's delete exercised it.
func (l *claimLab) purgeTenant(who catalogtest.SeedIDs) {
	l.t.Helper()
	tx, err := l.h.super.Begin(l.h.ctx)
	if err != nil {
		l.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(l.h.ctx, "SET LOCAL ROLE ctrlz_migrator"); err != nil {
		l.t.Fatal(err)
	}
	if _, err := tx.Exec(l.h.ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", who.Tenant.String()); err != nil {
		l.t.Fatal(err)
	}
	tag, err := tx.Exec(l.h.ctx, "DELETE FROM ctrlz.tenants WHERE id = $1", who.Tenant)
	if err != nil {
		l.t.Fatalf("purge of the tenant: %v", err)
	}
	if tag.RowsAffected() != 1 {
		l.t.Fatalf("the purge deleted %d tenants", tag.RowsAffected())
	}
	if err := tx.Commit(l.h.ctx); err != nil {
		l.t.Fatalf("purge of the tenant: %v", err)
	}
}

// TestOTPCooldownHoldsUnderConcurrency (D9, B6): several calls for one phone
// and purpose from different networks overlap, and exactly one message goes
// out. The cooldown check used to run before any lock, so none of them saw the
// others' uncommitted challenge.
func TestOTPCooldownHoldsUnderConcurrency(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	cfg := h.db.StoreConfig(store.RoleTenant)
	cfg.MaxConns = 16
	s, err := store.Open(h.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)

	const callers, rounds = 8, 12
	hash := store.OTPCodeHash(func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }, "+989121234567", "login", "123456")
	for round := 0; round < rounds; round++ {
		phone := fmt.Sprintf("+98912555%04d", round)
		var wg sync.WaitGroup
		start := make(chan struct{})
		allowed := make(chan bool, callers)
		for c := 0; c < callers; c++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				// A different /24 for each caller, so none of the per-network
				// caps is what refuses the others.
				ip := netip.MustParseAddr(fmt.Sprintf("198.51.%d.%d", 10+c, 7))
				res, err := s.Auth().OTPIssue(h.ctx, phone, "login", hash, []byte("delivery"), ip, false)
				if err != nil {
					t.Errorf("issue: %v", err)
					allowed <- false
					return
				}
				allowed <- res.Allowed
			}()
		}
		close(start)
		wg.Wait()
		close(allowed)
		n := 0
		for a := range allowed {
			if a {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("round %d: %d messages for one phone and purpose inside the cooldown, want exactly 1", round, n)
		}
		var rows int
		if err := h.super.QueryRow(h.ctx, "SELECT count(*) FROM ctrlz.otp_challenges WHERE phone_e164 = $1", phone).Scan(&rows); err != nil || rows != 1 {
			t.Fatalf("round %d: %d challenges stored, err %v", round, rows, err)
		}
		// A refused call left no counter behind: the phone counter is at one.
		var count int
		if err := h.super.QueryRow(h.ctx, "SELECT count FROM ctrlz.sms_counters WHERE scope = 'phone' AND key = $1", phone).Scan(&count); err != nil || count != 1 {
			t.Fatalf("round %d: phone counter %d (err %v), want 1; a refusal must undo the counters", round, count, err)
		}
	}
}

// TestWorkerSweepsFilterOnExpiry (D11, B5): the worker can select the key and
// expiry columns of the three proof and link tables, so a sweep can say which
// rows to delete, and never the token hashes.
func TestWorkerSweepsFilterOnExpiry(t *testing.T) {
	l := newClaimLab(t)
	A := l.A
	sweep := func(sql string) (rows int64, err error) {
		err = l.worker.WithTenant(l.h.ctx, A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			tag, e := tx.DB().Exec(tx.Context(), sql)
			rows = tag.RowsAffected()
			return e
		})
		return
	}
	// The seed rows are alive: the filtered deletes touch none of them, and
	// they succeed instead of failing with permission denied.
	for _, q := range []string{
		"DELETE FROM ctrlz.ip_proof_challenges WHERE expires_at < now() - interval '1 day'",
		"DELETE FROM ctrlz.ip_proof_challenges WHERE consumed_at IS NOT NULL AND expires_at < now()",
		"DELETE FROM ctrlz.setup_share_tokens WHERE expires_at < now() OR revoked_at IS NOT NULL",
		"DELETE FROM ctrlz.profile_download_tokens WHERE expires_at < now()",
	} {
		if n, err := sweep(q); err != nil || n != 0 {
			t.Errorf("%s: %d rows, %v", q, n, err)
		}
	}
	// And they do delete what has expired.
	l.exec("UPDATE ctrlz.ip_proof_challenges SET expires_at = now() - interval '2 days', created_at = now() - interval '2 days' WHERE tenant_id = $1", A.Tenant)
	l.exec("UPDATE ctrlz.setup_share_tokens SET revoked_at = now() WHERE tenant_id = $1", A.Tenant)
	l.exec("UPDATE ctrlz.profile_download_tokens SET expires_at = now() - interval '1 hour' WHERE tenant_id = $1", A.Tenant)
	// The download link goes first: the seeded link was made through the share link (via_share_id), so deleting the
	// share link deletes it as well.
	for _, q := range []string{
		"DELETE FROM ctrlz.ip_proof_challenges WHERE expires_at < now() - interval '1 day'",
		"DELETE FROM ctrlz.profile_download_tokens WHERE expires_at < now()",
		"DELETE FROM ctrlz.setup_share_tokens WHERE expires_at < now() OR revoked_at IS NOT NULL",
	} {
		if n, err := sweep(q); err != nil || n != 1 {
			t.Errorf("%s: %d rows, %v, want 1", q, n, err)
		}
	}
	// Never the hashes.
	for _, q := range []string{
		"DELETE FROM ctrlz.setup_share_tokens WHERE token_hash IS NULL",
		"DELETE FROM ctrlz.profile_download_tokens WHERE token_hash IS NULL",
		"DELETE FROM ctrlz.ip_proof_challenges WHERE txt_code_hash IS NULL",
	} {
		if _, err := sweep(q); !errors.Is(err, store.ErrPermission) {
			t.Errorf("%s: %v, want permission denied", q, err)
		}
	}
}

// TestTOTPSeedChecksTheTenantSetting (A1): with a tenant setting, the tenant
// argument must be that tenant, and without a setting nothing is returned.
func TestTOTPSeedChecksTheTenantSetting(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A, h.B
	h.exec("UPDATE ctrlz.users SET totp_secret_ct = '\\xdeadbeef' WHERE tenant_id = $1", b.Tenant)
	h.exec("UPDATE ctrlz.users SET totp_secret_ct = '\\xfeed' WHERE tenant_id = $1", a.Tenant)
	aStr := a.Tenant.String()
	seed := func(guc *string, user, tenant uuid.UUID) (rows int, ct []byte) {
		h.inTx(h.super, "tenant", guc, func(tx pgx.Tx) {
			r, err := tx.Query(h.ctx, "SELECT totp_secret_ct FROM ctrlz_fn.auth_totp_seed($1, $2)", user, tenant)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			for r.Next() {
				rows++
				if err := r.Scan(&ct); err != nil {
					t.Fatal(err)
				}
			}
		})
		return
	}
	// No setting, no seed: the branch that served a login lookup before a session
	// existed is gone (db-r5-9), so a connection that never set a tenant gets nothing
	// for any pair of ids.
	if rows, ct := seed(nil, b.User, b.Tenant); rows != 0 {
		t.Errorf("no setting: %d rows %x, want none", rows, ct)
	}
	if rows, ct := seed(nil, a.User, a.Tenant); rows != 0 {
		t.Errorf("no setting, A's ids: %d rows %x, want none", rows, ct)
	}
	if rows, ct := seed(&aStr, a.User, a.Tenant); rows != 1 || string(ct) != "\xfe\xed" {
		t.Errorf("tenant A asking for its own seed: %d rows %x", rows, ct)
	}
	if rows, _ := seed(&aStr, b.User, b.Tenant); rows != 0 {
		t.Errorf("tenant A asking for tenant B's seed given B's ids: %d rows, want 0", rows)
	}
	if rows, _ := seed(&aStr, a.User, b.Tenant); rows != 0 {
		t.Errorf("a mismatched pair under a setting: %d rows", rows)
	}
}

func (h *harness) exec(sql string, args ...any) {
	h.t.Helper()
	if _, err := h.super.Exec(h.ctx, sql, args...); err != nil {
		h.t.Fatalf("%s: %v", sql, err)
	}
}

// TestHubKeepsTheLatestLastSeen (B4): the hub can read last_seen_at on the three
// tables it writes it on, so GREATEST keeps the maximum and a late batch does
// not move the value back.
func TestHubKeepsTheLatestLastSeen(t *testing.T) {
	l := newClaimLab(t)
	A := l.A
	for _, tbl := range []string{"ip_claims", "clients", "authorized_ips"} {
		sql := fmt.Sprintf("UPDATE ctrlz.%s SET last_seen_at = GREATEST(last_seen_at, $1) WHERE tenant_id = $2", tbl)
		older := time.Now().Add(-8 * 24 * time.Hour)
		l.exec(fmt.Sprintf("UPDATE ctrlz.%s SET last_seen_at = now() WHERE tenant_id = $1", tbl), A.Tenant)
		if err := l.hub.WithTenant(l.h.ctx, A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			_, err := tx.DB().Exec(tx.Context(), sql, older, A.Tenant)
			return err
		}); err != nil {
			t.Errorf("%s: GREATEST(last_seen_at, ...) as the hub: %v", tbl, err)
			continue
		}
		var recent bool
		if err := l.h.super.QueryRow(l.h.ctx, fmt.Sprintf("SELECT bool_and(last_seen_at > now() - interval '1 minute') FROM ctrlz.%s WHERE tenant_id = $1", tbl), A.Tenant).Scan(&recent); err != nil || !recent {
			t.Errorf("%s: a late batch moved last_seen_at back (recent=%v, err %v)", tbl, recent, err)
		}
	}
}

// TestShareLinkRevokedDoesNotResolve (D14 2): auth_share_by_hash filters on
// revoked_at.
func TestShareLinkRevokedDoesNotResolve(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a := h.A
	resolves := func() int {
		n := 0
		h.inTx(h.super, "tenant", nil, func(tx pgx.Tx) {
			var err error
			n, err = count(h.ctx, tx, "SELECT count(*) FROM ctrlz_fn.auth_share_by_hash($1)", []byte(a.Share))
			if err != nil {
				t.Fatal(err)
			}
		})
		return n
	}
	if resolves() != 1 {
		t.Fatal("a live share link does not resolve")
	}
	h.exec("UPDATE ctrlz.setup_share_tokens SET revoked_at = now() WHERE tenant_id = $1", a.Tenant)
	if n := resolves(); n != 0 {
		t.Errorf("a revoked share link resolves: %d rows", n)
	}
}

// TestClaimsAreIPv4Only (D14 3): the table refuses an IPv6 prefix even from the
// superuser, which bypasses grants and policies but not CHECKs.
func TestClaimsAreIPv4Only(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a := h.A
	code := h.try("", nil, "INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source) VALUES ($1, $2, '2001:db8::/32', 'pending_proof', 'manual')", a.Tenant, a.Endpoint)
	if code != "23514" {
		t.Errorf("an IPv6 claim: SQLSTATE %q, want 23514", code)
	}
	// And the CHECK is what refused it, not the exclusion constraint.
	_, err := h.super.Exec(h.ctx, "INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source) VALUES ($1, $2, '2001:db8::/32', 'pending_proof', 'manual')", a.Tenant, a.Endpoint)
	if pe := pgErr(err); pe == nil || pe.ConstraintName != "ip_claims_ipv4" {
		t.Errorf("the constraint that refused the IPv6 claim: %v, want ip_claims_ipv4", err)
	}
}

// TestProofMethodIsNeverTheCallers (D13): browser_ip is not a proof method.
// How the address was supplied is ip_claims.source.
func TestProofMethodIsNeverTheCallers(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	for _, m := range []string{"verify_tcp", "verify_udp_txt", "secure_dns"} {
		if code := h.try("", nil, "UPDATE ctrlz.ip_claims SET proof_method = $1", m); code != "" {
			t.Errorf("proof_method %s: %q", m, code)
		}
	}
	if code := h.try("", nil, "UPDATE ctrlz.ip_claims SET proof_method = 'browser_ip'"); code != "23514" {
		t.Errorf("proof_method browser_ip: %q, want 23514", code)
	}
	if code := h.try("", nil, "UPDATE ctrlz.ip_claims SET source = 'browser'"); code != "" {
		t.Errorf("source browser: %q", code)
	}
}

// TestCatalogWireIDs (A9): contract 9.5. Native filters are below 1000 and
// third-party ones start there; services use the full u32 range.
func TestCatalogWireIDs(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	const checkViolation = "23514"
	filter := func(kind string, wire int) string {
		return h.try("", nil, "INSERT INTO ctrlz.catalog_filter (id, wire_id, kind, name_en, name_fa) VALUES ('f' || ($2::int)::text, $2::int, $1::text, 'x', 'x')", kind, wire)
	}
	for _, c := range []struct {
		kind string
		wire int
		want string
	}{
		{"native", 900, ""}, {"native", 999, ""}, {"native", 1000, checkViolation}, {"native", 2000, checkViolation},
		{"third_party", 5, checkViolation}, {"third_party", 999, checkViolation}, {"third_party", 5000, ""}, {"third_party", 65535, ""},
		{"third_party", 65536, checkViolation},
	} {
		if got := filter(c.kind, c.wire); got != c.want {
			t.Errorf("%s filter with wire id %d: %q, want %q", c.kind, c.wire, got, c.want)
		}
	}
	service := func(wire int64) string {
		return h.try("", nil, "INSERT INTO ctrlz.catalog_service (slug, wire_id, category_id, name_en, name_fa) VALUES ('s' || ($1::bigint)::text, $1::bigint, 'video', 'x', 'x')", wire)
	}
	for _, c := range []struct {
		wire int64
		want string
	}{
		{0, checkViolation}, {1000000, ""}, {65535, ""}, {70000, ""}, {4294967295, ""}, {4294967296, checkViolation},
	} {
		if got := service(c.wire); got != c.want {
			t.Errorf("service wire id %d: %q, want %q", c.wire, got, c.want)
		}
	}
}

// TestProfileCountsOptions (A8): option_count counts the option units a profile
// sets (P2 spec 2.2 item 10, SC 6): the Default Rule, the Block Response with its
// custom address and ECS with its subnets are one each. default_location_unavailable
// is a flag with a default, not an option. Two tenants, fixed numbers.
func TestProfileCountsOptions(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	// The seeded Profile 1 of each tenant sets two units (the Default Rule with its
	// location, and the Block Response with its custom address); Profile 2 has no
	// options row.
	h.exec("INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES ($1, $2, 'bare')", h.A.Tenant, uuid.MustParse("00000000-0000-7000-8000-00000000a0b1"))
	h.exec("INSERT INTO ctrlz.profile_options (tenant_id, profile_id) VALUES ($1, $2)", h.A.Tenant, uuid.MustParse("00000000-0000-7000-8000-00000000a0b1"))
	counts := func(who catalogtest.SeedIDs) map[uuid.UUID]int {
		out := map[uuid.UUID]int{}
		whoStr := who.Tenant.String()
		h.inTx(h.super, "tenant", &whoStr, func(tx pgx.Tx) {
			r, err := tx.Query(h.ctx, "SELECT profile_id, option_count FROM ctrlz.tenant_profile_counts")
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			for r.Next() {
				var id uuid.UUID
				var n int
				if err := r.Scan(&id, &n); err != nil {
					t.Fatal(err)
				}
				out[id] = n
			}
		})
		return out
	}
	a, b := counts(h.A), counts(h.B)
	for _, c := range []struct {
		what string
		got  map[uuid.UUID]int
		id   uuid.UUID
		want int
	}{
		{"A, two option units set", a, h.A.Profile, 2},
		{"A, no options row", a, h.A.Profile2, 0},
		{"A, a row with every option at its default", a, uuid.MustParse("00000000-0000-7000-8000-00000000a0b1"), 0},
		{"B, two option units set", b, h.B.Profile, 2},
		{"B, no options row", b, h.B.Profile2, 0},
	} {
		if n, ok := c.got[c.id]; !ok || n != c.want {
			t.Errorf("%s: option_count %d (present %v), want %d", c.what, n, ok, c.want)
		}
	}
	if len(a) != 3 || len(b) != 2 {
		t.Errorf("a tenant sees %d and %d profiles, want 3 and 2", len(a), len(b))
	}
}

// TestDeletingProfile1PromotesProfile2 (B9): a client keeps the Profile 2 the
// user chose when its Profile 1 is deleted. It works for the tenant, and for the
// cascade of a tenant purge by the worker.
func TestDeletingProfile1PromotesProfile2(t *testing.T) {
	l := newClaimLab(t)
	A, B := l.A, l.B
	ctx := l.h.ctx
	// The seeded client uses Profile 1 with Profile 2. The Endpoint and the
	// schedule window of the seed reference the profiles too and would block
	// the delete (RESTRICT), so they go first.
	l.exec("DELETE FROM ctrlz.schedule_windows WHERE tenant_id = $1", A.Tenant)
	l.exec("UPDATE ctrlz.endpoints SET profile_id = $2, profile2_id = NULL WHERE tenant_id = $1", A.Tenant, A.Profile2)

	var rows int64
	if err := l.tenant.WithTenant(ctx, A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		// The clients that name the profile are locked first, in id order (spec 3.3).
		if err := tx.ProfileClientsLock(A.Profile); err != nil {
			return err
		}
		tag, err := tx.DB().Exec(tx.Context(), "DELETE FROM ctrlz.profiles WHERE id = $1", A.Profile)
		rows = tag.RowsAffected()
		return err
	}); err != nil || rows != 1 {
		t.Fatalf("deleting Profile 1 as the tenant: %d rows, %v", rows, err)
	}
	var p1, p2 *uuid.UUID
	if err := l.h.super.QueryRow(ctx, "SELECT profile_id, profile2_id FROM ctrlz.clients WHERE tenant_id = $1", A.Tenant).Scan(&p1, &p2); err != nil {
		t.Fatal(err)
	}
	if p1 == nil || *p1 != A.Profile2 || p2 != nil {
		t.Errorf("the client after Profile 1 was deleted: profile %v profile2 %v, want Profile 2 promoted", p1, p2)
	}
	// A client that used the deleted profile as Profile 2 only just loses it.
	// (The seed has none, so make one.)
	l.exec("INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES ($1, $2, 'three')", A.Tenant, uuid.MustParse("00000000-0000-7000-8000-00000000a0b3"))
	l.exec("INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, profile_id, profile2_id) VALUES ($1, $2, 'second', $3, $4)", A.Tenant, A.Endpoint, A.Profile2, uuid.MustParse("00000000-0000-7000-8000-00000000a0b3"))
	if err := l.tenant.WithTenant(ctx, A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		if err := tx.ProfileClientsLock(uuid.MustParse("00000000-0000-7000-8000-00000000a0b3")); err != nil {
			return err
		}
		_, err := tx.DB().Exec(tx.Context(), "DELETE FROM ctrlz.profiles WHERE id = $1", uuid.MustParse("00000000-0000-7000-8000-00000000a0b3"))
		return err
	}); err != nil {
		t.Fatalf("deleting a profile used as Profile 2: %v", err)
	}
	if err := l.h.super.QueryRow(ctx, "SELECT profile_id, profile2_id FROM ctrlz.clients WHERE tenant_id = $1 AND label = 'second'", A.Tenant).Scan(&p1, &p2); err != nil || p1 == nil || *p1 != A.Profile2 || p2 != nil {
		t.Errorf("the client after its Profile 2 was deleted: %v %v err %v", p1, p2, err)
	}
	// Tenant B's client is untouched by A's deletes.
	if err := l.h.super.QueryRow(ctx, "SELECT profile_id, profile2_id FROM ctrlz.clients WHERE tenant_id = $1", B.Tenant).Scan(&p1, &p2); err != nil || p1 == nil || *p1 != B.Profile || p2 == nil || *p2 != B.Profile2 {
		t.Errorf("tenant B's client changed: %v %v err %v", p1, p2, err)
	}

	// The worker's purge of tenant B cascades through its profiles and clients
	// while the clients still stack two profiles.
	l.purgeTenant(B)
	var left int
	if err := l.h.super.QueryRow(ctx, "SELECT (SELECT count(*) FROM ctrlz.profiles WHERE tenant_id = $1) + (SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1)", B.Tenant).Scan(&left); err != nil || left != 0 {
		t.Errorf("after the purge: %d profile and client rows, err %v", left, err)
	}

	// The same client in both stored orders. In the seed order its Profile 1 is
	// the row stored first; reversed, Profile 2 is, and a statement that deletes
	// both rows meets the dead Profile 2 while it handles Profile 1. The guard
	// that promotes only a Profile 2 that still exists is what both orders need.
	// Rows are stored in id order here (ids are time ordered and inserted in turn),
	// so "stored first" and "lowest id" are the same row.
	for _, order := range []struct {
		name string
		swap bool
	}{{"Profile 1 stored first", false}, {"Profile 2 stored first", true}} {
		stack := func(l *claimLab, who catalogtest.SeedIDs) (first, second uuid.UUID) {
			first, second = who.Profile, who.Profile2 // Profile was stored first
			if order.swap {
				l.exec("UPDATE ctrlz.clients SET profile_id = $2, profile2_id = $3 WHERE tenant_id = $1", who.Tenant, who.Profile2, who.Profile)
			}
			return first, second
		}
		clientColumns := func(l *claimLab, who catalogtest.SeedIDs) (p1, p2 *uuid.UUID) {
			l.t.Helper()
			if err := l.h.super.QueryRow(l.h.ctx, "SELECT profile_id, profile2_id FROM ctrlz.clients WHERE tenant_id = $1", who.Tenant).Scan(&p1, &p2); err != nil {
				l.t.Fatal(err)
			}
			return p1, p2
		}

		t.Run("purge, "+order.name, func(t *testing.T) {
			l := newClaimLab(t)
			stack(l, l.A)
			// The worker's own store, the role that will run the purge.
			l.purgeTenant(l.A)
			var left int
			if err := l.h.super.QueryRow(l.h.ctx, "SELECT (SELECT count(*) FROM ctrlz.tenants WHERE id = $1) + (SELECT count(*) FROM ctrlz.profiles WHERE tenant_id = $1) + (SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1)", l.A.Tenant).Scan(&left); err != nil || left != 0 {
				t.Errorf("after the purge: %d tenant, profile and client rows, err %v", left, err)
			}
		})

		t.Run("one statement deletes both profiles, "+order.name, func(t *testing.T) {
			l := newClaimLab(t)
			A := l.A
			first, second := stack(l, A)
			// Nothing else may hold the two profiles (RESTRICT): the schedule window
			// goes, and the Endpoint moves to a third profile.
			third := uuid.MustParse("00000000-0000-7000-8000-00000000a0c3")
			l.exec("INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES ($1, $2, 'three')", A.Tenant, third)
			l.exec("DELETE FROM ctrlz.schedule_windows WHERE tenant_id = $1", A.Tenant)
			l.exec("UPDATE ctrlz.endpoints SET profile_id = $2, profile2_id = NULL WHERE tenant_id = $1", A.Tenant, third)
			var rows int64
			if err := l.tenant.WithTenant(l.h.ctx, A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
				for _, id := range []uuid.UUID{first, second} {
					if err := tx.ProfileClientsLock(id); err != nil {
						return err
					}
				}
				tag, err := tx.DB().Exec(tx.Context(), "DELETE FROM ctrlz.profiles WHERE id = ANY($1)", []uuid.UUID{first, second})
				rows = tag.RowsAffected()
				return err
			}); err != nil || rows != 2 {
				t.Fatalf("deleting both profiles of the stack in one statement: %d rows, %v", rows, err)
			}
			if p1, p2 := clientColumns(l, A); p1 != nil || p2 != nil {
				t.Errorf("the client after both of its profiles went: profile %v profile2 %v, want both NULL", p1, p2)
			}
		})
	}
}
