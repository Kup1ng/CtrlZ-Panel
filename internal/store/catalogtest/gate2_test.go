package catalogtest_test

import (
	"context"
	"encoding/base32"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The tests in this file belong to the second round of the P0 gate review. As
// in gate_test.go, each one fails against the database as it was, or, for a
// finding that was only a gap in the tests, against the mutant it names.

// rowLocked reports whether another transaction holds a lock on the claim row.
func (l *claimLab) rowLocked(id uuid.UUID) bool {
	l.t.Helper()
	conn, err := l.h.db.Super(l.h.ctx)
	if err != nil {
		l.t.Fatal(err)
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(l.h.ctx)
	if err != nil {
		l.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	_, err = tx.Exec(l.h.ctx, "SELECT 1 FROM ctrlz.ip_claims WHERE id = $1 FOR UPDATE NOWAIT", id)
	return pgErr(err) != nil && pgErr(err).Code == "55P03"
}

// insertClaim stores a claim row with an id of the test's choosing. Rows are
// stored in the order of the calls, so a test can make the heap order differ
// from the id order, which is the only way a missing ORDER BY shows.
func (l *claimLab) insertClaim(who catalogtest.SeedIDs, id uuid.UUID, cidr, state string) {
	l.t.Helper()
	l.exec("INSERT INTO ctrlz.ip_claims (tenant_id, id, endpoint_id, cidr, state, source, proven_at) VALUES ($1, $2, $3, $4, $5::text, 'manual', CASE WHEN $5::text = 'active' THEN now() END)", who.Tenant, id, who.Endpoint, cidr, state)
}

// newEndpoint adds a second Endpoint to the tenant, for a claim of its own.
func (l *claimLab) newEndpoint(who catalogtest.SeedIDs, name string) uuid.UUID {
	l.t.Helper()
	id := uuid.Must(uuid.NewV7())
	resolver := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(id[:])) // 26 characters of [a-z2-7]
	l.exec(`INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, resolver_id, profile_id) VALUES ($1, $2, $3, 'doh_client', $4, $5)`,
		who.Tenant, id, name, resolver, who.Profile)
	return id
}

// inFlight runs one statement in a transaction of a real login of the given
// store and keeps the transaction open. The returned function commits it. This
// is the second connection that the lock tests need: the row stays locked and
// its new version stays invisible to everyone else until release is called.
func (l *claimLab) inFlight(s *store.Store, tenant uuid.UUID, sql string, args ...any) (release func() error) {
	l.t.Helper()
	started := make(chan struct{})
	hold := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithTenant(l.h.ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
			if _, err := tx.DB().Exec(tx.Context(), sql, args...); err != nil {
				return err
			}
			close(started)
			<-hold
			return nil
		})
	}()
	select {
	case <-started:
	case err := <-done:
		l.t.Fatalf("the in-flight statement ended at once: %v", err)
	case <-time.After(20 * time.Second):
		l.t.Fatal("the in-flight statement never started")
	}
	var once sync.Once
	var result error
	release = func() error {
		once.Do(func() {
			close(hold)
			result = <-done
		})
		return result
	}
	l.t.Cleanup(func() { _ = release() })
	return release
}

type deleteResult struct {
	rows int64
	err  error
}

// deleteEndpointInBackground deletes an Endpoint as the tenant's real login, in
// a transaction of its own, and says which backend it runs on so the caller can
// wait for it to block.
func (l *claimLab) deleteEndpointInBackground(who catalogtest.SeedIDs, ep uuid.UUID) (pid int, result chan deleteResult) {
	l.t.Helper()
	pidCh := make(chan int, 1)
	result = make(chan deleteResult, 1)
	go func() {
		var r deleteResult
		r.err = l.tenant.WithTenant(l.h.ctx, who.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			var p int
			if err := tx.DB().QueryRow(tx.Context(), "SELECT pg_backend_pid()").Scan(&p); err != nil {
				return err
			}
			pidCh <- p
			// The delete cascades into the clients of the Endpoint, which the lock order ranks before the Endpoint: the
			// caller locks them first, in id order, as the delete of a profile does (P2 spec 3.1, 3.3).
			if _, err := tx.DB().Exec(tx.Context(), "SELECT id FROM ctrlz.clients WHERE tenant_id = $1 AND endpoint_id = $2 ORDER BY id FOR UPDATE", tx.TenantID(), ep); err != nil {
				return err
			}
			tag, err := tx.DB().Exec(tx.Context(), "DELETE FROM ctrlz.endpoints WHERE id = $1", ep)
			r.rows = tag.RowsAffected()
			return err
		})
		result <- r
	}()
	select {
	case pid = <-pidCh:
	case <-time.After(20 * time.Second):
		l.t.Fatal("the delete never started")
	}
	return pid, result
}

func (l *claimLab) endpointExists(ep uuid.UUID) bool {
	l.t.Helper()
	var n int
	if err := l.h.super.QueryRow(l.h.ctx, "SELECT count(*) FROM ctrlz.endpoints WHERE id = $1", ep).Scan(&n); err != nil {
		l.t.Fatal(err)
	}
	return n == 1
}

// wantLockedInIDOrder runs call twice, once with the lower and once with the
// higher of two claim rows held by another transaction, and checks which of
// the two the call has locked while it waits. Locking in ascending id order
// means: held lower, nothing else locked; held higher, the lower one locked.
func (l *claimLab) wantLockedInIDOrder(what string, lo, hi uuid.UUID, call func() (pid int, result chan string)) {
	l.t.Helper()
	for _, held := range []uuid.UUID{lo, hi} {
		holder, _ := l.rawTx("", uuid.Nil)
		if _, err := holder.Exec(l.h.ctx, "SELECT 1 FROM ctrlz.ip_claims WHERE id = $1 FOR UPDATE", held); err != nil {
			l.t.Fatal(err)
		}
		pid, result := call()
		l.waitForLock(pid)
		other, wantLocked := hi, false
		if held == hi {
			other, wantLocked = lo, true
		}
		if got := l.rowLocked(other); got != wantLocked {
			l.t.Errorf("%s, with the %s id held: the other claim is locked: %v, want %v (rows must be locked in ascending id order)", what, map[bool]string{false: "lower", true: "higher"}[held == hi], got, wantLocked)
		}
		if err := holder.Rollback(l.h.ctx); err != nil {
			l.t.Fatal(err)
		}
		l.await(result)
	}
}

// TestRequestLocksTheTenantsRowsInIDOrder (DR8, r02 and r03): the same for the
// lock that ip_claim_link takes on the Endpoint's own claim rows (D82).
func TestRequestLocksTheTenantsRowsInIDOrder(t *testing.T) {
	l := newClaimLab(t)
	B := l.B
	hi := uuid.MustParse("00000000-0000-7000-8000-0000000000e2")
	lo := uuid.MustParse("00000000-0000-7000-8000-0000000000e1")
	l.insertClaim(B, hi, "198.51.100.145/32", "active")
	l.insertClaim(B, lo, "198.51.100.146/32", "active")
	l.exec("UPDATE ctrlz.endpoints SET legacy_dns = true WHERE id = $1", B.Endpoint)
	l.exec("UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 10 WHERE tenant_id = $1", B.Tenant)
	l.wantLockedInIDOrder("a request over the tenant's rows", lo, hi, func() (int, chan string) {
		return l.inBackground("tenant", B.Tenant, "SELECT outcome FROM ctrlz_fn.ip_claim_link($1, '198.51.100.150'::inet, gen_random_uuid())", B.Endpoint)
	})
}

// TestBlockPageTableAndValidator (AR3): wire.ValidateBlockPage is the authority
// and the API runs it before every write; the table is the backstop. What the
// validator accepts the table accepts, so a valid save does not fail in the
// database, and the bad shapes of the review are refused by both.
func TestBlockPageTableAndValidator(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a := h.A
	const checkViolation = "23514"

	linkInTable := func(url string) string {
		return h.try("", nil, "UPDATE ctrlz.block_pages SET unblock_mode = 'custom', unblock_url = $1 WHERE tenant_id = $2", url, a.Tenant)
	}
	linkInValidator := func(url string) bool {
		return wire.ValidateBlockPage(&policyv1.BlockPage{ProfileId: make([]byte, 16), Title: "t", Message: "m", UnblockMode: policyv1.UnblockMode_UNBLOCK_MODE_URL, UnblockUrl: url}) == nil
	}
	for _, url := range []string{
		"https://example.com", "https://example.com/", "https://example.com/unblock?id=1", "https://example.com:8443/x",
		"https://example.com:/x", "https://example.com:99999/x", "https://xn--mgbh0fb.example/x", "https://[2001:db8::1]/x",
		"https://[2001:db8::1]:8443/x", "https://[::1]", "https://[::ffff:192.0.2.1]/x", "https://example.com?ref=1", "https://example.com/a%20b",
		"https://example.com/?q=%zz", "https://example.com/a#b", "https://EXAMPLE.com/Path", "https://a-b.example.com./", "https://127.0.0.1/x",
		"https://example.com/a?b?c", "https://example.com/" + strings.Repeat("a", 2000),
		// Upper-case hex digits in an IPv6 literal and in an escape.
		"https://[2001:DB8::0]/x", "https://example.com/a%2Fb", "https://example.com/a%2fb",
	} {
		if !linkInValidator(url) {
			t.Errorf("%q: the validator refuses a link that is meant to be valid", url)
		}
		if code := linkInTable(url); code != "" {
			t.Errorf("%q: the table refuses it with %q although the validator accepts it", url, code)
		}
	}
	for _, url := range []string{
		// The rows of the review.
		"https://host:port/x", "https://a^b/x", "https://host#frag", "https://ex|ample.com/", "https://a%zz.com/", "https://[x/",
		// Their neighbours.
		"https://example.com/a%zz", "https://example.com/a%2", "https://example.com/%", "https://example.com:80a/x", "https://:80/x",
		"https://user@example.com/", "https://example.com\\x/", "https://exa mple.com/", "https://example.com/\x01", "https://example.com/é",
		"HTTPS://example.com/", "http://example.com/", "//example.com/", "https://", "https:///x", "https://[::1", "https://::1]/", "https://[x]/",
		// Hosts the URL parser takes and the table does not, so the validator
		// holds the table's grammar.
		"https://a_b.example.com/", "https://a!b.example.com/", "https://a~b.example.com/", "https://a%C3%A9.example.com/",
		"https://[2001:db8::1%25eth0]/", "https://-a.example.com/",
	} {
		if linkInValidator(url) {
			t.Errorf("%q: the validator accepts a link that is meant to be bad", url)
		}
		if code := linkInTable(url); code != checkViolation {
			t.Errorf("%q: the table gives %q, want %q", url, code, checkViolation)
		}
	}

	// The table's bracket form is looser than the validator: any run of hex
	// digits, colons and dots passes the table, and only a real IPv6 literal
	// passes the validator. A write that skips the API can store these; the
	// compiler runs the validator on each row. The migration says so.
	for _, url := range []string{"https://[1:2]/", "https://[....]/", "https://[:80]", "https://[1]/", "https://[a:b]/"} {
		if linkInValidator(url) {
			t.Errorf("%q: the validator accepts it", url)
		}
		if code := linkInTable(url); code != "" {
			t.Errorf("%q: the table gives %q; the bracket form is documented as looser than the validator", url, code)
		}
	}

	// Every printable byte in a path, in a query and in an IPv6 literal: a byte
	// the validator takes there is a byte the table takes. A narrowed bound of
	// the regular expression shows here at the byte it cuts off.
	accepted := 0
	for b := 0x21; b <= 0x7e; b++ {
		for _, url := range []string{
			"https://example.com/a" + string(rune(b)) + "b",
			"https://example.com/?a" + string(rune(b)) + "b",
			"https://[2001:db8::" + string(rune(b)) + "]/",
		} {
			if !linkInValidator(url) {
				continue
			}
			accepted++
			if code := linkInTable(url); code != "" {
				t.Errorf("%q: the table gives %q although the validator accepts it", url, code)
			}
		}
	}
	if accepted < 150 {
		t.Errorf("the byte sweep reached %d links the validator takes, want at least 150", accepted)
	}

	// Title and message: no C0 control and no DEL; a message may have a line
	// break and a tab.
	textInTable := func(col, val string) string {
		return h.try("", nil, "UPDATE ctrlz.block_pages SET "+col+" = $1 WHERE tenant_id = $2", val, a.Tenant)
	}
	h.exec("UPDATE ctrlz.block_pages SET unblock_mode = 'none', unblock_url = NULL WHERE tenant_id = $1", a.Tenant)
	titleOK := func(s string) bool {
		return wire.ValidateBlockPage(&policyv1.BlockPage{ProfileId: make([]byte, 16), Title: s, Message: "m", UnblockMode: policyv1.UnblockMode_UNBLOCK_MODE_NONE}) == nil
	}
	messageOK := func(s string) bool {
		return wire.ValidateBlockPage(&policyv1.BlockPage{ProfileId: make([]byte, 16), Title: "t", Message: s, UnblockMode: policyv1.UnblockMode_UNBLOCK_MODE_NONE}) == nil
	}
	for _, s := range []string{"Blocked", "", "سلام", "a b", "é", "\u0085", strings.Repeat("a", 120)} {
		if !titleOK(s) {
			t.Errorf("title %q: the validator refuses it", s)
		}
		if code := textInTable("title", s); code != "" {
			t.Errorf("title %q: the table gives %q", s, code)
		}
	}
	for _, s := range []string{"a\nb", "a\x01b", "a\x7fb", "a\tb", "a\rb", "\x1f", "a\x1bb", "a\x0bb", strings.Repeat("a", 121)} {
		if titleOK(s) {
			t.Errorf("title %q: the validator accepts it", s)
		}
		if code := textInTable("title", s); code != checkViolation {
			t.Errorf("title %q: the table gives %q, want %q", s, code, checkViolation)
		}
	}
	for _, s := range []string{"Blocked", "", "line\nbreak", "tab\there", "two\n\nlines\tand tab", "سلام\nدنیا"} {
		if !messageOK(s) {
			t.Errorf("message %q: the validator refuses it", s)
		}
		if code := textInTable("message", s); code != "" {
			t.Errorf("message %q: the table gives %q", s, code)
		}
	}
	for _, s := range []string{"a\rb", "a\x01b", "a\x7fb", "a\x0bb", "a\x0cb", "\x08", "\x1f", "a\x1bb"} {
		if messageOK(s) {
			t.Errorf("message %q: the validator accepts it", s)
		}
		if code := textInTable("message", s); code != checkViolation {
			t.Errorf("message %q: the table gives %q, want %q", s, code, checkViolation)
		}
	}
}
