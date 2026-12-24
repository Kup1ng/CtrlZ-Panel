package catalogtest_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The tests of migration 0117 (docs/specs/p6-ops.md 3.2 and 11.1): each role over its own login, so that a grant or a policy that
// goes wrong fails here and not in a review. They run on the Postgres of the CI (D69); the structural half (grants, policies, foreign keys,
// secrets) is the catalog checks and the golden grant files.

const (
	p6Admin = "00000000-0000-7000-8000-0000000000e1" // the seeded operator
	p6CertA = "00000000-0000-7000-8000-00000000aa01"
	p6CertB = "00000000-0000-7000-8000-00000000aa02"
	p6CertC = "00000000-0000-7000-8000-00000000aa03"
)

// p6Cert is the INSERT of a certificate row with the columns a test varies; the chain is a placeholder because only the database is asked.
func p6Cert(id, kind, source, state, slot string) string {
	return fmt.Sprintf(`INSERT INTO ctrlz.certificates (id, kind, chain_pem, wrapped_key_ct, not_before, not_after, state, names, source, issue_slot)
VALUES ('%s', '%s', 'pem', '\x01', now() - interval '1 day', now() + interval '60 days', '%s', '{a.example.test}', '%s', %s)`, id, kind, state, source, slot)
}

// TestP6NewTablesAreNoTenants: the tenant role reads no row of a new table, and of certificates the zone_ca rows only, with the chain and
// the names and without the sealed key (11.1).
func TestP6NewTablesAreNoTenants(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	for _, tbl := range []string{"acme_settings", "acme_accounts", "acme_orders", "acme_challenges", "acme_challenge_acks",
		"certificate_revocations", "bundle_requests", "node_bundle_wants", "bundle_uploads"} {
		for _, r := range []string{"tenant", "compiler", "keytool"} {
			want(t, r+" reads "+tbl, h.seq(r, nil, `SELECT * FROM ctrlz.`+tbl), "42501")
		}
	}
	h.exec(p6Cert(p6CertA, "zone_ca", "issued", "active", "NULL"))
	h.exec(p6Cert(p6CertB, "wildcard", "uploaded", "active", "NULL"))
	// A retired wildcard and a panel row: neither is for the tenant (0131 shows active wildcards, 0100 the zone CA).
	h.exec(p6Cert("00000000-0000-7000-8000-00000000aa03", "wildcard", "uploaded", "retired", "NULL"))
	h.exec(p6Cert("00000000-0000-7000-8000-00000000aa04", "panel", "uploaded", "active", "NULL"))
	// The tenant holds no SELECT on id (only chain_pem and names), so the rows are counted by kind: the zone_ca row and the active wildcard
	// show (the Apple profile makes the hub's choice between them, P3 7.3), the retired wildcard and the panel row do not.
	got, code := h.texts("tenant", nil, `SELECT kind || ':' || state FROM ctrlz.certificates ORDER BY kind`)
	want(t, "the tenant reads certificates", code, "")
	if len(got) != 2 || got[0] != "wildcard:active" || got[1] != "zone_ca:active" {
		t.Errorf("the tenant sees %v, want the active wildcard and the zone_ca row alone", got)
	}
	want(t, "the tenant reads the chain and names", h.seq("tenant", nil, `SELECT chain_pem, names FROM ctrlz.certificates`), "")
	want(t, "the tenant reads the sealed key", h.seq("tenant", nil, `SELECT wrapped_key_ct FROM ctrlz.certificates`), "42501")
}

// TestP6CertificatesWriters: who may write which certificate row (3.2 item 5, 11.1).
func TestP6CertificatesWriters(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	// The worker inserts an active issued row of the three kinds, with a slot, and nothing else.
	want(t, "the worker issues a wildcard", h.seq("worker", nil, p6Cert(p6CertA, "wildcard", "issued", "active", "1")), "")
	want(t, "the worker issues a panel row", h.seq("worker", nil, p6Cert(p6CertA, "panel", "issued", "active", "1")), "")
	want(t, "the worker writes an uploaded row", h.seq("worker", nil, p6Cert(p6CertA, "wildcard", "uploaded", "active", "NULL")), "42501")
	want(t, "the worker writes a node_ca row", h.seq("worker", nil, p6Cert(p6CertA, "node_ca", "issued", "active", "NULL")), "42501")
	want(t, "the worker writes a zone_ca row", h.seq("worker", nil, p6Cert(p6CertA, "zone_ca", "issued", "active", "NULL")), "42501")
	want(t, "the worker writes a pending issued row", h.seq("worker", nil, p6Cert(p6CertA, "wildcard", "issued", "pending", "1")), "42501")
	// The admin uploads and never issues.
	want(t, "the admin inserts an issued row", h.seq("admin", nil, p6Cert(p6CertA, "wildcard", "issued", "active", "1")), "42501")
	// The slot says issued and the three kinds, both ways, and stays in 1 to 32.
	want(t, "an issued row of the three kinds with no slot", h.seq("", nil, p6Cert(p6CertA, "wildcard", "issued", "active", "NULL")), "23514")
	want(t, "an uploaded row with a slot", h.seq("", nil, p6Cert(p6CertA, "wildcard", "uploaded", "active", "1")), "23514")
	want(t, "slot 33", h.seq("worker", nil, p6Cert(p6CertA, "wildcard", "issued", "active", "33")), "23514")
	want(t, "slot 0", h.seq("worker", nil, p6Cert(p6CertA, "wildcard", "issued", "active", "0")), "23514")
	// 32 active rows of a kind at most: a second active row in a taken slot is refused, also by making a retired row active again.
	want(t, "two active rows in one slot", h.seq("worker", nil,
		p6Cert(p6CertA, "wildcard", "issued", "active", "1"), p6Cert(p6CertB, "wildcard", "issued", "active", "1")), "23505")
	want(t, "the same slot of another kind", h.seq("worker", nil,
		p6Cert(p6CertA, "wildcard", "issued", "active", "1"), p6Cert(p6CertB, "panel", "issued", "active", "1")), "")
	want(t, "a retired row in a taken slot", h.seq("worker", nil,
		p6Cert(p6CertA, "wildcard", "issued", "active", "1"), p6Cert(p6CertB, "wildcard", "issued", "retired", "1")), "42501")
	want(t, "a retired row made active in a taken slot", h.seq("", nil,
		p6Cert(p6CertA, "wildcard", "issued", "active", "1"), p6Cert(p6CertB, "wildcard", "issued", "retired", "1"),
		`UPDATE ctrlz.certificates SET state = 'active' WHERE id = '`+p6CertB+`'`), "23505")
	var rows []string
	for i := 1; i <= 33; i++ {
		rows = append(rows, p6Cert(fmt.Sprintf("00000000-0000-7000-8000-0000000bb%03d", i), "admin", "issued", "active", fmt.Sprint(i)))
	}
	want(t, "33 active rows of a kind (slot 33 is no slot)", h.seq("worker", nil, rows...), "23514")
	want(t, "32 active rows of a kind", h.seq("worker", nil, rows[:32]...), "")
	// Size limits: a chain of 64 KiB and one byte, a sealed key of 8 KiB and one byte, nine names, a name set of more than 2,048 bytes.
	base := p6Cert(p6CertA, "wildcard", "issued", "active", "1")
	want(t, "a chain of 65537 bytes", h.seq("worker", nil, strings.Replace(base, "'pem'", "repeat('a', 65537)", 1)), "23514")
	want(t, "a chain of 65536 bytes", h.seq("worker", nil, strings.Replace(base, "'pem'", "repeat('a', 65536)", 1)), "")
	want(t, "a sealed key of 8193 bytes", h.seq("worker", nil, strings.Replace(base, `'\x01'`, "decode(repeat('ab', 8193), 'hex')", 1)), "23514")
	want(t, "nine names", h.seq("worker", nil, strings.Replace(base, "'{a.example.test}'", "ARRAY['a','b','c','d','e','f','g','h','i']", 1)), "23514")
	want(t, "a name of 3000 bytes", h.seq("worker", nil, strings.Replace(base, "'{a.example.test}'", "ARRAY[repeat('a', 3000)]", 1)), "23514")

	// What the worker may read and move. Rows of its own kinds move; an uploaded row and a CA row do not (the policy hides them).
	h.exec(p6Cert(p6CertA, "wildcard", "issued", "active", "1"))
	h.exec(p6Cert(p6CertB, "wildcard", "uploaded", "active", "NULL"))
	h.exec(p6Cert(p6CertC, "node_ca", "issued", "active", "NULL"))
	want(t, "the worker reads the sealed key", h.seq("worker", nil, `SELECT wrapped_key_ct FROM ctrlz.certificates`), "42501")
	want(t, "the worker reads the slot", h.seq("worker", nil, `SELECT issue_slot, acme_ca, ari_start FROM ctrlz.certificates`), "")
	want(t, "the admin reads the slot", h.seq("admin", nil, `SELECT issue_slot FROM ctrlz.certificates`), "42501")
	want(t, "the admin reads the CA and the ARI start", h.seq("admin", nil, `SELECT acme_ca, ari_start FROM ctrlz.certificates`), "")
	n, code := h.affected("worker", nil, `UPDATE ctrlz.certificates SET state = 'retired', ari_start = now() WHERE id = $1`, p6CertA)
	if code != "" || n != 1 {
		t.Errorf("the worker moves its own issued row: %d rows, %q", n, code)
	}
	for _, id := range []string{p6CertB, p6CertC} {
		if n, code := h.affected("worker", nil, `UPDATE ctrlz.certificates SET state = 'retired' WHERE id = $1`, id); code != "" || n != 0 {
			t.Errorf("the worker moves row %s that is not an issued one: %d rows, %q", id, n, code)
		}
	}
	want(t, "the worker updates the chain", h.seq("worker", nil, `UPDATE ctrlz.certificates SET chain_pem = 'x' WHERE id = '`+p6CertA+`'`), "42501")
	want(t, "the worker deletes a row", h.seq("worker", nil, `DELETE FROM ctrlz.certificates WHERE id = '`+p6CertA+`'`), "42501")
	// The admin retires any row of the three kinds, an issued one too, and no CA row.
	for id, wantN := range map[string]int64{p6CertA: 1, p6CertB: 1, p6CertC: 0} {
		if n, code := h.affected("admin", nil, `UPDATE ctrlz.certificates SET state = 'retired' WHERE id = $1`, id); code != "" || n != wantN {
			t.Errorf("the admin retires %s: %d rows, %q, want %d", id, n, code, wantN)
		}
	}
	// The admin retires and nothing else (O2-r1-4): no row of any state goes back to active, and an active one goes nowhere but retired. A
	// revoked row put back in service would be a key somebody else holds, served to every node.
	h.exec(`UPDATE ctrlz.certificates SET state = 'revoked' WHERE id = $1`, p6CertA)
	h.exec(`UPDATE ctrlz.certificates SET state = 'retired' WHERE id = $1`, p6CertB)
	for _, id := range []string{p6CertA, p6CertB} {
		if n, code := h.affected("admin", nil, `UPDATE ctrlz.certificates SET state = 'active' WHERE id = $1`, id); code != "" || n != 0 {
			t.Errorf("the admin makes %s active again: %d rows, %q, want 0 rows", id, n, code)
		}
		if n, code := h.affected("admin", nil, `UPDATE ctrlz.certificates SET state = 'revoked' WHERE id = $1`, id); code != "" || n != 0 {
			t.Errorf("the admin revokes %s, which is not active: %d rows, %q, want 0 rows", id, n, code)
		}
	}
	h.exec(`UPDATE ctrlz.certificates SET state = 'active' WHERE id = $1`, p6CertB)
	want(t, "the admin moves an active row to pending", h.seq("admin", nil, `UPDATE ctrlz.certificates SET state = 'pending' WHERE id = '`+p6CertB+`'`), "42501")
	// A name that is NULL or empty is no name (O2-r1-6).
	want(t, "a NULL name on a certificate", h.seq("", nil, `UPDATE ctrlz.certificates SET names = ARRAY['a.test', NULL] WHERE id = '`+p6CertB+`'`), "23514")
	want(t, "an empty name on a certificate", h.seq("", nil, `UPDATE ctrlz.certificates SET names = ARRAY['a.test', ''] WHERE id = '`+p6CertB+`'`), "23514")
}

// TestP6Revocations: a request for an active row of the three kinds only, the outcome written by the worker alone, and the hub and
// domain-apply reading the key and nothing else (3.2 item 5, 11.1).
func TestP6Revocations(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	h.exec(p6Cert(p6CertA, "wildcard", "issued", "active", "1"))
	h.exec(p6Cert(p6CertB, "wildcard", "issued", "retired", "1"))
	h.exec(p6Cert(p6CertC, "node_ca", "issued", "active", "NULL"))
	ins := func(id, reason string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.certificate_revocations (certificate_id, reason, requested_by) VALUES ('%s', '%s', '%s')`, id, reason, p6Admin)
	}
	want(t, "the admin revokes an active row", h.seq("admin", nil, ins(p6CertA, "key_compromise")), "")
	want(t, "the admin revokes a retired row", h.seq("admin", nil, ins(p6CertB, "superseded")), "42501")
	want(t, "the admin revokes a CA row", h.seq("admin", nil, ins(p6CertC, "cessation")), "42501")
	want(t, "a reason outside the three", h.seq("", nil, ins(p6CertA, "because")), "23514")
	want(t, "a second request for one row", h.seq("admin", nil, ins(p6CertA, "superseded"), ins(p6CertA, "superseded")), "23505")
	want(t, "the worker inserts a request", h.seq("worker", nil, ins(p6CertA, "superseded")), "42501")
	h.exec(ins(p6CertA, "superseded"))
	n, code := h.affected("worker", nil, `UPDATE ctrlz.certificate_revocations SET done_at = now(), error_code = 'x', next_try_at = now() WHERE certificate_id = $1`, p6CertA)
	if code != "" || n != 1 {
		t.Errorf("the worker records the outcome: %d rows, %q", n, code)
	}
	want(t, "the worker changes the reason", h.seq("worker", nil, `UPDATE ctrlz.certificate_revocations SET reason = 'cessation'`), "42501")
	want(t, "the admin changes a request", h.seq("admin", nil, `UPDATE ctrlz.certificate_revocations SET done_at = now()`), "42501")
	for _, r := range []string{"hub", "domain_apply"} {
		want(t, r+" reads the key of the request", h.seq(r, nil, `SELECT certificate_id FROM ctrlz.certificate_revocations`), "")
		want(t, r+" reads the reason", h.seq(r, nil, `SELECT reason FROM ctrlz.certificate_revocations`), "42501")
	}
	// The request goes with its certificate.
	h.exec(`DELETE FROM ctrlz.certificates WHERE id = '` + p6CertA + `'`)
	if got := h.one(`SELECT count(*) FROM ctrlz.certificate_revocations`); got != 0 {
		t.Errorf("a request outlived its certificate: %d rows", got)
	}
}

// TestP6Challenges: the 43 character value, the rows of the worker, what the hub may move and what the admin does not see (5.3, 11.1).
func TestP6Challenges(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	const order = "00000000-0000-7000-8000-00000000cc01"
	val := strings.Repeat("A", 43)
	h.exec(`INSERT INTO ctrlz.acme_orders (id, kind, purpose, names) VALUES ($1, 'wildcard', 'issue', '{a.example.test}')`, order)
	ch := func(fqdn, value string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.acme_challenges (order_id, fqdn, value, expires_at) VALUES ('%s', '%s', '%s', now() + interval '30 minutes')`, order, fqdn, value)
	}
	const name = "_acme-challenge.a.example.test"
	want(t, "the worker writes a challenge", h.seq("worker", nil, ch(name, val)), "")
	want(t, "a value of 44 characters", h.seq("worker", nil, ch(name, val+"A")), "23514")
	want(t, "a value of 42 characters", h.seq("worker", nil, ch(name, val[:42])), "23514")
	want(t, "a value with a plus sign", h.seq("worker", nil, ch(name, val[:42]+"+")), "23514")
	want(t, "a name of 254 bytes", h.seq("worker", nil, ch(strings.Repeat("a", 254), val)), "23514")
	want(t, "the hub writes a challenge", h.seq("hub", nil, ch(name, val)), "42501")
	// 300,000 rows from the worker's own login: allowed (the hub reads the newest 16 only), and nothing else is hurt.
	want(t, "300000 challenges", h.seq("worker", nil, fmt.Sprintf(`INSERT INTO ctrlz.acme_challenges (order_id, fqdn, value, expires_at)
SELECT '%s', '_acme-challenge.n' || g || '.example.test', repeat('B', 43), now() + interval '30 minutes' FROM generate_series(1, 300000) g`, order)), "")
	h.exec(ch(name, val))
	newest := `(SELECT id FROM ctrlz.acme_challenges ORDER BY id DESC LIMIT 1)`
	want(t, "the hub moves needed and ready_at", h.seq("hub", nil, `UPDATE ctrlz.acme_challenges SET needed = ARRAY['`+nodeC1+`']::uuid[], ready_at = now() WHERE id = `+newest), "")
	want(t, "the hub changes the value", h.seq("hub", nil, `UPDATE ctrlz.acme_challenges SET value = repeat('C', 43) WHERE id = `+newest), "42501")
	want(t, "17 nodes needed", h.seq("hub", nil, `UPDATE ctrlz.acme_challenges SET needed = ARRAY(SELECT gen_random_uuid() FROM generate_series(1, 17)) WHERE id = `+newest), "23514")
	want(t, "the admin reads the value", h.seq("admin", nil, `SELECT value FROM ctrlz.acme_challenges`), "42501")
	want(t, "the admin reads the shape", h.seq("admin", nil, `SELECT id, order_id, fqdn, needed, ready_at FROM ctrlz.acme_challenges LIMIT 1`), "")
	want(t, "the hub reads the orders", h.seq("hub", nil, `SELECT 1 FROM ctrlz.acme_orders`), "42501")
	want(t, "the hub reads the accounts", h.seq("hub", nil, `SELECT 1 FROM ctrlz.acme_accounts`), "42501")
	// Acks: the hub writes, one per node and challenge.
	ack := fmt.Sprintf(`INSERT INTO ctrlz.acme_challenge_acks (challenge_id, node_id) VALUES ((SELECT id FROM ctrlz.acme_challenges WHERE fqdn = '%s' LIMIT 1), '%s')`, name, nodeC1)
	want(t, "the hub acks", h.seq("hub", nil, ack), "")
	want(t, "the same ack twice", h.seq("hub", nil, ack, ack), "23505")
	want(t, "the worker acks", h.seq("worker", nil, ack), "42501")
	want(t, "the hub marks an ack seen", h.seq("hub", nil, ack, `UPDATE ctrlz.acme_challenge_acks SET seen_at = now()`), "")
	want(t, "the hub moves the node of an ack", h.seq("hub", nil, ack, `UPDATE ctrlz.acme_challenge_acks SET node_id = '`+nodeC2+`'`), "42501")
	want(t, "the worker reads the acks", h.seq("worker", nil, `SELECT * FROM ctrlz.acme_challenge_acks`), "")
	// The order takes its challenges and their acks with it.
	h.exec(ack)
	h.exec(`DELETE FROM ctrlz.acme_orders WHERE id = $1`, order)
	if h.one(`SELECT count(*) FROM ctrlz.acme_challenges`) != 0 || h.one(`SELECT count(*) FROM ctrlz.acme_challenge_acks`) != 0 {
		t.Errorf("a challenge or an ack outlived its order")
	}
}

// TestP6Orders: the open-order index, the rows the worker may delete, and what the admin may write (3.2 item 2).
func TestP6Orders(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	ord := func(purpose, state string) string {
		finished := "NULL"
		if state == "done" || state == "failed" {
			finished = "now()"
		}
		return fmt.Sprintf(`INSERT INTO ctrlz.acme_orders (kind, purpose, names, state, finished_at) VALUES ('wildcard', '%s', '{a.example.test,*.a.example.test}', '%s', %s)`, purpose, state, finished)
	}
	want(t, "two open real orders of one name set", h.seq("worker", nil, ord("issue", "queued"), ord("renew", "presenting")), "23505")
	want(t, "a real order and a test of one name set", h.seq("worker", nil, ord("issue", "queued"), ord("test", "queued")), "")
	want(t, "two open tests of one name set", h.seq("worker", nil, ord("test", "queued"), ord("test", "waiting_node")), "23505")
	want(t, "an order beside a finished one", h.seq("worker", nil, ord("issue", "done"), ord("issue", "failed"), ord("issue", "queued")), "")
	const pre = `INSERT INTO ctrlz.acme_orders (kind, purpose, names`
	want(t, "nine names", h.seq("worker", nil, pre+`) VALUES ('wildcard', 'issue', ARRAY['a','b','c','d','e','f','g','h','i'])`), "23514")
	want(t, "no names", h.seq("worker", nil, pre+`) VALUES ('wildcard', 'issue', '{}')`), "23514")
	want(t, "upper case names", h.seq("worker", nil, pre+`) VALUES ('wildcard', 'issue', '{A.example.test}')`), "23514")
	want(t, "a detail of 301 bytes", h.seq("worker", nil, pre+`, error_detail) VALUES ('wildcard', 'issue', '{a.test}', repeat('a', 301))`), "23514")
	want(t, "a detail of 300 bytes", h.seq("worker", nil, pre+`, error_detail) VALUES ('wildcard', 'issue', '{a.test}', repeat('a', 300))`), "")
	want(t, "a detail with a line feed", h.seq("worker", nil, pre+`, error_detail) VALUES ('wildcard', 'issue', '{a.test}', E'a\nb')`), "23514")
	want(t, "17 missing nodes", h.seq("worker", nil, pre+`, missing_nodes) VALUES ('wildcard', 'issue', '{a.test}', ARRAY(SELECT gen_random_uuid() FROM generate_series(1, 17)))`), "23514")
	want(t, "a NULL name", h.seq("worker", nil, pre+`) VALUES ('wildcard', 'issue', ARRAY['a.test', NULL])`), "23514")
	want(t, "an empty name", h.seq("worker", nil, pre+`) VALUES ('wildcard', 'issue', ARRAY['a.test', ''])`), "23514")
	want(t, "a NULL missing node", h.seq("worker", nil, pre+`, missing_nodes) VALUES ('wildcard', 'issue', '{a.test}', ARRAY[NULL]::uuid[])`), "23514")
	// A finished order carries its time, and the time is not before the row's own.
	want(t, "a done order with no finish time", h.seq("worker", nil, pre+`, state) VALUES ('wildcard', 'issue', '{a.test}', 'done')`), "23514")
	want(t, "a failed order with no finish time", h.seq("worker", nil, pre+`, state) VALUES ('wildcard', 'issue', '{a.test}', 'failed')`), "23514")
	want(t, "a finish time before the creation", h.seq("worker", nil, pre+`, state, finished_at) VALUES ('wildcard', 'issue', '{a.test}', 'done', now() - interval '1 day')`), "23514")
	// The admin asks and reads; it sets no state and no error.
	adm := pre + `, requested_by) VALUES ('panel', 'issue', '{panel.example.test}', '` + p6Admin + `')`
	want(t, "the admin queues an order", h.seq("admin", nil, adm), "")
	want(t, "the admin sets a state", h.seq("admin", nil, pre+`, state) VALUES ('panel', 'issue', '{p.test}', 'done')`), "42501")
	want(t, "the admin updates an order", h.seq("admin", nil, adm, `UPDATE ctrlz.acme_orders SET state = 'failed'`), "42501")
	want(t, "the admin deletes an order", h.seq("admin", nil, adm, `DELETE FROM ctrlz.acme_orders`), "42501")
	want(t, "the admin reads orders", h.seq("admin", nil, `SELECT * FROM ctrlz.acme_orders`), "")
	// The worker deletes an order that finished more than 180 days ago, and no other.
	h.exec(`INSERT INTO ctrlz.acme_orders (id, kind, purpose, names, state, created_at, finished_at) VALUES
('00000000-0000-7000-8000-00000000dd01', 'wildcard', 'issue', '{o1.test}', 'done', now() - interval '190 days', now() - interval '181 days'),
('00000000-0000-7000-8000-00000000dd02', 'wildcard', 'issue', '{o2.test}', 'done', now() - interval '190 days', now() - interval '179 days'),
('00000000-0000-7000-8000-00000000dd03', 'wildcard', 'issue', '{o3.test}', 'queued', now() - interval '190 days', NULL),
('00000000-0000-7000-8000-00000000dd04', 'wildcard', 'issue', '{o4.test}', 'failed', now() - interval '450 days', now() - interval '400 days')`)
	// The worker cannot age a row: not the creation time, not a finish time before it, not the kind or the names; and it cannot make a young
	// finished row deletable (O2-r1-7).
	want(t, "the worker moves created_at", h.seq("worker", nil, `UPDATE ctrlz.acme_orders SET created_at = now() - interval '1000 days' WHERE id = '00000000-0000-7000-8000-00000000dd02'`), "42501")
	want(t, "the worker changes the names", h.seq("worker", nil, `UPDATE ctrlz.acme_orders SET names = '{x.test}' WHERE id = '00000000-0000-7000-8000-00000000dd02'`), "42501")
	want(t, "the worker moves its own columns", h.seq("worker", nil, `UPDATE ctrlz.acme_orders SET state = 'failed', error_code = 'x', finished_at = now() WHERE id = '00000000-0000-7000-8000-00000000dd03'`), "")
	want(t, "the worker back-dates a finish", h.seq("worker", nil, `UPDATE ctrlz.acme_orders SET state = 'done', finished_at = now() - interval '200 days' WHERE id = '00000000-0000-7000-8000-00000000dd03'`), "23514")

	for id, wantN := range map[string]int64{"00000000-0000-7000-8000-00000000dd01": 1, "00000000-0000-7000-8000-00000000dd02": 0,
		"00000000-0000-7000-8000-00000000dd03": 0, "00000000-0000-7000-8000-00000000dd04": 1} {
		if n, code := h.affected("worker", nil, `DELETE FROM ctrlz.acme_orders WHERE id = $1`, id); code != "" || n != wantN {
			t.Errorf("the worker deletes order %s: %d rows, %q, want %d", id, n, code, wantN)
		}
	}
}

// TestP6Accounts: the three seeded rows, the key that only the worker reads, and the columns each side writes (5.2).
func TestP6Accounts(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	if got := h.one(`SELECT count(*) FROM ctrlz.acme_accounts WHERE state = 'new' AND key_ct IS NULL`); got != 3 {
		t.Fatalf("the accounts are %d new rows, want 3", got)
	}
	if got := h.oneText(`SELECT enabled::text || ',' || ca || ',' || auto_panel::text || ',' || auto_admin::text FROM ctrlz.acme_settings`); got != "false,letsencrypt,false,false" {
		t.Errorf("the settings row is %q, want the gate closed with Let's Encrypt and both switches off", got)
	}
	want(t, "the admin reads the sealed columns", h.seq("admin", nil, `SELECT key_ct FROM ctrlz.acme_accounts`), "42501")
	want(t, "the admin reads the EAB secret", h.seq("admin", nil, `SELECT eab_hmac_ct FROM ctrlz.acme_accounts`), "42501")
	want(t, "the admin reads the rest", h.seq("admin", nil, `SELECT ca, kid_url, eab_kid, terms_url, accepted_terms_url, accepted_by, accepted_at, state, deactivate_requested_at, error_code FROM ctrlz.acme_accounts`), "")
	want(t, "the worker reads the key", h.seq("worker", nil, `SELECT key_ct, eab_hmac_ct FROM ctrlz.acme_accounts`), "")
	want(t, "the admin writes the EAB value", h.seq("admin", nil, `UPDATE ctrlz.acme_accounts SET eab_kid = 'k', eab_hmac_ct = '\x01' WHERE ca = 'zerossl'`), "")
	want(t, "the admin accepts the terms", h.seq("admin", nil, `UPDATE ctrlz.acme_accounts SET accepted_terms_url = 'https://x', accepted_by = '`+p6Admin+`', accepted_at = now() WHERE ca = 'letsencrypt'`), "")
	want(t, "the admin asks for the deactivation", h.seq("admin", nil, `UPDATE ctrlz.acme_accounts SET deactivate_requested_at = now() WHERE ca = 'letsencrypt'`), "")
	want(t, "the admin sets the state", h.seq("admin", nil, `UPDATE ctrlz.acme_accounts SET state = 'ready' WHERE ca = 'letsencrypt'`), "42501")
	want(t, "the admin sets the key", h.seq("admin", nil, `UPDATE ctrlz.acme_accounts SET key_ct = '\x01' WHERE ca = 'letsencrypt'`), "42501")
	want(t, "the worker writes the account", h.seq("worker", nil, `UPDATE ctrlz.acme_accounts SET key_ct = '\x01', kid_url = 'https://k', terms_url = 'https://t', accepted_terms_url = 'https://t', state = 'ready', deactivate_requested_at = NULL, error_code = NULL WHERE ca = 'letsencrypt'`), "")
	want(t, "the worker writes the EAB value", h.seq("worker", nil, `UPDATE ctrlz.acme_accounts SET eab_kid = 'k' WHERE ca = 'zerossl'`), "42501")
	want(t, "a fourth account", h.seq("", nil, `INSERT INTO ctrlz.acme_accounts (ca) VALUES ('other')`), "23514")
	want(t, "an unknown state", h.seq("", nil, `UPDATE ctrlz.acme_accounts SET state = 'open'`), "23514")
	want(t, "a URL of 501 characters", h.seq("worker", nil, `UPDATE ctrlz.acme_accounts SET kid_url = repeat('a', 501)`), "23514")
	// The settings: the admin moves the gate, the worker only what it saw in DNS, and a second row cannot exist.
	want(t, "the admin opens the gate", h.seq("admin", nil, `UPDATE ctrlz.acme_settings SET enabled = true, ca = 'zerossl', auto_panel = true, auto_admin = true`), "")
	want(t, "the admin sets a CAA time", h.seq("admin", nil, `UPDATE ctrlz.acme_settings SET caa_panel_seen_at = now()`), "42501")
	want(t, "the worker sets the CAA times", h.seq("worker", nil, `UPDATE ctrlz.acme_settings SET caa_panel_seen_at = now(), caa_admin_seen_at = now(), caa_panel_seen_for = 'x', caa_admin_seen_for = 'x', cname_panel_seen_for = 'x', cname_admin_seen_for = 'x'`), "")
	want(t, "the admin sets what a CAA time is for", h.seq("admin", nil, `UPDATE ctrlz.acme_settings SET caa_panel_seen_for = 'x'`), "42501")
	want(t, "the worker opens the gate", h.seq("worker", nil, `UPDATE ctrlz.acme_settings SET enabled = true`), "42501")
	want(t, "staging as the chosen CA", h.seq("", nil, `UPDATE ctrlz.acme_settings SET ca = 'letsencrypt_staging'`), "23514")
	want(t, "a second settings row", h.seq("", nil, `INSERT INTO ctrlz.acme_settings (singleton) VALUES (false)`), "23514")
	want(t, "the hub reads the settings", h.seq("hub", nil, `SELECT 1 FROM ctrlz.acme_settings`), "42501")
}

// TestP6BundleTables: the kinds, the one active and one previous version, the writers and the shape of a request (3.2 item 3, 6.2).
func TestP6BundleTables(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := func(kind string, version int, state string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.bundles (kind, version, sha256, store_ref, state, origin, signer, manifest_sha256, size_bytes)
VALUES ('%s', %d, decode(repeat('ab', 32), 'hex'), 'geoip/1', '%s', 'upload', 'panel', decode(repeat('cd', 32), 'hex'), 10)`, kind, version, state)
	}
	want(t, "the worker writes a bundle", h.seq("worker", nil, b("geoip", 1, "staged")), "")
	want(t, "the admin writes a bundle", h.seq("admin", nil, b("geoip", 1, "staged")), "42501")
	want(t, "the admin updates a bundle", h.seq("admin", nil, `UPDATE ctrlz.bundles SET state = 'active'`), "42501")
	want(t, "the admin reads", h.seq("admin", nil, `SELECT * FROM ctrlz.bundles`), "")
	want(t, "the hub reads", h.seq("hub", nil, `SELECT * FROM ctrlz.bundles`), "")
	want(t, "a kind in capitals", h.seq("worker", nil, b("GeoIP", 1, "staged")), "23514")
	want(t, "the kind of a class", h.seq("worker", nil, b("os", 1, "staged")), "23514")
	want(t, "version 0", h.seq("worker", nil, b("geoip", 0, "staged")), "23514")
	want(t, "the same version twice", h.seq("worker", nil, b("geoip", 1, "staged"), b("geoip", 1, "failed")), "23505")
	want(t, "two active versions", h.seq("worker", nil, b("geoip", 1, "active"), b("geoip", 2, "active")), "23505")
	want(t, "two previous versions", h.seq("worker", nil, b("geoip", 1, "previous"), b("geoip", 2, "previous")), "23505")
	want(t, "one active and one previous", h.seq("worker", nil, b("geoip", 1, "previous"), b("geoip", 2, "active"), b("geoip", 3, "staged"), b("dnsroot", 1, "active")), "")
	want(t, "the worker deletes a version", h.seq("worker", nil, b("geoip", 1, "staged"), `DELETE FROM ctrlz.bundles WHERE kind = 'geoip'`), "")

	// The requests: a fetch names a class, the other two a kind and a version.
	req := func(action, class, kind, version string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.bundle_requests (action, class, kind, version, created_by) VALUES ('%s', %s, %s, %s, '%s')`, action, class, kind, version, p6Admin)
	}
	want(t, "an activation", h.seq("admin", nil, req("activate", "NULL", "'geoip'", "3")), "")
	want(t, "a rollback", h.seq("admin", nil, req("rollback", "NULL", "'geoip'", "2")), "")
	want(t, "a fetch", h.seq("admin", nil, req("fetch", "'os'", "NULL", "NULL")), "")
	want(t, "an activation with a class", h.seq("admin", nil, req("activate", "'geoip'", "'geoip'", "3")), "23514")
	want(t, "an activation with no version", h.seq("admin", nil, req("activate", "NULL", "'geoip'", "NULL")), "23514")
	want(t, "a fetch with a kind", h.seq("admin", nil, req("fetch", "'os'", "'geoip'", "NULL")), "23514")
	want(t, "a fetch of no class", h.seq("admin", nil, req("fetch", "NULL", "NULL", "NULL")), "23514")
	want(t, "a fetch of a class that is none", h.seq("admin", nil, req("fetch", "'os_debs'", "NULL", "NULL")), "23514")
	want(t, "the worker asks", h.seq("worker", nil, req("fetch", "'os'", "NULL", "NULL")), "42501")
	h.exec(req("fetch", "'os'", "NULL", "NULL"))
	h.exec(`INSERT INTO ctrlz.bundle_requests (id, action, class, created_at) VALUES ('00000000-0000-7000-8000-00000000ee01', 'fetch', 'os', now() - interval '31 days')`)
	if n, code := h.affected("worker", nil, `DELETE FROM ctrlz.bundle_requests WHERE created_at > now() - interval '1 day'`); code != "" || n != 0 {
		t.Errorf("the worker deletes a request of today: %d rows, %q", n, code)
	}
	if n, code := h.affected("worker", nil, `DELETE FROM ctrlz.bundle_requests WHERE id = '00000000-0000-7000-8000-00000000ee01'`); code != "" || n != 1 {
		t.Errorf("the worker deletes a request of 31 days: %d rows, %q", n, code)
	}
	want(t, "the worker answers a request", h.seq("worker", nil, `UPDATE ctrlz.bundle_requests SET done_at = now(), result_code = 'ok'`), "")
	want(t, "the worker changes a request", h.seq("worker", nil, `UPDATE ctrlz.bundle_requests SET action = 'fetch'`), "42501")

	// What a node may fetch: the admin names it, the hub and the worker read it.
	want(t, "the admin names a version for a node", h.seq("admin", nil, `INSERT INTO ctrlz.node_bundle_wants (node_id, kind, version, created_by) VALUES ('`+nodeC1+`', 'geoip', 4, '`+p6Admin+`')`), "")
	want(t, "two versions of a kind for a node", h.seq("admin", nil, `INSERT INTO ctrlz.node_bundle_wants (node_id, kind, version) VALUES ('`+nodeC1+`', 'geoip', 4), ('`+nodeC1+`', 'geoip', 5)`), "23505")
	want(t, "the hub names a version", h.seq("hub", nil, `INSERT INTO ctrlz.node_bundle_wants (node_id, kind, version) VALUES ('`+nodeC1+`', 'geoip', 4)`), "42501")
	for _, r := range []string{"hub", "worker"} {
		want(t, r+" reads the wants", h.seq(r, nil, `SELECT * FROM ctrlz.node_bundle_wants`), "")
	}
	// A want goes with its node. A node of its own: the seeded two are the global pair, and a pair holds its nodes.
	n3 := h.addNode(3, "active", "192.0.2.3")
	h.exec(`INSERT INTO ctrlz.node_bundle_wants (node_id, kind, version) VALUES ('` + n3 + `', 'node', 7)`)
	h.exec(`DELETE FROM ctrlz.nodes WHERE id = '` + n3 + `'`)
	if h.one(`SELECT count(*) FROM ctrlz.node_bundle_wants`) != 0 {
		t.Errorf("a want outlived its node")
	}
}

// TestP6UploadsAndStatus: one open upload per admin, the limits, the worker's day, and the ten classes of update_status (3.2 items 3 and 4).
func TestP6UploadsAndStatus(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	up := func(size string) string {
		return fmt.Sprintf(`INSERT INTO ctrlz.bundle_uploads (admin_id, size_bytes) VALUES ('%s', %s)`, p6Admin, size)
	}
	want(t, "an upload", h.seq("admin", nil, up("1048576")), "")
	// What is fixed at insert stays fixed: the worker's one-day delete trusts created_at, and size and digest are what the worker checks (O2-r1-8).
	want(t, "an upload with a creation time of its own", h.seq("admin", nil, fmt.Sprintf(`INSERT INTO ctrlz.bundle_uploads (admin_id, size_bytes, created_at) VALUES ('%s', 1, now() + interval '1 year')`, p6Admin)), "42501")
	want(t, "the admin moves created_at", h.seq("admin", nil, up("1"), `UPDATE ctrlz.bundle_uploads SET created_at = now() + interval '1 year'`), "42501")
	want(t, "the admin changes the size", h.seq("admin", nil, up("1"), `UPDATE ctrlz.bundle_uploads SET size_bytes = 2`), "42501")
	want(t, "the admin counts a chunk", h.seq("admin", nil, up("1"), `UPDATE ctrlz.bundle_uploads SET next_chunk = next_chunk + 1`), "")
	want(t, "a second open upload of one admin", h.seq("admin", nil, up("1"), up("2")), "23505")
	// The admin counts a chunk and closes its own open upload, and does nothing else to the state (O2-r2-3, 0118): the worker alone takes, fails
	// or reopens one, and the code of a failure is the worker's to write.
	want(t, "the admin closes its upload", h.seq("admin", nil, up("1"), `UPDATE ctrlz.bundle_uploads SET state = 'received'`), "")
	want(t, "the admin fails its upload", h.seq("admin", nil, up("1"), `UPDATE ctrlz.bundle_uploads SET state = 'failed'`), "42501")
	want(t, "the admin takes its upload", h.seq("admin", nil, up("1"), `UPDATE ctrlz.bundle_uploads SET state = 'taken'`), "42501")
	want(t, "the admin writes a code", h.seq("admin", nil, up("1"), `UPDATE ctrlz.bundle_uploads SET error_code = 'forged'`), "42501")
	want(t, "the admin starts an upload that is not open", h.seq("admin", nil, fmt.Sprintf(`INSERT INTO ctrlz.bundle_uploads (admin_id, size_bytes, state) VALUES ('%s', 1, 'received')`, p6Admin)), "42501")
	// An upload that is no longer open is out of the admin's reach: no reopening, no more chunks, no change once the worker may have it.
	h.exec(up("1"))
	h.exec(`UPDATE ctrlz.bundle_uploads SET state = 'received'`)
	for _, set := range []string{"state = 'open'", "state = 'failed'", "next_chunk = next_chunk + 1"} {
		if n, code := h.affected("admin", nil, `UPDATE ctrlz.bundle_uploads SET `+set); code != "" || n != 0 {
			t.Errorf("the admin sets %s on a received upload: %d rows, %q, want none", set, n, code)
		}
	}
	// The next upload starts after the first was taken (by the worker, so the row is moved here as the superuser).
	h.exec(`UPDATE ctrlz.bundle_uploads SET state = 'taken'`)
	want(t, "an upload after the first was taken", h.seq("admin", nil, up("2")), "")
	h.exec("DELETE FROM ctrlz.bundle_uploads")
	want(t, "an upload of 256 MiB", h.seq("admin", nil, up("268435456")), "")
	want(t, "an upload of 256 MiB and a byte", h.seq("admin", nil, up("268435457")), "23514")
	want(t, "an empty upload", h.seq("admin", nil, up("0")), "23514")
	want(t, "the worker starts an upload", h.seq("worker", nil, up("1")), "42501")
	h.exec(up("5"))
	want(t, "the worker takes an upload", h.seq("worker", nil, `UPDATE ctrlz.bundle_uploads SET state = 'received', error_code = NULL`), "")
	want(t, "the worker changes its size", h.seq("worker", nil, `UPDATE ctrlz.bundle_uploads SET size_bytes = 1`), "42501")
	if n, code := h.affected("worker", nil, `DELETE FROM ctrlz.bundle_uploads WHERE created_at > now() - interval '1 hour'`); code != "" || n != 0 {
		t.Errorf("the worker deletes an upload of this hour: %d rows, %q", n, code)
	}
	h.exec(`UPDATE ctrlz.bundle_uploads SET created_at = now() - interval '25 hours'`)
	if n, code := h.affected("worker", nil, `DELETE FROM ctrlz.bundle_uploads WHERE created_at < now() - interval '1 day'`); code != "" || n != 1 {
		t.Errorf("the worker deletes an upload of 25 hours: %d rows, %q", n, code)
	}
	// h.affected rolls its statement back, so the 25-hour row is still there: clear it, or the next open upload meets bundle_uploads_one_open_uq.
	h.exec("DELETE FROM ctrlz.bundle_uploads")
	// An admin that goes takes its uploads with it.
	h.exec(up("5"))
	h.exec(`DELETE FROM ctrlz.admin_users WHERE id = '` + p6Admin + `'`)
	if h.one(`SELECT count(*) FROM ctrlz.bundle_uploads`) != 0 {
		t.Errorf("an upload outlived its admin")
	}

	// update_status: the ten classes are seeded, the worker moves them, the admin switches one, the compiler reads nothing.
	if got := h.one(`SELECT count(*) FROM ctrlz.update_status WHERE state = 'never' AND enabled AND NOT online AND failures = 0`); got != 10 {
		t.Errorf("update_status has %d seeded classes, want 10", got)
	}
	want(t, "a class that is none", h.seq("", nil, `INSERT INTO ctrlz.update_status (class) VALUES ('mirror')`), "23514")
	want(t, "the worker moves a class", h.seq("worker", nil, `UPDATE ctrlz.update_status SET state = 'failing', online = true, failures = 2, last_try_at = now(), next_try_at = now(), active_version = 3, last_error = 'unreachable' WHERE class = 'geoip'`), "")
	want(t, "the worker adds a class", h.seq("worker", nil, `INSERT INTO ctrlz.update_status (class) VALUES ('mirror')`), "42501")
	want(t, "a state that is none", h.seq("worker", nil, `UPDATE ctrlz.update_status SET state = 'broken'`), "23514")
	want(t, "negative failures", h.seq("worker", nil, `UPDATE ctrlz.update_status SET failures = -1`), "23514")
	want(t, "the admin switches a class", h.seq("admin", nil, `UPDATE ctrlz.update_status SET enabled = false WHERE class = 'geoip'`), "")
	want(t, "the admin changes the state", h.seq("admin", nil, `UPDATE ctrlz.update_status SET state = 'ok'`), "42501")
	want(t, "the admin reads the classes", h.seq("admin", nil, `SELECT * FROM ctrlz.update_status`), "")
	want(t, "the hub reads the classes", h.seq("hub", nil, `SELECT * FROM ctrlz.update_status`), "")
	want(t, "the compiler reads the classes", h.seq("compiler", nil, `SELECT * FROM ctrlz.update_status`), "42501")
	if got := h.one(`SELECT count(*) FROM pg_attribute WHERE attrelid = 'ctrlz.update_status'::regclass AND attname = 'age' AND NOT attisdropped`); got != 0 {
		t.Errorf("update_status still has the column age")
	}
}

// TestP6WorkerAlertClose: ctrlz_fn.worker_alert_close (0117), EXECUTE for the worker alone, the fourteen kinds of 6.6 and no other, and
// the four node kinds that node_alert_close gained.
func TestP6WorkerAlertClose(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	alert := func(kind, key string) {
		h.exec(`INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('warning', $1, jsonb_build_object('key', $2::text))`, kind, key)
	}
	call := func(role, fn, kind, key string) string {
		got, code := h.texts(role, nil, fmt.Sprintf(`SELECT ctrlz_fn.%s('%s', '%s')::text`, fn, kind, key))
		if code != "" {
			return code
		}
		return got[0]
	}
	kinds := []string{"update_failed", "update_stale", "update_available", "trust_expiring", "trust_critical", "cert_renew_failed",
		"cert_expiring", "cert_critical", "cert_revoke_pending", "cert_apply_late", "caa_missing", "acme_waiting_node", "acme_terms_changed", "host_firewall"}
	for _, k := range kinds {
		alert(k, "panel")
	}
	alert("cert_row_refused", "panel") // the hub's: only an admin's ack ends it
	alert("node_stream_lost", "panel") // the hub's other function
	alert("something_else", "panel")
	for _, k := range kinds {
		if got := call("worker", "worker_alert_close", k, "admin"); got != "0" {
			t.Errorf("the worker closes %s rows of %s for a key with none, want 0", got, k)
		}
		if got := call("worker", "worker_alert_close", k, "panel"); got != "1" {
			t.Errorf("the worker closes %s rows of %s, want 1", got, k)
		}
	}
	for _, k := range []string{"cert_row_refused", "node_stream_lost", "something_else"} {
		if got := call("worker", "worker_alert_close", k, "panel"); got != "0" {
			t.Errorf("the worker closes %s rows of %s, which is not one of its kinds, want 0", got, k)
		}
	}
	for _, r := range []string{"admin", "hub", "compiler", "tenant", "keytool", "domain_apply"} {
		if got := call(r, "worker_alert_close", "update_failed", "panel"); got != "42501" {
			t.Errorf("%s calls worker_alert_close: %q, want 42501", r, got)
		}
	}
	want(t, "the worker updates an alert", h.seq("worker", nil, `UPDATE ctrlz.alerts SET resolved_at = now()`), "42501")
	want(t, "the worker reads the alerts", h.seq("worker", nil, `SELECT id FROM ctrlz.alerts`), "42501")

	// node_alert_close: the eight kinds of P4b and the four of 6.6.
	nodeKinds := []string{"nft_failed", "xray_down", "block_key_missing", "grants_full", "xray_stuck", "location_down", "xray_upgrade_blocked", "proxy_unreachable",
		"root_refused", "root_zone_refused", "root_stale_isolated", "host_filter"}
	for _, k := range nodeKinds {
		alert(k, nodeC1)
	}
	alert("update_failed", nodeC1) // a worker kind is not the hub's
	for _, k := range nodeKinds {
		if got := call("hub", "node_alert_close", k, nodeC1); got != "1" {
			t.Errorf("the hub closes %s rows of %s, want 1", got, k)
		}
	}
	if got := call("hub", "node_alert_close", "update_failed", nodeC1); got != "0" {
		t.Errorf("the hub closes %s rows of a worker kind, want 0", got)
	}
	var acl string
	if err := h.super.QueryRow(h.ctx, `SELECT coalesce(string_agg(DISTINCT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END, ','), '')
		FROM pg_proc p, aclexplode(p.proacl) a WHERE p.proname = 'worker_alert_close' AND a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner`).Scan(&acl); err != nil {
		t.Fatal(err)
	}
	if acl != "ctrlz_worker" {
		t.Errorf("EXECUTE is held by %q, want the worker alone", acl)
	}
}
