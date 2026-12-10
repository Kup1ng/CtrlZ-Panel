package catalogtest_test

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The claim guard of migration 0130 (docs/specs/p3-endpoints.md 4.6 "Node and panel addresses"): the lock function that only the admin role may call,
// the trigger that the admin role runs as itself and that must therefore see the claims of every tenant, and the press and the admin range
// that read the nodes. The routes and the press path are tested in internal/adminapi and internal/endpoints; this is the database alone.

func TestP3ClaimGuard(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))

	// node_address_lock: pg_advisory_xact_lock is the admin's only through this function, as for the other two node locks.
	want(t, "admin takes the claim guard", h.seq("admin", nil, `SELECT ctrlz_fn.node_address_lock('198.51.100.200'::inet)`), "")
	for _, r := range []string{"hub", "tenant", "compiler", "worker", "keytool", "domain_apply"} {
		want(t, r+" takes the claim guard", h.seq(r, nil, `SELECT ctrlz_fn.node_address_lock('198.51.100.200'::inet)`), "42501")
	}

	// Two tenants hold claims: a /32 of A, and a range of B.
	h.exec(`INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source)
VALUES ($1, $2, '198.51.100.77/32', 'active', 'link', now(), 'link'), ($3, $4, '198.51.101.0/24', 'active', 'admin', now(), 'admin')`,
		h.A.Tenant, h.A.Endpoint, h.B.Tenant, h.B.Endpoint)

	// The admin role runs the trigger as itself, so a read of the claims that its policy hides would let every edit through: each of the two
	// tenants' claims must be seen, by update and by insert, for the dns column and the free column.
	for _, addr := range []string{"198.51.100.77", "198.51.101.5"} {
		want(t, "admin moves a node's dns address onto "+addr,
			h.seq("admin", nil, `UPDATE ctrlz.nodes SET dns_advertised_ip = '`+addr+`' WHERE id = '`+nodeC1+`'`), "23514")
		want(t, "admin gives a node the free pair at "+addr,
			h.seq("admin", nil, `UPDATE ctrlz.nodes SET free_bind_ip = '10.0.0.5', free_advertised_ip = '`+addr+`' WHERE id = '`+nodeC1+`'`), "23514")
		want(t, "admin inserts a node at "+addr,
			h.seq("admin", nil, `INSERT INTO ctrlz.nodes (slot, name, dns_advertised_ip) VALUES (9, 'claimed', '`+addr+`')`), "23514")
	}
	// Next to a claim, with a released claim, and for an IPv6 address no claim can hold, the same statements pass; so does an update of
	// another column, whatever the node's address.
	want(t, "an address beside a claim", h.seq("admin", nil, `UPDATE ctrlz.nodes SET dns_advertised_ip = '198.51.100.78' WHERE id = '`+nodeC1+`'`), "")
	want(t, "a free pair beside a claim", h.seq("admin", nil, `UPDATE ctrlz.nodes SET free_bind_ip = '10.0.0.5', free_advertised_ip = '198.51.100.78' WHERE id = '`+nodeC1+`'`), "")
	want(t, "the address after the range", h.seq("admin", nil, `UPDATE ctrlz.nodes SET dns_advertised_ip = '198.51.102.0' WHERE id = '`+nodeC1+`'`), "")
	want(t, "an IPv6 address", h.seq("admin", nil, `UPDATE ctrlz.nodes SET dns_advertised_ip = '2001:db8:1::53' WHERE id = '`+nodeC1+`'`), "")
	want(t, "a rename", h.seq("admin", nil, `UPDATE ctrlz.nodes SET name = 'renamed' WHERE id = '`+nodeC1+`'`), "")
	want(t, "a released claim", h.seq("admin", nil,
		`UPDATE ctrlz.ip_claims SET state = 'released' WHERE tenant_id = '`+h.A.Tenant.String()+`' AND cidr = '198.51.100.77/32'::cidr`,
		`UPDATE ctrlz.nodes SET dns_advertised_ip = '198.51.100.77' WHERE id = '`+nodeC1+`'`), "")

	h.exec(`UPDATE ctrlz.endpoints SET legacy_dns = true WHERE id IN ($1, $2)`, h.A.Endpoint, h.B.Endpoint)
	// The press: the node's address is refused before anything is read or written, for either tenant, and the outcome names nobody.
	h.exec(`UPDATE ctrlz.nodes SET free_bind_ip = '10.0.0.5', free_advertised_ip = '198.51.103.9' WHERE id = $1`, nodeC2)
	for _, c := range []struct {
		addr, outcome string
	}{{"192.0.2.1", "node_address"}, {"198.51.103.9", "node_address"}, {"198.51.103.10", "active"}} {
		for _, a := range []struct{ name, endpoint string }{{"A", h.A.Endpoint.String()}, {"B", h.B.Endpoint.String()}} {
			tenant := h.A.Tenant.String()
			if a.name == "B" {
				tenant = h.B.Tenant.String()
			}
			got, code := h.texts("tenant", &tenant, `SELECT outcome FROM ctrlz_fn.ip_claim_link($1::uuid, $2::inet, gen_random_uuid())`, a.endpoint, c.addr)
			if code != "" || len(got) != 1 || got[0] != c.outcome {
				t.Errorf("press from %s by %s: %v %q, want %s", c.addr, a.name, got, code, c.outcome)
			}
		}
	}

	// The admin range: any range that contains a node address, a /32 included, whichever Endpoint asks.
	for _, c := range []struct{ cidr, outcome string }{
		{"192.0.2.0/24", "node_address"}, {"192.0.2.1/32", "node_address"}, {"198.51.103.0/25", "node_address"},
		{"198.51.104.0/24", "not_proven"},
	} {
		for _, ep := range []string{h.A.Endpoint.String(), h.B.Endpoint.String()} {
			got, code := h.texts("admin", nil, `SELECT outcome FROM ctrlz_fn.ip_claim_admin_add($1::uuid, $2::cidr, gen_random_uuid())`, ep, c.cidr)
			if code != "" || len(got) != 1 || got[0] != c.outcome {
				t.Errorf("range %s for %s: %v %q, want %s", c.cidr, ep, got, code, c.outcome)
			}
		}
	}
}

// Two node edits serialise on the guard whichever address each takes, and an admin range waits for an edit in flight: the edit that waits sees
// what the other committed, which is the point of the guard.
func TestP3ClaimGuardSerialises(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	observer := h.fresh()
	first, err := h.super.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(h.ctx)
	if _, err := first.Exec(h.ctx, "SET LOCAL ROLE ctrlz_admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Exec(h.ctx, `SELECT ctrlz_fn.node_address_lock('198.51.100.1'::inet)`); err != nil {
		t.Fatal(err)
	}
	other := h.fresh()
	second, err := other.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Rollback(h.ctx)
	if _, err := second.Exec(h.ctx, "SET LOCAL ROLE ctrlz_admin"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := second.Exec(h.ctx, `SELECT ctrlz_fn.node_address_lock('198.51.100.2'::inet)`)
		done <- err
	}()
	pid := int(second.Conn().PgConn().PID())
	testwait.Until(t, 10*time.Second, "the second edit to wait for the guard", func() bool {
		var n int
		if err := observer.QueryRow(h.ctx, "SELECT count(*) FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock'", pid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	})
	select {
	case err := <-done:
		t.Fatalf("a second edit took the guard while the first held it (%v)", err)
	default:
	}
	if err := first.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the second edit after the first committed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the second edit still waits after the first committed")
	}
}
