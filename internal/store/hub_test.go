package store_test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// These tests run the hub's statements (internal/store/hub.go) as ctrlz_hub against the migrated schema,
// so what the hub's grants, the row-level policies of migration 0100 and the freeze trigger allow is what
// the statements meet. Nothing here is tenant data: the enrolment, node and certificate tables are global.

type hubFx struct {
	ctx context.Context
	db  *testpg.DB
	hub *store.Store
}

func newHubFx(t *testing.T) *hubFx {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	return &hubFx{ctx: ctx, db: db, hub: db.Store(ctx, t, store.RoleHub)}
}

func tokenHash(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func (f *hubFx) issueToken(t *testing.T, hash []byte, bound string, minutes int) {
	t.Helper()
	var boundArg any
	if bound != "" {
		boundArg = bound
	}
	if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.node_enrollments (token_hash, expires_at, bound_ip) VALUES ($1, now() + make_interval(mins => $2::int), $3::text::inet)`,
		hash, minutes, boundArg); err != nil {
		t.Fatal(err)
	}
}

func enrollIn(hash []byte, from string) store.HubEnrollIn {
	return store.HubEnrollIn{
		TokenHash: hash, CSR: []byte("csr-der"), SPKI: bytes.Repeat([]byte{7}, 32), Hostname: "node1.example.net",
		OSRelease: "Ubuntu 24.04", NodeVersion: "0.4.0",
		DNSBind: netip.MustParseAddr("10.0.0.5"), DNSAdv: netip.MustParseAddr("203.0.113.5"),
		ProxyBind: netip.MustParseAddr("10.0.0.6"), ProxyAdv: netip.MustParseAddr("203.0.113.6"),
		From: netip.MustParseAddr(from),
	}
}

func TestHubEnrollWritesTheRecordOnce(t *testing.T) {
	f := newHubFx(t)
	f.issueToken(t, tokenHash(1), "198.51.100.9", 15)
	id, fp, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(1), "198.51.100.9"))
	if err != nil {
		t.Fatal(err)
	}
	want := "0707070707070707070707070707070707070707070707070707070707070707"
	if fp != want {
		t.Fatalf("fingerprint %s", fp)
	}
	var state, host string
	var from string
	if err := f.db.Scan(f.ctx, `SELECT state, hostname, host(enrolled_from) FROM ctrlz.node_enrollments WHERE id = $1`, []any{id}, &state, &host, &from); err != nil {
		t.Fatal(err)
	}
	if state != "pending_approval" || host != "node1.example.net" || from != "198.51.100.9" {
		t.Fatalf("row: %s %s %s", state, host, from)
	}
	// The same token again: used. Unknown token: refused. Neither writes anything.
	if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(1), "198.51.100.9")); !errors.Is(err, store.ErrEnrollRefused) {
		t.Fatalf("second Enroll: %v", err)
	}
	if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(9), "198.51.100.9")); !errors.Is(err, store.ErrEnrollRefused) {
		t.Fatalf("unknown token: %v", err)
	}
	// Used, so no longer live for a bundle download.
	if live, err := f.hub.HubTokenLive(f.ctx, tokenHash(1)); err != nil || live {
		t.Fatalf("a used token is live: %v %v", live, err)
	}
}

func TestHubEnrollExpiryAndBoundAddress(t *testing.T) {
	f := newHubFx(t)
	f.issueToken(t, tokenHash(2), "198.51.100.9", -1) // already expired
	if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(2), "198.51.100.9")); !errors.Is(err, store.ErrEnrollRefused) {
		t.Fatalf("an expired token: %v", err)
	}
	if live, _ := f.hub.HubTokenLive(f.ctx, tokenHash(2)); live {
		t.Fatal("an expired token is live")
	}
	f.issueToken(t, tokenHash(3), "10.0.0.0/8", 15)
	if live, err := f.hub.HubTokenLive(f.ctx, tokenHash(3)); err != nil || !live {
		t.Fatalf("a fresh token: %v %v", live, err)
	}
	if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(3), "198.51.100.9")); !errors.Is(err, store.ErrEnrollRefused) {
		t.Fatalf("a source outside bound_ip: %v", err)
	}
	if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(3), "10.1.2.3")); err != nil {
		t.Fatalf("a source inside bound_ip: %v", err)
	}
}

// refusedFrom is the refused source a row keeps, "" for none, with whether it has a time and whether it is still unused.
func (f *hubFx) refusedFrom(t *testing.T, hash []byte) (from string) {
	t.Helper()
	var timed, untouched bool
	if err := f.db.Scan(f.ctx, `SELECT COALESCE(host(refused_from), ''), refused_at IS NOT NULL, state = 'issued' AND csr_der IS NULL
		FROM ctrlz.node_enrollments WHERE token_hash = $1`, []any{hash}, &from, &timed, &untouched); err != nil {
		t.Fatal(err)
	}
	if timed != (from != "") || !untouched {
		t.Fatalf("refused row: from %q, timed %t, unused %t", from, timed, untouched)
	}
	return from
}

// A token presented from another address than the one it is bound to is refused and writes no record; the address is kept
// on that token's own row, the last one, and nobody without a live token writes one. A row without bound_ip, which only
// a panel of the release before makes, admits no source at all (owner decision 9).
//
// Mutations it catches: the `bound_ip IS NULL OR` arm back in Enroll; the refused source rolled back with the refusal;
// the source written without a match on the token, for an expired token or for a used one; the first source kept in place
// of the last.
func TestHubEnrollKeepsTheRefusedSourceOfItsOwnToken(t *testing.T) {
	f := newHubFx(t)
	bound, open, expired := tokenHash(4), tokenHash(5), tokenHash(6)
	f.issueToken(t, bound, "203.0.113.1", 15)
	f.issueToken(t, open, "", 15)
	f.issueToken(t, expired, "203.0.113.1", -1)
	refuse := func(hash []byte, from string) {
		t.Helper()
		if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(hash, from)); !errors.Is(err, store.ErrEnrollRefused) {
			t.Fatalf("from %s: %v, want the refusal", from, err)
		}
	}
	refuse(bound, "198.51.100.9")
	if got := f.refusedFrom(t, bound); got != "198.51.100.9" {
		t.Fatalf("kept %q", got)
	}
	refuse(bound, "2001:db8::9")
	if got := f.refusedFrom(t, bound); got != "2001:db8::9" {
		t.Fatalf("after a second refusal: %q", got)
	}
	// A token nobody issued, and an expired one, write nothing anywhere.
	refuse(tokenHash(99), "198.51.100.77")
	refuse(expired, "198.51.100.77")
	var rows int
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.node_enrollments WHERE refused_from = '198.51.100.77'`, nil, &rows); err != nil || rows != 0 {
		t.Fatalf("a source without a live token was kept on %d rows (%v)", rows, err)
	}
	refuse(open, "198.51.100.9")
	if got := f.refusedFrom(t, open); got != "198.51.100.9" {
		t.Fatalf("a row without bound_ip kept %q", got)
	}
	id, _, err := f.hub.HubEnroll(f.ctx, enrollIn(bound, "203.0.113.1"))
	if err != nil {
		t.Fatalf("the bound address: %v", err)
	}
	// Used: a replay from elsewhere changes nothing.
	refuse(bound, "198.51.100.88")
	var from string
	if err := f.db.Scan(f.ctx, `SELECT host(refused_from) FROM ctrlz.node_enrollments WHERE id = $1`, []any{id}, &from); err != nil || from != "2001:db8::9" {
		t.Fatalf("a used token's refused source is %q (%v)", from, err)
	}
}

// The admin's change of the address reaches an issued, unexpired record and no other: not an expired one the worker has
// not moved yet, not a rejected one, not one the host has already sent its record for. The hub then admits the new address
// and not the old one.
//
// Mutations it catches: the expiry or the state guard left out of the statement; a row other than the named one changed;
// the grant of UPDATE (bound_ip) left out of migration 0200.
func TestNodeEnrollmentSourceChangesOnlyALiveIssuedRecord(t *testing.T) {
	f := newHubFx(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	f.issueToken(t, tokenHash(1), "203.0.113.1", 15)
	f.issueToken(t, tokenHash(2), "203.0.113.1", -1)
	f.issueToken(t, tokenHash(3), "203.0.113.1", 15)
	f.issueToken(t, tokenHash(4), "203.0.113.1", 15)
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.node_enrollments SET state = 'rejected', rejected_at = now() WHERE token_hash = $1`, tokenHash(3)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(4), "203.0.113.1")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		token byte
		want  bool
	}{{1, true}, {2, false}, {3, false}, {4, false}} {
		var id uuid.UUID
		if err := f.db.Scan(f.ctx, `SELECT id FROM ctrlz.node_enrollments WHERE token_hash = $1`, []any{tokenHash(c.token)}, &id); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
			ok, err = g.NodeEnrollmentSource(id, netip.MustParseAddr("198.51.100.20"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if ok != c.want {
			t.Errorf("token %d: changed %t, want %t", c.token, ok, c.want)
		}
		var bound string
		if err := f.db.Scan(f.ctx, `SELECT host(bound_ip) FROM ctrlz.node_enrollments WHERE id = $1`, []any{id}, &bound); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]string{true: "198.51.100.20", false: "203.0.113.1"}[c.want]; bound != want {
			t.Errorf("token %d: bound %s, want %s", c.token, bound, want)
		}
	}
	if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(1), "203.0.113.1")); !errors.Is(err, store.ErrEnrollRefused) {
		t.Fatalf("the old address: %v", err)
	}
	if _, _, err := f.hub.HubEnroll(f.ctx, enrollIn(tokenHash(1), "198.51.100.20")); err != nil {
		t.Fatalf("the new address: %v", err)
	}
}

// approved makes the state the admin leaves: the enrolment approved and its node row, in the given status.
func (f *hubFx) approved(t *testing.T, hash []byte, status string) (enr, node uuid.UUID, spki []byte) {
	t.Helper()
	f.issueToken(t, hash, "198.51.100.9", 15)
	in := enrollIn(hash, "198.51.100.9")
	in.SPKI = bytes.Repeat([]byte{hash[0]}, 32)
	enr, _, err := f.hub.HubEnroll(f.ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	node = uuid.New()
	if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.nodes (id, slot, name, status, spki_sha256) VALUES ($1, $2, 'n', $3, $4)`, node, int(hash[0]), status, in.SPKI); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.node_enrollments SET state = 'approved', node_id = $2 WHERE id = $1`, enr, node); err != nil {
		t.Fatal(err)
	}
	return enr, node, in.SPKI
}

func TestHubIssueCertOnce(t *testing.T) {
	f := newHubFx(t)
	enr, node, spki := f.approved(t, tokenHash(1), "active")
	e, found, err := f.hub.HubEnrollmentLoad(f.ctx, enr)
	if err != nil || !found || e.State != "approved" || e.NodeID != node || e.NodeStatus != "active" || !bytes.Equal(e.NodeSPKI, spki) || e.CertDER != nil {
		t.Fatalf("load: %+v %v %v", e, found, err)
	}
	nb := time.Now().Add(-time.Minute)
	issued, err := f.hub.HubIssueCert(f.ctx, enr, node, spki, "abc123", nb, nb.Add(30*24*time.Hour), []byte("cert-1"))
	if err != nil || !issued {
		t.Fatalf("first issue: %v %v", issued, err)
	}
	// A replayed Poll cannot move cert_serial: the second statement matches nothing.
	issued, err = f.hub.HubIssueCert(f.ctx, enr, node, spki, "def456", nb, nb.Add(30*24*time.Hour), []byte("cert-2"))
	if err != nil || issued {
		t.Fatalf("second issue: %v %v", issued, err)
	}
	var serial, cert string
	if err := f.db.Scan(f.ctx, `SELECT n.cert_serial, convert_from(e.cert_der, 'UTF8') FROM ctrlz.nodes n, ctrlz.node_enrollments e WHERE n.id = $1 AND e.id = $2`, []any{node, enr}, &serial, &cert); err != nil {
		t.Fatal(err)
	}
	if serial != "abc123" || cert != "cert-1" {
		t.Fatalf("stored %s %s", serial, cert)
	}
	var certs int
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.node_certs WHERE node_id = $1`, []any{node}, &certs); err != nil || certs != 1 {
		t.Fatalf("node_certs rows: %d %v", certs, err)
	}
	// The node and the row are frozen: the certificate of the enrolment never changes, for any role.
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.node_enrollments SET cert_der = '\x00' WHERE id = $1`, enr); err == nil {
		t.Fatal("the certificate of an enrolment changed")
	}
}

func TestHubIssueCertRefusesANodeThatIsNotActive(t *testing.T) {
	f := newHubFx(t)
	enr, node, spki := f.approved(t, tokenHash(2), "pending")
	nb := time.Now()
	if _, err := f.hub.HubIssueCert(f.ctx, enr, node, spki, "abc", nb, nb.Add(time.Hour), []byte("c")); !errors.Is(err, store.ErrNodeGone) {
		t.Fatalf("a pending node: %v", err)
	}
	// Nothing was written: not the enrolment's certificate, not a node_certs row.
	var withCert, certs int
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.node_enrollments WHERE id = $1 AND cert_der IS NOT NULL`, []any{enr}, &withCert); err != nil || withCert != 0 {
		t.Fatalf("a refused issue left a certificate: %d %v", withCert, err)
	}
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.node_certs WHERE node_id = $1`, []any{node}, &certs); err != nil || certs != 0 {
		t.Fatalf("a refused issue left a node_certs row: %d %v", certs, err)
	}
	// Another key than the row's is refused the same way.
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET status = 'active' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	if _, err := f.hub.HubIssueCert(f.ctx, enr, node, bytes.Repeat([]byte{9}, 32), "abc", nb, nb.Add(time.Hour), []byte("c")); !errors.Is(err, store.ErrNodeGone) {
		t.Fatalf("another key: %v", err)
	}
}

func TestHubRenewKeepsThePreviousSerial(t *testing.T) {
	f := newHubFx(t)
	enr, node, spki := f.approved(t, tokenHash(3), "active")
	nb := time.Now()
	if _, err := f.hub.HubIssueCert(f.ctx, enr, node, spki, "s1", nb, nb.Add(time.Hour), []byte("c")); err != nil {
		t.Fatal(err)
	}
	read := func() store.HubNode {
		n, found, err := f.hub.HubNodeLoad(f.ctx, node)
		if err != nil || !found {
			t.Fatalf("load: %v %v", found, err)
		}
		return n
	}
	// s1 renews to s2: s1 becomes the previous serial.
	if err := f.hub.HubRenewCert(f.ctx, node, spki, "s1", "s2", nb, nb.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := read(); n.CertSerial != "s2" || n.PrevCertSerial != "s1" || n.Status != "active" {
		t.Fatalf("after the first renewal: %+v", n)
	}
	// The response was lost: the node renews with s1 again. s2 is dropped, s1 stays the previous one.
	if err := f.hub.HubRenewCert(f.ctx, node, spki, "s1", "s3", nb, nb.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := read(); n.CertSerial != "s3" || n.PrevCertSerial != "s1" {
		t.Fatalf("after the second renewal: %+v", n)
	}
	// A serial that is neither of the two, and another key, are refused with nothing written.
	if err := f.hub.HubRenewCert(f.ctx, node, spki, "s2", "s4", nb, nb.Add(time.Hour)); !errors.Is(err, store.ErrNodeGone) {
		t.Fatalf("a dropped serial: %v", err)
	}
	if err := f.hub.HubRenewCert(f.ctx, node, bytes.Repeat([]byte{1}, 32), "s3", "s4", nb, nb.Add(time.Hour)); !errors.Is(err, store.ErrNodeGone) {
		t.Fatalf("another key: %v", err)
	}
	// The first use of s3 clears the previous serial, and only for the current one.
	if err := f.hub.HubClearPrevSerial(f.ctx, node, "s2"); err != nil {
		t.Fatal(err)
	}
	if n := read(); n.PrevCertSerial != "s1" {
		t.Fatalf("a clear for a serial that is not current cleared it: %+v", n)
	}
	if err := f.hub.HubClearPrevSerial(f.ctx, node, "s3"); err != nil {
		t.Fatal(err)
	}
	if n := read(); n.PrevCertSerial != "" {
		t.Fatalf("the previous serial is still there: %+v", n)
	}
	var certs int
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.node_certs WHERE node_id = $1`, []any{node}, &certs); err != nil || certs != 3 {
		t.Fatalf("node_certs rows: %d %v (the first issue and two renewals)", certs, err)
	}
	// A revoked node renews nothing.
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	if err := f.hub.HubRenewCert(f.ctx, node, spki, "s3", "s5", nb, nb.Add(time.Hour)); !errors.Is(err, store.ErrNodeGone) {
		t.Fatalf("a revoked node renewed: %v", err)
	}
}

func TestHubNodeAddrs(t *testing.T) {
	f := newHubFx(t)
	_, node, _ := f.approved(t, tokenHash(4), "active")
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET dns_advertised_ip = '203.0.113.50' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	got, err := f.hub.HubNodeAddrs(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	addrs := got.Addrs
	if len(got.Nodes) != 1 || got.Nodes[0] != node {
		t.Fatalf("non-revoked nodes: %v", got.Nodes)
	}
	has := map[string]bool{}
	for _, a := range addrs {
		has[a.String()] = true
	}
	// The address of the enrolment's Enroll call, and the advertised one of the node.
	if !has["198.51.100.9"] || !has["203.0.113.50"] {
		t.Fatalf("addresses: %v", addrs)
	}
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	got, _ = f.hub.HubNodeAddrs(f.ctx)
	for _, a := range got.Addrs {
		// The node's own address and the address its enrolment came from: neither survives the revocation.
		if a.String() == "203.0.113.50" || a.String() == "198.51.100.9" {
			t.Fatalf("a revoked node's address %s is still in the set", a)
		}
	}
	if len(got.Nodes) != 0 {
		t.Fatalf("a revoked node is listed: %v", got.Nodes)
	}
}

func TestHubCARowsAndJobs(t *testing.T) {
	f := newHubFx(t)
	if _, found, err := f.hub.HubActiveCA(f.ctx, store.CertKindZoneCA); err != nil || found {
		t.Fatalf("an empty table: %v %v", found, err)
	}
	nb, na := time.Now().Add(-time.Hour), time.Now().Add(1000*time.Hour)
	if err := f.hub.HubReplaceCA(f.ctx, store.CertKindZoneCA, uuid.Nil, "PEM-1", nb, na, []string{"dns.example.ir"}, false, ""); err != nil {
		t.Fatal(err)
	}
	r1, found, err := f.hub.HubActiveCA(f.ctx, store.CertKindZoneCA)
	if err != nil || !found || r1.ChainPEM != "PEM-1" || len(r1.Names) != 1 || r1.Names[0] != "dns.example.ir" {
		t.Fatalf("row 1: %+v %v %v", r1, found, err)
	}
	// A replacement retires the old row and queues one domain_change; a second one while it is queued adds none.
	if err := f.hub.HubReplaceCA(f.ctx, store.CertKindZoneCA, r1.ID, "PEM-2", nb.Add(time.Minute), na, []string{"dns.example.ir"}, true, "same_key"); err != nil {
		t.Fatal(err)
	}
	r2, _, _ := f.hub.HubActiveCA(f.ctx, store.CertKindZoneCA)
	if r2.ChainPEM != "PEM-2" || r2.ID == r1.ID {
		t.Fatalf("row 2: %+v", r2)
	}
	if err := f.hub.HubReplaceCA(f.ctx, store.CertKindZoneCA, r2.ID, "PEM-3", nb.Add(2*time.Minute), na, []string{"dns.example.ir"}, true, "new_key"); err != nil {
		t.Fatalf("a second job while one is queued: %v", err)
	}
	var jobs, active int
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'domain_change' AND state = 'queued'`, nil, &jobs); err != nil || jobs != 1 {
		t.Fatalf("queued domain_change jobs: %d %v", jobs, err)
	}
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.certificates WHERE kind = 'zone_ca' AND state = 'active'`, nil, &active); err != nil || active != 1 {
		t.Fatalf("active zone_ca rows: %d %v", active, err)
	}
	// The policy of migration 0100: the hub writes the rows of the two private CAs and no other kind.
	if err := f.hub.HubReplaceCA(f.ctx, "wildcard", uuid.Nil, "x", nb, na, nil, false, ""); err == nil {
		t.Fatal("the hub wrote a certificate of kind wildcard")
	}
}

// I-r1-4: replacing the node CA row writes the critical alert in the same transaction; the first row writes none.
func TestHubReplacingTheNodeCAWritesItsAlertWithTheRow(t *testing.T) {
	f := newHubFx(t)
	nb, na := time.Now().Add(-time.Hour), time.Now().Add(1000*time.Hour)
	alerts := func() int {
		var n int
		if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'node_ca_changed'`, nil, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := f.hub.HubReplaceCA(f.ctx, store.CertKindNodeCA, uuid.Nil, "CA-1", nb, na, nil, false, ""); err != nil || alerts() != 0 {
		t.Fatalf("the first node CA row: %v, %d alerts", err, alerts())
	}
	r1, _, _ := f.hub.HubActiveCA(f.ctx, store.CertKindNodeCA)
	if err := f.hub.HubReplaceCA(f.ctx, store.CertKindNodeCA, r1.ID, "CA-2", nb.Add(time.Minute), na, nil, false, ""); err != nil || alerts() != 1 {
		t.Fatalf("a replaced node CA row: %v, %d alerts", err, alerts())
	}
}

func TestHubLiveZonesAndAlert(t *testing.T) {
	f := newHubFx(t)
	z, err := f.hub.HubLiveZones(f.ctx)
	if err != nil || z.DNSZone != "" || z.PrevDNSZone != "" || !z.TransitionUntil.IsZero() {
		t.Fatalf("no domain: %+v %v", z, err)
	}
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.domain_settings SET dns_zone = 'dns.example.ir', prev_dns_zone = 'dns.old.ir', transition_until = now() + interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	z, err = f.hub.HubLiveZones(f.ctx)
	if err != nil || z.DNSZone != "dns.example.ir" || z.PrevDNSZone != "dns.old.ir" || !z.TransitionUntil.After(time.Now()) {
		t.Fatalf("zones: %+v %v", z, err)
	}
	if err := f.hub.HubAlert(f.ctx, "warning", store.HubAlertZoneCAReissued, map[string]string{"reinstall": "same_key"}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'zone_ca_reissued'`, nil, &n); err != nil || n != 1 {
		t.Fatalf("alerts: %d %v", n, err)
	}
}

// CM-r1-2: HubAlert itself picks the resolved INSERT for the informing failover events, and only for them. The catalog test
// holds the grant; this one goes through the code that chooses the query, so dropping that branch, or resolved_at from the event
// query, turns it red. A condition kind stays open, and an event kind written twice is two closed rows (it has no open key).
func TestHubAlertEventIsBornResolvedAndAConditionStaysOpen(t *testing.T) {
	f := newHubFx(t)
	for _, k := range []store.HubAlertKind{store.HubAlertFailMembership, store.HubAlertFailFailback, store.HubAlertFailHold, store.HubAlertFailRelease, store.HubAlertFailForceFailback} {
		if err := f.hub.HubAlert(f.ctx, "info", k, map[string]string{"row": "r"}); err != nil {
			t.Fatalf("raise %s: %v", k, err)
		}
		var open, closed int
		if err := f.db.Scan(f.ctx, `SELECT count(*) FILTER (WHERE resolved_at IS NULL), count(*) FILTER (WHERE resolved_at IS NOT NULL) FROM ctrlz.alerts WHERE kind = $1`, []any{string(k)}, &open, &closed); err != nil {
			t.Fatal(err)
		}
		if open != 0 || closed != 1 {
			t.Errorf("%s: %d open, %d resolved rows, want 0 and 1", k, open, closed)
		}
	}
	if err := f.hub.HubAlert(f.ctx, "warning", store.HubAlertFailFlapping, map[string]string{"row": "r"}); err != nil {
		t.Fatal(err)
	}
	var open int
	if err := f.db.Scan(f.ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND resolved_at IS NULL`, []any{string(store.HubAlertFailFlapping)}, &open); err != nil || open != 1 {
		t.Errorf("a flapping warning must stay open: %d open, %v", open, err)
	}
}

// The role check's two statements (SC 5.2b, Hold): the hub frees a node only for the four addresses it probed, a repeat changes nothing, and
// an update of one address by any role holds the node again through the trigger, so a clear decided before the edit lifts nothing.
func TestHubRoleSetIsGuardedByTheFourAddresses(t *testing.T) {
	f := newHubFx(t)
	_, node, _ := f.approved(t, tokenHash(2), "active")
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET dns_bind_ip = '10.0.0.5', dns_advertised_ip = '203.0.113.50', free_bind_ip = '10.0.0.7', free_advertised_ip = '203.0.113.60' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	read := func() store.HubRoleNode {
		t.Helper()
		ns, err := f.hub.HubRoleNodes(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range ns {
			if n.ID == node {
				return n
			}
		}
		t.Fatal("the active node is not listed")
		return store.HubRoleNode{}
	}
	n := read()
	if !n.Held || n.FreeAdv.String() != "203.0.113.60" || n.DNSBind.String() != "10.0.0.5" {
		t.Fatalf("a node starts held with its four addresses: %+v", n)
	}
	// An address edit lands between the read and the clear: the clear lifts nothing.
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET free_advertised_ip = '203.0.113.61' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	if changed, err := f.hub.HubRoleSet(f.ctx, n, false); err != nil || changed {
		t.Fatalf("a clear for addresses that moved: changed %v, %v", changed, err)
	}
	n = read()
	if changed, err := f.hub.HubRoleSet(f.ctx, n, false); err != nil || !changed {
		t.Fatalf("a clear for the addresses read: changed %v, %v", changed, err)
	}
	if changed, _ := f.hub.HubRoleSet(f.ctx, n, false); changed {
		t.Fatal("a repeat of the clear changed the row")
	}
	if read().Held {
		t.Fatal("the clear did not lift the hold")
	}
	// Any update of an address holds it again, whichever role runs it (here the superuser of the test).
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET free_bind_ip = '10.0.0.8' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	if !read().Held {
		t.Fatal("an address edit did not hold the node")
	}
	// An update of the name leaves a clear alone, and a node that is not active is not listed or written.
	n = read()
	if changed, err := f.hub.HubRoleSet(f.ctx, n, false); err != nil || !changed {
		t.Fatalf("clear: %v %v", changed, err)
	}
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET name = 'renamed' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	if read().Held {
		t.Fatal("a rename held the node")
	}
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	if ns, _ := f.hub.HubRoleNodes(f.ctx); len(ns) != 0 {
		t.Fatalf("a revoked node is listed: %+v", ns)
	}
}
