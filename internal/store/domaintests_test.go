package store_test

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubdomtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The Domain Test rows (docs/specs/p5-analytics.md 10.2, 11.1 "B cannot read A's rows", 11.4 "each state and time of 10.2"). The tenant side runs as
// ctrlz_tenant under WithTenant, the hub side as ctrlz_hub, each against two seeded tenants that hold tests of the same name.

// newDomainTestFixture is newFixture without the one queued test the seed gives each tenant (catalogtest.SeedTenant, so the isolation harness has
// a row of the table to look for): it would count against the cap of two running tests and be offered to the hub as a test of its own.
func newDomainTestFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.run(t, `DELETE FROM ctrlz.domain_tests`)
	return f
}

func (f *fixture) ask(t *testing.T, tenant, endpoint uuid.UUID, name string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := f.db.Store(f.ctx, t, store.RoleTenant).WithTenant(f.ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		got, w, err := tx.DomainTestCreate(store.DomainTestNew{Endpoint: endpoint, Label: "phone", QName: name, QType: 1, Source: netip.MustParseAddr("203.0.113.5")})
		if err != nil {
			return err
		}
		if !w.Yes() {
			t.Fatal("a test was refused")
		}
		id = got
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *fixture) readTest(t *testing.T, as, tenant uuid.UUID, id uuid.UUID) (store.DomainTestRow, bool) {
	t.Helper()
	var row store.DomainTestRow
	var found bool
	if err := f.db.Store(f.ctx, t, store.RoleTenant).WithTenant(f.ctx, as, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		var err error
		row, found, err = tx.DomainTestGet(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return row, found
}

func TestADomainTestIsTheTenantsAloneAndTheCapIsTwo(t *testing.T) {
	f := newDomainTestFixture(t)
	a1 := f.ask(t, f.A.Tenant, f.A.Endpoint, "same.example")
	b1 := f.ask(t, f.B.Tenant, f.B.Endpoint, "same.example")
	// B's session reads neither A's row nor its own id as A's.
	if _, found := f.readTest(t, f.B.Tenant, f.B.Tenant, a1); found {
		t.Fatal("tenant B read the test of tenant A")
	}
	if _, found := f.readTest(t, f.A.Tenant, f.A.Tenant, b1); found {
		t.Fatal("tenant A read the test of tenant B")
	}
	row, found := f.readTest(t, f.A.Tenant, f.A.Tenant, a1)
	if !found || row.State != "queued" || row.Label != "phone" || row.QName != "same.example" || row.QType != 1 || row.Result != nil || row.Error != "" {
		t.Fatalf("A's own test: %+v", row)
	}
	// A second test is accepted, the third is not, and B's two places are its own.
	f.ask(t, f.A.Tenant, f.A.Endpoint, "second.example")
	err := f.db.Store(f.ctx, t, store.RoleTenant).WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		_, w, err := tx.DomainTestCreate(store.DomainTestNew{Endpoint: f.A.Endpoint, QName: "third.example", QType: 28})
		if err == nil && w.Yes() {
			t.Error("a third running test was accepted")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// The tenant cannot name an Endpoint of the other tenant: the composite key refuses it. B has one test running here, so its cap of
	// two is not reached and the INSERT gets as far as the key; with both places taken the cap would answer first and hide the key.
	err = f.db.Store(f.ctx, t, store.RoleTenant).WithTenant(f.ctx, f.B.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		_, _, err := tx.DomainTestCreate(store.DomainTestNew{Endpoint: f.A.Endpoint, QName: "x.example", QType: 1})
		return err
	})
	if err == nil {
		t.Fatal("B asked a test on A's Endpoint")
	}
	f.ask(t, f.B.Tenant, f.B.Endpoint, "second.example")
}

func TestTheEndingsOfAGetAreReadWithTheDatabaseClock(t *testing.T) {
	f := newDomainTestFixture(t)
	id := f.ask(t, f.A.Tenant, f.A.Endpoint, "slow.example")
	f.run(t, `UPDATE ctrlz.domain_tests SET created_at = now() - interval '6 seconds' WHERE id = $1`, id)
	if r, _ := f.readTest(t, f.A.Tenant, f.A.Tenant, id); r.State != "failed" || r.Error != "no_node" {
		t.Fatalf("queued for 6 s: %+v", r)
	}
	f.run(t, `UPDATE ctrlz.domain_tests SET state = 'sent', created_at = now() - interval '6 seconds' WHERE id = $1`, id)
	if r, _ := f.readTest(t, f.A.Tenant, f.A.Tenant, id); r.State != "sent" || r.Error != "" {
		t.Fatalf("sent for 6 s: %+v", r)
	}
	f.run(t, `UPDATE ctrlz.domain_tests SET created_at = now() - interval '11 seconds' WHERE id = $1`, id)
	if r, _ := f.readTest(t, f.A.Tenant, f.A.Tenant, id); r.State != "failed" || r.Error != "timeout" {
		t.Fatalf("sent for 11 s: %+v", r)
	}
}

func TestTheHubSendsOneTestOfATenantAtATimeAndWritesTheResultToItsOwnNodeOnly(t *testing.T) {
	f := newDomainTestFixture(t)
	hub := f.hubStore(t)
	a1 := f.ask(t, f.A.Tenant, f.A.Endpoint, "one.example")
	a2 := f.ask(t, f.A.Tenant, f.A.Endpoint, "two.example")
	b1 := f.ask(t, f.B.Tenant, f.B.Endpoint, "one.example")
	got, err := hub.HubDomainTestsQueued(f.ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%d tests, want one of each tenant", len(got))
	}
	byTenant := map[uuid.UUID]store.HubDomainTest{}
	for _, r := range got {
		byTenant[r.Tenant] = r
	}
	if byTenant[f.A.Tenant].ID != a1 || byTenant[f.B.Tenant].ID != b1 || byTenant[f.A.Tenant].Source != netip.MustParseAddr("203.0.113.5") || byTenant[f.A.Tenant].Label != "phone" {
		t.Fatalf("the oldest of each tenant, with its source: %+v", got)
	}
	if one, _ := hub.HubDomainTestsQueued(f.ctx, 1); len(one) != 1 {
		t.Fatalf("limit 1 gave %d", len(one))
	}
	node, other := uuid.New(), uuid.New()
	if ok, err := hub.HubDomainTestSent(f.ctx, f.A.Tenant, a1, node); err != nil || !ok {
		t.Fatalf("sent: %v %v", ok, err)
	}
	if ok, _ := hub.HubDomainTestSent(f.ctx, f.A.Tenant, a1, other); ok {
		t.Fatal("a test was sent twice")
	}
	// A result of another node, of another tenant's name for the id, or with a wrong tenant writes nothing.
	for name, c := range map[string]struct{ tenant, id, node uuid.UUID }{
		"another node":   {f.A.Tenant, a1, other},
		"another tenant": {f.B.Tenant, a1, node},
		"a queued test":  {f.A.Tenant, a2, node},
	} {
		if ok, err := hub.HubDomainTestResult(f.ctx, c.tenant, c.id, c.node, "", []byte(`{"action":"block"}`)); err != nil || ok {
			t.Fatalf("%s: wrote %v %v", name, ok, err)
		}
	}
	if ok, err := hub.HubDomainTestResult(f.ctx, f.A.Tenant, a1, node, "", []byte(`{"action":"block","stage":"rule"}`)); err != nil || !ok {
		t.Fatalf("the result: %v %v", ok, err)
	}
	r, _ := f.readTest(t, f.A.Tenant, f.A.Tenant, a1)
	if r.State != "done" || !strings.Contains(string(r.Result), `"block"`) {
		t.Fatalf("%+v", r)
	}
	// A second result for a done test writes nothing, and an error result fails the test and keeps no result.
	if ok, _ := hub.HubDomainTestResult(f.ctx, f.A.Tenant, a1, node, "", []byte(`{}`)); ok {
		t.Fatal("a done test took a second result")
	}
	f.run(t, `UPDATE ctrlz.domain_tests SET state = 'sent', node_id = $2 WHERE id = $1`, b1, node)
	if ok, err := hub.HubDomainTestResult(f.ctx, f.B.Tenant, b1, node, "hard_disabled", nil); err != nil || !ok {
		t.Fatalf("the error result: %v %v", ok, err)
	}
	if r, _ := f.readTest(t, f.B.Tenant, f.B.Tenant, b1); r.State != "failed" || r.Error != "hard_disabled" || r.Result != nil {
		t.Fatalf("%+v", r)
	}
	// A result that comes after the 10 seconds is not written.
	f.run(t, `UPDATE ctrlz.domain_tests SET state = 'sent', node_id = $2, created_at = now() - interval '11 seconds' WHERE id = $1`, a2, node)
	if ok, _ := hub.HubDomainTestResult(f.ctx, f.A.Tenant, a2, node, "", []byte(`{}`)); ok {
		t.Fatal("a late result was written")
	}
}

func TestAMovedTestAndANoNodeTest(t *testing.T) {
	f := newDomainTestFixture(t)
	hub := f.hubStore(t)
	id := f.ask(t, f.A.Tenant, f.A.Endpoint, "move.example")
	n1, n2 := uuid.New(), uuid.New()
	if ok, _ := hub.HubDomainTestSent(f.ctx, f.A.Tenant, id, n1); !ok {
		t.Fatal("not sent")
	}
	if ok, _ := hub.HubDomainTestMoved(f.ctx, f.A.Tenant, id, n2, n1); ok {
		t.Fatal("moved from a node it was not on")
	}
	if ok, _ := hub.HubDomainTestMoved(f.ctx, f.A.Tenant, id, n1, n2); !ok {
		t.Fatal("not moved")
	}
	if ok, _ := hub.HubDomainTestNoNode(f.ctx, f.B.Tenant, id); ok {
		t.Fatal("tenant B's id ended A's test")
	}
	if ok, _ := hub.HubDomainTestNoNode(f.ctx, f.A.Tenant, id); !ok {
		t.Fatal("not ended")
	}
	if r, _ := f.readTest(t, f.A.Tenant, f.A.Tenant, id); r.State != "failed" || r.Error != "no_node" {
		t.Fatalf("%+v", r)
	}
	// A queued test older than 5 seconds is not offered to a node any more.
	old := f.ask(t, f.B.Tenant, f.B.Endpoint, "old.example")
	f.run(t, `UPDATE ctrlz.domain_tests SET created_at = now() - interval '6 seconds' WHERE id = $1`, old)
	if got, _ := hub.HubDomainTestsQueued(f.ctx, 20); len(got) != 0 {
		t.Fatalf("an old test was offered: %+v", got)
	}
}

// run executes one statement as the test database's own role, to arrange a row's age or state the way the clock would.
func (f *fixture) run(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := f.db.Exec(f.ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

// TestTheLargestValidResultIsStoredWholeAndReadBack is 11.4: the biggest result the validator of 10.2 step 4 lets through, all of it quotes (which
// double in JSON), goes into the column under its 128 KiB CHECK and comes back through the GET's read as it went in.
func TestTheLargestValidResultIsStoredWholeAndReadBack(t *testing.T) {
	f := newDomainTestFixture(t)
	hub := f.hubStore(t)
	q := strings.Repeat(`"`, wire.MaxDomainTestString)
	r := &hubv1.DomainTestResult{TestId: make([]byte, 16), DecisionRef: q}
	for i := 0; i < wire.MaxDomainTestFlags; i++ {
		r.Flags = append(r.Flags, strings.Repeat(`"`, 200)+string(rune('a'+i)))
	}
	for len(r.Answers) < wire.MaxDomainTestAnswers {
		r.Answers = append(r.Answers, &hubv1.DomainTestAnswer{Type: q, Data: q})
		if wire.ValidateDomainTestResult(r) != nil {
			r.Answers = r.Answers[:len(r.Answers)-1]
			break
		}
	}
	for len(r.Trace) < wire.MaxDomainTestTrace {
		r.Trace = append(r.Trace, &hubv1.DomainTestTrace{Detail: q})
		if wire.ValidateDomainTestResult(r) != nil {
			r.Trace = r.Trace[:len(r.Trace)-1]
			break
		}
	}
	if err := wire.ValidateDomainTestResult(r); err != nil {
		t.Fatal(err)
	}
	errCode, js, err := hubdomtest.Encode(r)
	if err != nil || errCode != "" {
		t.Fatal(err, errCode)
	}
	id := f.ask(t, f.A.Tenant, f.A.Endpoint, "big.example")
	node := uuid.New()
	if ok, err := hub.HubDomainTestSent(f.ctx, f.A.Tenant, id, node); err != nil || !ok {
		t.Fatalf("sent: %v %v", ok, err)
	}
	if ok, err := hub.HubDomainTestResult(f.ctx, f.A.Tenant, id, node, "", js); err != nil || !ok {
		t.Fatalf("the largest result was refused: %v %v (%d bytes of JSON)", ok, err, len(js))
	}
	row, _ := f.readTest(t, f.A.Tenant, f.A.Tenant, id)
	var back hubdomtest.Result
	if err := json.Unmarshal(row.Result, &back); err != nil || len(back.Answers) != len(r.Answers) || len(back.Trace) != len(r.Trace) || back.DecisionRef != q {
		t.Fatalf("read back %d answers, %d trace steps: %v", len(back.Answers), len(back.Trace), err)
	}
}
