package acme_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/acme/acmestore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) {
	os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c }))
}

// The rules of the seam that the issuer leans on, held against both stores: the in-memory one of the unit tests and the adapter over a real Postgres as
// ctrlz_worker. A rule that only the fake keeps is no rule, and a rule only the database keeps is one the unit tests of the issuer are blind to.

// fixture is a store and what the other writers of the same rows do to it.
type fixture struct {
	store acme.Store
	// adminAccepts is the admin's acceptance of a CA's terms.
	adminAccepts func(ca acme.CA, url string)
	// ageOrder moves an ended order's times back.
	ageOrder func(id uuid.UUID, d time.Duration)
	// askRevocation is the admin's request to revoke a row.
	askRevocation func(cert uuid.UUID)
	alertOpen     func(kind, key string) bool
	// status reads the certificate row of update_status.
	status func() acme.ClassStatus
}

func memFixture(*testing.T) fixture {
	m := acme.NewMemStoreForTest(time.Now)
	return fixture{
		store: m, adminAccepts: m.AdminAccepts, ageOrder: m.AgeOrder, alertOpen: m.AlertOpen, status: m.Status,
		askRevocation: func(cert uuid.UUID) {
			if err := m.UpdateRevocation(context.Background(), acme.Revocation{CertID: cert, Reason: acme.ReasonSuperseded, CreatedAt: time.Now()}); err != nil {
				panic(err)
			}
		},
	}
}

func pgFixture(t *testing.T) fixture {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	worker := db.Store(ctx, t, store.RoleWorker)
	return fixture{
		store: &acmestore.PG{S: worker, Holder: "contract"},
		status: func() acme.ClassStatus {
			t.Helper()
			var rows []store.UpdateClass
			if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.UpdateStatusAll(); return }); err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				if r.Class == "certificate" {
					if r.ActiveVersion != nil || r.AvailableVersion != "" || r.AvailableNote != "" || !r.Enabled {
						t.Fatalf("the issuer wrote a column that is not its own: %+v", r)
					}
					return acme.ClassStatus{State: acme.ClassState(r.State), Online: r.Online, LastOKAt: r.LastOKAt, LastTryAt: r.LastTryAt,
						NextTryAt: r.NextTryAt, Failures: r.Failures, LastError: acme.Code(r.LastError)}
				}
			}
			t.Fatal("no certificate row")
			return acme.ClassStatus{}
		},
		adminAccepts: func(ca acme.CA, url string) {
			exec(`UPDATE ctrlz.acme_accounts SET accepted_terms_url = $2 WHERE ca = $1`, string(ca), url)
		},
		ageOrder: func(id uuid.UUID, d time.Duration) {
			exec(`UPDATE ctrlz.acme_orders SET created_at = created_at - make_interval(secs => $2), finished_at = finished_at - make_interval(secs => $2) WHERE id = $1`, id, d.Seconds())
		},
		askRevocation: func(cert uuid.UUID) {
			exec(`INSERT INTO ctrlz.certificate_revocations (certificate_id, reason) VALUES ($1, 'superseded')`, cert)
		},
		alertOpen: func(kind, key string) bool {
			t.Helper()
			var n int
			if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params->>'key' = $2 AND resolved_at IS NULL`, []any{kind, key}, &n); err != nil {
				t.Fatal(err)
			}
			return n > 0
		},
	}
}

func forBothStores(t *testing.T, fn func(t *testing.T, f fixture)) {
	t.Run("memory", func(t *testing.T) { fn(t, memFixture(t)) })
	t.Run("postgres", func(t *testing.T) { fn(t, pgFixture(t)) })
}

var zoneNames = certcheck.ZoneNames("dns.example.ir")

func newOrder(t *testing.T, s acme.Store, purpose acme.Purpose, names []string) uuid.UUID {
	t.Helper()
	id, err := s.CreateOrder(context.Background(), acme.NewOrder{Kind: certcheck.Wildcard, Purpose: purpose, Names: names})
	if err != nil {
		t.Fatalf("create %s order: %v", purpose, err)
	}
	return id
}

func orderByID(t *testing.T, s acme.Store, id uuid.UUID) acme.Order {
	t.Helper()
	all, err := s.RecentOrders(context.Background(), time.Now().Add(-365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range all {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("order %s is not among the recent ones", id)
	return acme.Order{}
}

func update(t *testing.T, s acme.Store, id uuid.UUID, state acme.OrderState, next time.Time) {
	t.Helper()
	u := acme.OrderUpdate{State: &state, NextTryAt: &next}
	if state == acme.OrderFailed {
		now := time.Now()
		u.Finished = &now
	}
	if err := s.UpdateOrder(context.Background(), id, u); err != nil {
		t.Fatalf("update to %s: %v", state, err)
	}
}

func newCert(n int) acme.NewCert {
	now := time.Now()
	return acme.NewCert{
		Kind: certcheck.Wildcard, ChainPEM: "chain-" + strconv.Itoa(n), SealedKey: []byte{1}, Names: zoneNames,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), CA: acme.LetsEncrypt,
	}
}

func certByID(t *testing.T, s acme.Store, id uuid.UUID) acme.CertRow {
	t.Helper()
	rows, err := s.CertRows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("certificate %s is not among the rows", id)
	return acme.CertRow{}
}

// Mutations: an adapter or a fake that lets two open orders of one set stand, that counts a test order against a real one, or that keeps an ended
// order in the way of the next; a claim that leaves a waiting_node order (it would never run again), takes one whose time has not come, or takes one
// that is in flight.
func TestContractOpenOrdersAndTheClaim(t *testing.T) {
	forBothStores(t, func(t *testing.T, f fixture) {
		ctx := context.Background()
		s := f.store
		id := newOrder(t, s, acme.PurposeIssue, zoneNames)
		if _, err := s.CreateOrder(ctx, acme.NewOrder{Kind: certcheck.Wildcard, Purpose: acme.PurposeRenew, Names: zoneNames}); !errors.Is(err, acme.ErrOrderOpen) {
			t.Fatalf("a second open order of the set: %v, want ErrOrderOpen", err)
		}
		test := newOrder(t, s, acme.PurposeTest, zoneNames)
		update(t, s, test, acme.OrderFailed, time.Now())

		claim := func() (acme.Order, bool) {
			t.Helper()
			o, ok, err := s.NextOrder(ctx, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			return o, ok
		}
		update(t, s, id, acme.OrderQueued, time.Now().Add(time.Hour))
		if o, ok := claim(); ok {
			t.Errorf("claimed %s, whose time has not come", o.ID)
		}
		update(t, s, id, acme.OrderWaitingNode, time.Now().Add(-time.Minute))
		if o, ok := claim(); !ok || o.ID != id || o.State != acme.OrderWaitingNode {
			t.Errorf("a waiting_node order whose time has come was not claimed: %v %v", o.State, ok)
		}
		update(t, s, id, acme.OrderPresenting, time.Now().Add(-time.Minute))
		if o, ok := claim(); ok {
			t.Errorf("claimed %s, which is in flight", o.State)
		}
		if err := s.ResetStuck(ctx); err != nil {
			t.Fatal(err)
		}
		if o, ok := claim(); !ok || o.ID != id || o.State != acme.OrderQueued {
			t.Errorf("after ResetStuck: %v %v, want the queued order", o.State, ok)
		}
		update(t, s, id, acme.OrderFailed, time.Now())
		newOrder(t, s, acme.PurposeIssue, zoneNames)
	})
}

// Mutations: a write to an ended order that goes through (a pass that lost the lease would reopen what another holder ended); a certificate stored for
// an ended order; a finished order that keeps the code of an earlier attempt; a slot that is not the lowest free one; a 33rd active row, or an order
// ended done without one.
func TestContractFinishOrderAndTheSlots(t *testing.T) {
	forBothStores(t, func(t *testing.T, f fixture) {
		ctx := context.Background()
		s := f.store
		ended := newOrder(t, s, acme.PurposeIssue, zoneNames)
		update(t, s, ended, acme.OrderFailed, time.Now())
		queued := acme.OrderQueued
		if err := s.UpdateOrder(ctx, ended, acme.OrderUpdate{State: &queued}); !errors.Is(err, acme.ErrOrderEnded) {
			t.Errorf("an update of an ended order: %v, want ErrOrderEnded", err)
		}
		if _, err := s.FinishOrder(ctx, ended, newCert(0)); !errors.Is(err, acme.ErrOrderEnded) {
			t.Errorf("a certificate for an ended order: %v, want ErrOrderEnded", err)
		}
		if got := orderByID(t, s, ended).State; got != acme.OrderFailed {
			t.Errorf("the ended order is now %s", got)
		}
		if rows, err := s.CertRows(ctx); err != nil || len(rows) != 0 {
			t.Fatalf("certificates of a refused finish: %v %v", rows, err)
		}

		finish := func(n int) (uuid.UUID, uuid.UUID) {
			t.Helper()
			order := newOrder(t, s, acme.PurposeIssue, zoneNames)
			cert, err := s.FinishOrder(ctx, order, newCert(n))
			if err != nil {
				t.Fatalf("finish %d: %v", n, err)
			}
			return order, cert
		}
		first := newOrder(t, s, acme.PurposeIssue, zoneNames)
		code, detail := acme.CodeResultInvalid, "an earlier attempt"
		if err := s.UpdateOrder(ctx, first, acme.OrderUpdate{ErrorCode: &code, ErrorDetail: &detail}); err != nil {
			t.Fatal(err)
		}
		cert, err := s.FinishOrder(ctx, first, newCert(1))
		if err != nil {
			t.Fatal(err)
		}
		o := orderByID(t, s, first)
		if o.State != acme.OrderDone || o.CertID == nil || *o.CertID != cert || o.FinishedAt == nil || o.ErrorCode != "" || o.ErrorDetail != "" {
			t.Errorf("the finished order: %+v", o)
		}
		row := certByID(t, s, cert)
		if row.Source != acme.SourceIssued || row.State != "active" || row.IssueSlot != 1 || row.ACMECA != acme.LetsEncrypt || row.ChainPEM != "chain-1" {
			t.Errorf("the certificate row: %+v", row)
		}
		at := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Microsecond)
		if err := s.SetARIStart(ctx, cert, at); err != nil {
			t.Fatal(err)
		}
		if got := certByID(t, s, cert).ARIStart; got == nil || !got.Equal(at) {
			t.Errorf("the ARI start is %v, want %v", got, at)
		}

		for n := 2; n <= acme.MaxActiveIssued; n++ {
			finish(n)
		}
		extra := newOrder(t, s, acme.PurposeIssue, zoneNames)
		if _, err := s.FinishOrder(ctx, extra, newCert(33)); !errors.Is(err, acme.ErrSlotsFull) {
			t.Fatalf("the 33rd row: %v, want ErrSlotsFull", err)
		}
		if got := orderByID(t, s, extra).State; got != acme.OrderQueued {
			t.Errorf("the order without a slot is %s, want it left open", got)
		}
		if err := s.SetCertState(ctx, cert, "retired"); err != nil {
			t.Fatal(err)
		}
		// A retired row is still listed: the planner tells a certificate that left service from a row it cannot see.
		if got := certByID(t, s, cert).State; got != "retired" {
			t.Errorf("the retired row is %s", got)
		}
		if n, err := s.ActiveIssuedCount(ctx, certcheck.Wildcard); err != nil || n != acme.MaxActiveIssued-1 {
			t.Fatalf("active issued rows after a retire: %d %v", n, err)
		}
		again, err := s.FinishOrder(ctx, extra, newCert(34))
		if err != nil {
			t.Fatal(err)
		}
		if got := certByID(t, s, again).IssueSlot; got != 1 {
			t.Errorf("the freed slot 1 was not taken: slot %d", got)
		}
	})
}

// Mutations: a sighting that cannot be cleared (the COALESCE of the earlier statement), or one host's or record's time written over another's; the hosts
// of a sighting not stored, or an empty one stored as a text; a SaveAccount that writes the whole row and so loses an acceptance made while a CA call
// was running; one that never writes the two shared columns.
func TestContractSettingsAndAccounts(t *testing.T) {
	forBothStores(t, func(t *testing.T, f fixture) {
		ctx := context.Background()
		s := f.store
		// Every record of every host gets a time of its own, so a column written into another one is seen.
		at := time.Now().UTC().Truncate(time.Second)
		seen := func(n int) *time.Time {
			v := at.Add(time.Duration(n) * time.Second)
			return &v
		}
		saved := func(want acme.Sightings) {
			t.Helper()
			if err := s.SaveSightings(ctx, want); err != nil {
				t.Fatal(err)
			}
			st, err := s.Settings(ctx)
			if err != nil {
				t.Fatal(err)
			}
			got := st.Sightings
			same := func(a, b *time.Time) bool { return (a == nil) == (b == nil) && (a == nil || a.Equal(*b)) }
			if got.PanelFor != want.PanelFor || got.AdminFor != want.AdminFor || !same(got.CheckedAt, want.CheckedAt) {
				t.Errorf("what was seen for and the look: %+v, want %+v", got, want)
			}
			for _, n := range []acme.Slot{acme.SlotPanel, acme.SlotClaim, acme.SlotAdmin} {
				g, w := *got.Seen.Of(n), *want.Seen.Of(n)
				if !same(g.CAA, w.CAA) || !same(g.CNAME, w.CNAME) || g.OtherCNAME != w.OtherCNAME {
					t.Errorf("slot %d: %+v, want %+v", n, g, w)
				}
			}
		}
		// What the sightings were made for, a text of its own per kind and record, so a column written into another one is seen.
		panelFor := acme.SeenFor{CAA: "panel.example.ir verify.example.ir https://acme.example/acct/1", CNAME: "panel.example.ir verify.example.ir dns.example.ir"}
		adminFor := acme.SeenFor{CAA: "admin.example.ir https://acme.example/acct/1", CNAME: "admin.example.ir dns.example.ir"}
		all := acme.Sightings{PanelFor: panelFor, AdminFor: adminFor, CheckedAt: seen(7)}
		all.Seen.Panel = acme.Sighting{CAA: seen(1), CNAME: seen(2)}
		all.Seen.Claim = acme.Sighting{CAA: seen(3), CNAME: seen(4)}
		all.Seen.Admin = acme.Sighting{CAA: seen(5), CNAME: seen(6)}
		saved(all)
		gone := all
		gone.Seen.Panel.CAA, gone.Seen.Claim.CNAME = nil, nil
		saved(gone)
		// What a sighting was made for goes with its time: the panel's records gone, the admin's text stays.
		gone.Seen.Claim.CAA, gone.PanelFor.CAA = nil, ""
		saved(gone)
		// One mark per slot, so that a column written from another slot's mark is told apart.
		for _, slot := range []acme.Slot{acme.SlotPanel, acme.SlotClaim, acme.SlotAdmin} {
			other := acme.Sightings{PanelFor: acme.SeenFor{CNAME: panelFor.CNAME}, AdminFor: acme.SeenFor{CNAME: adminFor.CNAME}}
			other.Seen.Of(slot).OtherCNAME = true
			saved(other)
		}
		saved(acme.Sightings{})

		account := func() acme.Account {
			t.Helper()
			all, err := s.ListAccounts(ctx)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(all, func(a acme.Account) bool { return a.CA == acme.LetsEncrypt })
			if i < 0 {
				t.Fatalf("no letsencrypt row among %d", len(all))
			}
			return all[i]
		}
		save := func(read, next acme.Account) {
			t.Helper()
			if err := s.SaveAccount(ctx, read, next); err != nil {
				t.Fatal(err)
			}
		}
		read := account()
		if read.State != acme.AccountNew {
			t.Fatalf("the seeded account is %s", read.State)
		}
		f.adminAccepts(acme.LetsEncrypt, "https://ca.test/terms-a")
		next := read
		next.State, next.TermsURL = acme.AccountTerms, "https://ca.test/terms-a"
		save(read, next)
		if a := account(); a.State != acme.AccountTerms || a.AcceptedTermsURL != "https://ca.test/terms-a" {
			t.Fatalf("the acceptance made between the read and the write: %+v", a)
		}
		read = account()
		next = read
		next.AcceptedTermsURL = ""
		save(read, next)
		if a := account(); a.AcceptedTermsURL != "" {
			t.Errorf("the issuer's withdrawal of an acceptance was not written: %q", a.AcceptedTermsURL)
		}
		read = account()
		f.adminAccepts(acme.LetsEncrypt, "https://ca.test/terms-b")
		next = read
		next.AcceptedTermsURL = "https://ca.test/terms-c"
		save(read, next)
		if a := account(); a.AcceptedTermsURL != "https://ca.test/terms-b" {
			t.Errorf("the admin's newer acceptance was overwritten: %q", a.AcceptedTermsURL)
		}
	})
}

// Mutations: retention that removes an order younger than OrderKeep or a challenge the hub may still read; retention that removes nothing; an alert
// raised twice while open, one that cannot be closed, or one that cannot be raised again after it was closed; a revocation whose outcome is not kept,
// or a done one still returned after its time.
func TestContractRetentionAlertsAndRevocations(t *testing.T) {
	forBothStores(t, func(t *testing.T, f fixture) {
		ctx := context.Background()
		s := f.store
		const day = 24 * time.Hour

		old := newOrder(t, s, acme.PurposeIssue, zoneNames)
		update(t, s, old, acme.OrderFailed, time.Now())
		f.ageOrder(old, 181*day)
		young := newOrder(t, s, acme.PurposeIssue, zoneNames)
		update(t, s, young, acme.OrderFailed, time.Now())
		f.ageOrder(young, 179*day)
		open := newOrder(t, s, acme.PurposeIssue, zoneNames)
		challenge := func(expires time.Time) uuid.UUID {
			t.Helper()
			id, err := s.AddChallenge(ctx, acme.NewChallenge{OrderID: open, FQDN: "_acme-challenge.dns.example.ir", Value: strings.Repeat("a", 43), ExpiresAt: expires})
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		stale, recent := challenge(time.Now().Add(-25*time.Hour)), challenge(time.Now().Add(-time.Hour))
		if err := s.Sweep(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		all, err := s.RecentOrders(ctx, time.Now().Add(-365*day))
		if err != nil {
			t.Fatal(err)
		}
		var ids []uuid.UUID
		for _, o := range all {
			ids = append(ids, o.ID)
		}
		if slices.Contains(ids, old) || !slices.Contains(ids, young) || !slices.Contains(ids, open) {
			t.Errorf("after retention the orders are %v; want %s gone, %s and %s kept", ids, old, young, open)
		}
		if _, err := s.Challenge(ctx, stale); err == nil {
			t.Error("a challenge expired for more than a day is still there")
		}
		if _, err := s.Challenge(ctx, recent); err != nil {
			t.Errorf("a challenge expired an hour ago is gone: %v", err)
		}

		raise := func() {
			t.Helper()
			if err := s.Raise(ctx, "warning", acme.AlertExpiring, "wildcard", map[string]string{"key": "wildcard", "version": uuid.NewString()}); err != nil {
				t.Fatal(err)
			}
		}
		raise()
		raise()
		if !f.alertOpen(acme.AlertExpiring, "wildcard") {
			t.Fatal("the raised alert is not open")
		}
		if err := s.Close(ctx, acme.AlertExpiring, "wildcard"); err != nil {
			t.Fatal(err)
		}
		if f.alertOpen(acme.AlertExpiring, "wildcard") {
			t.Fatal("the closed alert is still open")
		}
		raise()
		if !f.alertOpen(acme.AlertExpiring, "wildcard") {
			t.Error("the condition came back and no alert is open")
		}

		order := newOrder(t, s, acme.PurposeTest, zoneNames)
		cert, err := s.FinishOrder(ctx, order, newCert(1))
		if err != nil {
			t.Fatal(err)
		}
		f.askRevocation(cert)
		list := func(since time.Time) []acme.Revocation {
			t.Helper()
			r, err := s.Revocations(ctx, since)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		got := list(time.Now().Add(-time.Hour))
		if len(got) != 1 || got[0].CertID != cert || got[0].Reason != acme.ReasonSuperseded || got[0].DoneAt != nil {
			t.Fatalf("the request: %+v", got)
		}
		r := got[0]
		r.NextTryAt, r.ErrorCode = time.Now().Add(time.Hour).Truncate(time.Microsecond), acme.CodeUnreachable
		if err := s.UpdateRevocation(ctx, r); err != nil {
			t.Fatal(err)
		}
		got = list(time.Now().Add(-time.Hour))
		if len(got) != 1 || !got[0].NextTryAt.Equal(r.NextTryAt) || got[0].ErrorCode != acme.CodeUnreachable {
			t.Fatalf("the outcome of a failed try: %+v", got)
		}
		done := time.Now().Add(-10 * time.Minute)
		r.DoneAt, r.ErrorCode, r.NextTryAt = &done, "", time.Time{}
		if err := s.UpdateRevocation(ctx, r); err != nil {
			t.Fatal(err)
		}
		if got := list(time.Now().Add(-time.Hour)); len(got) != 1 || got[0].DoneAt == nil {
			t.Errorf("a request done since the time: %+v", got)
		}
		if got := list(time.Now().Add(-time.Minute)); len(got) != 0 {
			t.Errorf("a request done before the time is still returned: %+v", got)
		}
	})
}
