package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

const day = 24 * time.Hour

// addRow puts a row in the store as the writer would have: signed by the test CA for names, valid from `from` to `to`.
func (h *harness) addRow(kind certcheck.Kind, src Source, names []string, from, to time.Time) *CertRow {
	h.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r := &CertRow{ID: uuid.Must(uuid.NewV7()), Kind: kind, Source: src, State: "active", ChainPEM: h.ca.sign(h.t, names, &k.PublicKey, from, to), CreatedAt: h.clk.now()}
	if src == SourceIssued {
		r.ACMECA = LetsEncrypt
		r.IssueSlot = h.store.activeIssued(kind) + 1
	}
	h.store.certs = append(h.store.certs, r)
	return r
}

func (h *harness) openOrders() []*Order {
	var out []*Order
	for _, o := range h.store.orders {
		if o.State.Open() {
			out = append(out, o)
		}
	}
	return out
}

func (h *harness) plan() error {
	h.iss.lastPlan = time.Time{}
	st, _ := h.store.Settings(context.Background())
	return h.iss.plan(context.Background(), st)
}

// A fresh install with the gate closed for a week makes no order and raises no alert (5.4).
func TestClosedGateMakesNoOrderAndNoAlert(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 7; i++ {
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		h.clk.advance(day)
	}
	if len(h.store.orders) != 0 || len(h.store.alerts) != 0 {
		t.Fatalf("orders %d, alerts %v", len(h.store.orders), h.store.alerts)
	}
}

// With the gate open and no row at all, one order is made per live zone, of purpose issue, and not a second while it is open.
func TestPlanMakesOneOrderPerSetAndNotTwo(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.domains.LiveZones = []string{"dns.example.ir", "old.example.ir"}
	for i := 0; i < 3; i++ {
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.openOrders(); len(got) != 2 {
		t.Fatalf("%d open orders, want one per zone", len(got))
	}
	for _, o := range h.openOrders() {
		if o.Purpose != PurposeIssue || o.Kind != certcheck.Wildcard {
			t.Fatalf("order: %+v", o)
		}
	}
	// A host whose switch is off has no set.
	for _, o := range h.store.orders {
		if o.Kind != certcheck.Wildcard {
			t.Fatalf("an order for %s with its switch off", o.Kind)
		}
	}
}

// 5.4: the point is half of the lifetime. Before it nothing is due, after it a renewal is.
func TestRenewalIsDueAtHalfTheLifetime(t *testing.T) {
	for _, c := range []struct {
		age     time.Duration
		wantDue bool
	}{{10 * day, false}, {44 * day, false}, {46 * day, true}} {
		h := newHarness(t)
		h.enable()
		now := h.clk.now()
		h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now.Add(-c.age), now.Add(90*day-c.age))
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		got := h.openOrders()
		if (len(got) == 1) != c.wantDue {
			t.Fatalf("age %v: %d orders, due %v", c.age, len(got), c.wantDue)
		}
		if c.wantDue && got[0].Purpose != PurposeRenew {
			t.Fatalf("purpose %s: an active issued row exists, so it is a renewal", got[0].Purpose)
		}
	}
}

// The CA's earlier ARI start brings the renewal forward.
func TestARIStartBringsRenewalForward(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now.Add(-10*day), now.Add(80*day))
	ari := now.Add(-time.Hour)
	r.ARIStart = &ari
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if len(h.openOrders()) != 1 {
		t.Fatal("ari_start in the past did not make the renewal due")
	}
}

// ARI is read once a day per row, through the account of the row's CA.
func TestARIIsReadOnceADay(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now.Add(-10*day), now.Add(80*day))
	at := now.Add(20 * day)
	h.conn.ariAt = &at
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if r.ARIStart == nil || !r.ARIStart.Equal(at) {
		t.Fatalf("ari_start: %v", r.ARIStart)
	}
	later := at.Add(day)
	h.conn.ariAt = &later
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !r.ARIStart.Equal(at) {
		t.Fatal("ARI was read twice in a day")
	}
	h.clk.advance(25 * time.Hour)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !r.ARIStart.Equal(later) {
		t.Fatal("ARI was not read after a day")
	}
}

// 5.4: an uploaded row has its successor before it ends, and a fresh issued row beside a longer uploaded one is enough: one order
// per 45 days, not one per minute.
func TestUploadedRowGetsASuccessorAndAnIssuedOneBesideItIsEnough(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	h.addRow(certcheck.Wildcard, SourceUploaded, zoneSet, now.Add(-60*day), now.Add(30*day)) // past half
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if o := h.openOrders(); len(o) != 1 || o[0].Purpose != PurposeIssue {
		t.Fatalf("orders: %+v", o)
	}
	// The order done, a fresh issued row exists. A longer uploaded row beside it changes nothing.
	h.store.orders[0].State = OrderDone
	h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.addRow(certcheck.Wildcard, SourceUploaded, zoneSet, now, now.Add(300*day))
	for i := 0; i < 3; i++ {
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		h.clk.advance(time.Minute)
	}
	if len(h.openOrders()) != 0 {
		t.Fatal("a new order beside a fresh row")
	}
}

// A row that is being revoked does not count as the row in force: its successor is ordered.
func TestARevokedRowDoesNotCountForTheChoice(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.store.revs[r.ID] = &Revocation{CertID: r.ID, Reason: ReasonSuperseded, CreatedAt: now}
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if len(h.openOrders()) != 1 {
		t.Fatal("no order to replace the row that is being revoked")
	}
}

// 5.4: no order within 6 hours of a failed one of the set, unless a row of the set was revoked since.
func TestFailurePauseAndItsExceptionForARevocation(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.store.order(id).State = OrderFailed
	fin := h.clk.now()
	h.store.order(id).FinishedAt = &fin
	h.clk.advance(2 * time.Hour)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if len(h.openOrders()) != 0 {
		t.Fatal("an order inside the pause")
	}
	// A row of the set revoked since the failure lifts the pause.
	now := h.clk.now()
	rr := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now.Add(-day), now.Add(89*day))
	rr.State = "revoked"
	h.store.revs[rr.ID] = &Revocation{CertID: rr.ID, Reason: ReasonKeyCompromise, CreatedAt: now}
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if len(h.openOrders()) != 1 {
		t.Fatal("a revocation did not lift the pause")
	}
	// Without it, the pause ends after 6 hours.
	h2 := newHarness(t)
	h2.enable()
	id = h2.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h2.store.order(id).State = OrderFailed
	fin = h2.clk.now()
	h2.store.order(id).FinishedAt = &fin
	h2.clk.advance(7 * time.Hour)
	if err := h2.plan(); err != nil {
		t.Fatal(err)
	}
	if len(h2.openOrders()) != 1 {
		t.Fatal("no order after the pause")
	}
}

// A test order never stands in the way of a real order, and a real order's presence does not stop a test (3.2 item 2).
func TestATestOrderDoesNotBlockARealOne(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.queue(certcheck.Wildcard, PurposeTest, zoneSet)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	real := 0
	for _, o := range h.openOrders() {
		if o.Purpose != PurposeTest {
			real++
		}
	}
	if real != 1 {
		t.Fatalf("%d real orders", real)
	}
}

// The automatic host certificates are wanted only while their switch is on, and not at all after it is off.
func TestHostSetsFollowTheirSwitch(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoAdmin = true
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	kinds := map[certcheck.Kind]int{}
	for _, o := range h.openOrders() {
		kinds[o.Kind]++
	}
	if kinds[certcheck.Admin] != 1 || kinds[certcheck.Panel] != 0 || kinds[certcheck.Wildcard] != 1 {
		t.Fatalf("orders by kind: %v", kinds)
	}
}

// 5.4 alerts: expiring at a third left, critical at a sixth, closed once a row in force has life again. The chosen row decides,
// uploaded ones too.
func TestExpiryAlertsFollowTheChosenRow(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = false // the alerts are for rows, not for the gate
	now := h.clk.now()
	h.addRow(certcheck.Panel, SourceUploaded, []string{"panel.example.ir"}, now.Add(-62*day), now.Add(28*day)) // 28 of 90 left: under a third
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertExpiring, "panel") || h.store.hasAlert(AlertCritical, "panel") {
		t.Fatalf("alerts: %v", h.store.alerts)
	}
	h.clk.advance(15 * day) // 13 of 90 left: under a sixth
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertCritical, "panel") || h.store.hasAlert(AlertExpiring, "panel") {
		t.Fatalf("alerts: %v", h.store.alerts)
	}
	now = h.clk.now()
	h.addRow(certcheck.Panel, SourceUploaded, []string{"panel.example.ir"}, now, now.Add(90*day))
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertCritical, "panel") || h.store.hasAlert(AlertExpiring, "panel") {
		t.Fatalf("the alert outlived the renewal: %v", h.store.alerts)
	}
}

// cert_renew_failed opens after 24 hours of failures, and a done order closes it.
func TestRenewFailedAfterADayOfFailures(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.Enabled = false // the alert is about the orders that failed, and no new one may join them here
	mk := func(state OrderState, ago time.Duration) *Order {
		id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
		o := h.store.order(id)
		o.State, o.ErrorCode = state, CodeValidationFailed
		t := h.clk.now().Add(-ago)
		o.FinishedAt, o.CreatedAt = &t, t
		return o
	}
	mk(OrderFailed, 10*time.Hour)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertRenewFailed, "wildcard") {
		t.Fatal("alert after 10 hours")
	}
	mk(OrderFailed, 30*time.Hour)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertRenewFailed, "wildcard") {
		t.Fatal("no alert after 30 hours of failures")
	}
	mk(OrderDone, time.Hour)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertRenewFailed, "wildcard") {
		t.Fatal("the alert outlived a done order")
	}
}

// The alert key of a zone that is not the current one is wildcard_prev (6.6).
func TestAlertKeyOfAnotherLiveZone(t *testing.T) {
	d := Domains{CurrentZone: "a.example.ir"}
	if alertKey(certcheck.Wildcard, "a.example.ir", d) != "wildcard" || alertKey(certcheck.Wildcard, "b.example.ir", d) != "wildcard_prev" || alertKey(certcheck.Admin, "", d) != "admin" {
		t.Fatal("alert keys")
	}
}

// 5.6: cert_apply_late opens when the row the worker would pick is not the applied one for 26 hours, and closes when applied.
func TestApplyLate(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = false
	now := h.clk.now()
	r := h.addRow(certcheck.Panel, SourceUploaded, []string{"panel.example.ir"}, now, now.Add(90*day))
	h.clk.advance(25 * time.Hour)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertApplyLate, "panel") {
		t.Fatal("alert at 25 hours")
	}
	h.clk.advance(2 * time.Hour)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertApplyLate, "panel") {
		t.Fatal("no alert at 27 hours")
	}
	id := r.ID
	h.store.domains.AppliedPanelCert = &id
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertApplyLate, "panel") {
		t.Fatal("alert after the row was applied")
	}
}

// 5.4: an issued row past not_after is retired only when a later row that passes the check covers its names, or its names belong
// to no live zone or host.
func TestEndedRowsAreRetiredOnlyWhenSomethingCoversThem(t *testing.T) {
	t.Run("a successor covers it", func(t *testing.T) {
		h := newHarness(t)
		h.store.settings.Enabled = false
		now := h.clk.now()
		old := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now.Add(-100*day), now.Add(-10*day))
		h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		if old.State != "retired" {
			t.Fatalf("state %s", old.State)
		}
	})
	t.Run("nothing covers it", func(t *testing.T) {
		// A wrong panel clock (a year ahead) makes every row look ended: nothing that is still needed is retired.
		h := newHarness(t)
		h.store.settings.Enabled = false
		now := h.clk.now()
		r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
		h.clk.advance(365 * day)
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		if r.State != "active" {
			t.Fatal("a row that is still the only one for a live zone was retired")
		}
		h.clk.advance(-365 * day)
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		if r.State != "active" {
			t.Fatal("the row did not survive the clock coming back")
		}
	})
	t.Run("a zone that has ended", func(t *testing.T) {
		h := newHarness(t)
		h.store.settings.Enabled = false
		now := h.clk.now()
		r := h.addRow(certcheck.Wildcard, SourceIssued, certcheck.ZoneNames("gone.example.ir"), now.Add(-100*day), now.Add(-10*day))
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		if r.State != "retired" {
			t.Fatalf("state %s", r.State)
		}
	})
	t.Run("an uploaded row is never retired by the worker", func(t *testing.T) {
		h := newHarness(t)
		h.store.settings.Enabled = false
		now := h.clk.now()
		r := h.addRow(certcheck.Wildcard, SourceUploaded, certcheck.ZoneNames("gone.example.ir"), now.Add(-100*day), now.Add(-10*day))
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		if r.State != "active" {
			t.Fatal("the worker retired an uploaded row, which it has no grant to do")
		}
	})
}

// A panel row issued or uploaded for the panel host alone does not satisfy the panel's name set: the certificate is ordered again
// with the claim host, which would otherwise have none once `ctrlz domain-apply` installed a later panel-only row.
func TestAPanelRowWithoutTheClaimHostIsOrderedAgain(t *testing.T) {
	for _, c := range []struct {
		name  string
		names []string
		want  int
	}{
		{"panel host alone", []string{"panel.example.ir"}, 1},
		{"both hosts", panelNames(), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			h.store.settings.AutoPanel = true
			now := h.clk.now()
			h.store.caaSeen[certcheck.Panel] = &now
			h.addRow(certcheck.Panel, SourceIssued, c.names, now, now.Add(90*day))
			if err := h.plan(); err != nil {
				t.Fatal(err)
			}
			got := 0
			orders, _ := h.store.RecentOrders(t0ctx, now.Add(-day))
			for _, o := range orders {
				if o.Kind == certcheck.Panel {
					got++
					if !sameNames(o.Names, panelNames()) {
						t.Errorf("the order names %v", o.Names)
					}
				}
			}
			if got != c.want {
				t.Errorf("%d panel orders, want %d", got, c.want)
			}
		})
	}
}

// The claim host has its own alert where its certificate differs from the panel's: an upload for both hosts that ends behind a
// later panel-only row, or no certificate at all for it while the panel has one. Without it every claim link fails on TLS while
// the panel looks valid.
func TestTheClaimHostLeftWithoutACertificateRaisesAnAlert(t *testing.T) {
	h := newHarness(t)
	h.enable()
	step := func() {
		t.Helper()
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
	}
	step()
	if h.store.hasAlert(AlertCritical, "claim") {
		t.Fatal("an alert with no certificate of either host: the server is on its own pair or the private CA")
	}
	now := h.clk.now()
	both := h.addRow(certcheck.Panel, SourceUploaded, panelNames(), now.Add(-80*day), now.Add(10*day))
	step()
	if !h.store.hasAlert(AlertCritical, "panel") || h.store.hasAlert(AlertCritical, "claim") {
		t.Fatalf("one row for both hosts is the panel's alert alone: %v", h.store.alerts)
	}
	h.addRow(certcheck.Panel, SourceUploaded, []string{"panel.example.ir"}, now, now.Add(90*day))
	step()
	if h.store.hasAlert(AlertCritical, "panel") || !h.store.hasAlert(AlertCritical, "claim") {
		t.Fatalf("the claim host's own row is near its end: %v", h.store.alerts)
	}
	h.clk.advance(11 * day) // the two-name row ends
	step()
	if !h.store.hasAlert(AlertCritical, "claim") {
		t.Fatalf("the claim host has no certificate and nothing says so (row %s ended): %v", both.ID, h.store.alerts)
	}
	both.State = "retired"
	step()
	if !h.store.hasAlert(AlertCritical, "claim") {
		t.Fatalf("with the ended row gone the panel is covered and the claim host is not: %v", h.store.alerts)
	}
	h.addRow(certcheck.Panel, SourceIssued, panelNames(), h.clk.now(), h.clk.now().Add(90*day))
	step()
	if h.store.hasAlert(AlertCritical, "claim") {
		t.Fatalf("covered again: %v", h.store.alerts)
	}
}
