package acme

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// Tests of the findings of review round 1 of O6 that no other test file is the natural home of.

// O6-r1-9: an order that is held (a CAA query with no answer) must not stand in front of the orders behind it.
func TestAHeldOrderDoesNotBlockTheQueue(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoPanel = true
	h.caa.err = ErrNoAnswer
	panel := h.queue(certcheck.Panel, PurposeIssue, []string{"panel.example.ir"})
	h.clk.advance(time.Second)
	wild := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	for range 2 {
		if err := h.process(true); err != nil {
			t.Fatal(err)
		}
	}
	if o := h.orderState(wild); o.State != OrderDone {
		t.Fatalf("the wildcard order behind a held host order is %s", o.State)
	}
	if o := h.orderState(panel); o.State != OrderQueued || !o.NextTryAt.After(h.clk.now()) {
		t.Fatalf("the held order: %+v", o)
	}
	// It is taken again when the hold ends and the CAA answer is there.
	h.caa.err = nil
	h.caa.sets["panel.example.ir"] = []CAARecord{
		{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.test/acct/letsencrypt"},
		{Tag: "issuewild", Value: ";"},
	}
	now := h.clk.now()
	h.store.caaSeen[certcheck.Panel] = &now
	h.clk.advance(CAAUntilSeen + time.Second)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(panel); o.State != OrderDone {
		t.Fatalf("the held order after its hold: %+v", o)
	}
}

// A closed gate holds an order the same way, so a test order (which needs only staging) is not stuck behind it.
func TestAClosedGateDoesNotBlockATestOrder(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.accounts[LetsEncrypt].State = AccountTerms // the chosen CA's account is not ready; staging's is
	h.queue(certcheck.Wildcard, PurposeRenew, zoneSet)
	h.clk.advance(time.Second)
	test := h.queue(certcheck.Wildcard, PurposeTest, zoneSet)
	for range 2 {
		if err := h.process(true); err != nil {
			t.Fatal(err)
		}
	}
	if o := h.orderState(test); o.State != OrderDone {
		t.Fatalf("the test order behind a closed gate is %s", o.State)
	}
}

// O6-r1-2: with no live zone a host's challenge has nowhere to go, so the order waits instead of writing a row nobody answers.
func TestAHostOrderWithNoLiveZoneWaits(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoAdmin = true
	h.store.domains.CurrentZone = ""
	h.caa.sets["admin.example.ir"] = []CAARecord{
		{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.test/acct/letsencrypt"},
		{Tag: "issuewild", Value: ";"},
	}
	id := h.queue(certcheck.Admin, PurposeIssue, []string{"admin.example.ir"})
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderQueued || len(h.conn.obtained) != 0 || len(h.store.challenge) != 0 {
		t.Fatalf("order %+v, obtained %d", o, len(h.conn.obtained))
	}
}

// O6-r1-4: a store error after the CA issued must not leave the order in validating for good. The next Tick puts it back in the
// queue and the order completes.
func TestAStoreErrorAfterTheCAIssuedDoesNotStrandTheOrder(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.store.failFinish = errors.New("deadlock detected")
	if err := h.process(true); err == nil {
		t.Fatal("the store error was swallowed")
	}
	if s := h.orderState(id).State; s != OrderValidating && s != OrderPresenting {
		t.Fatalf("setup: the order is %s", s)
	}
	h.store.failFinish = nil
	if err := h.tick(); err != nil || len(h.conn.obtained) != 1 {
		t.Fatalf("the order was taken again at once (%v, %d)", err, len(h.conn.obtained))
	}
	h.clk.advance(OrderRetry)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderDone {
		t.Fatalf("the order after the next tick: %+v", o)
	}
}

// O6-r1-6: an order that waits for longer than the window of RecentOrders is still open: its alert stays and no second order is
// made for the same names.
func TestAnOldWaitingOrderKeepsItsAlertAndIsNotDuplicated(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	o := h.store.order(id)
	o.State, o.ErrorCode, o.NextTryAt = OrderWaitingNode, CodeNodesNotReady, h.clk.now().Add(100*24*time.Hour)
	h.clk.advance(8 * 24 * time.Hour)
	if err := h.iss.plan(context.Background(), h.store.settings); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertWaitingNode, "wildcard") {
		t.Fatal("the alert of a waiting order closed with the window")
	}
	if len(h.store.orders) != 1 {
		t.Fatalf("a second order was made for the same names: %d", len(h.store.orders))
	}
}

// O6-r1-7: an issued row that the admin retired while its revocation was pending is still revoked at the CA, because the
// reason may be a stolen key. A row missing from the read ends nothing either.
func TestARetiredIssuedRowIsStillRevokedAtTheCA(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(r, ReasonKeyCompromise)
	r.State = "retired"
	h.clk.advance(2 * time.Hour)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 1 || h.store.revs[r.ID].DoneAt == nil {
		t.Fatalf("the CA was not asked: revoked %d, rev %+v", len(h.conn.revoked), h.store.revs[r.ID])
	}
}

func TestARevocationWhoseRowIsNotInTheReadStaysPending(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(r, ReasonKeyCompromise)
	h.store.certs = nil // the capped read does not return it
	h.clk.advance(2 * time.Hour)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.revs[r.ID].DoneAt != nil || len(h.conn.revoked) != 0 {
		t.Fatal("a revocation ended without the CA")
	}
}

// O6-r1-3, O6-r1-5, O6-r1-11, O6-r1-12: a lost account that is registered again stays failed until the CA registered it, and
// registers only against the terms the admin accepted.
func TestALostAccountThatFailsToRegisterStaysLostAndIsNeverDeactivated(t *testing.T) {
	h := newHarness(t)
	h.enable()
	other := newHarness(t)
	h.iss.cfg.Sealer = other.sealer
	h.iss.cfg.Roots = h.ca.pool
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if a := acct(h, LetsEncrypt); a.State != AccountFailed {
		t.Fatalf("setup: %+v", a)
	}
	h.iss.cfg.Sealer = h.sealer
	// Lost for good under the sealer the worker runs with: no key. The admin accepts what the CA publishes.
	cur := h.conn.dir[LetsEncrypt].TermsURL
	h.store.accounts[LetsEncrypt].TermsURL, h.store.accounts[LetsEncrypt].AcceptedTermsURL = cur, cur
	h.conn.registerErr = &CAError{Kind: FailUnreachable}
	for range 2 {
		if err := h.tick(); err != nil {
			t.Fatal(err)
		}
		h.clk.advance(20 * time.Minute)
	}
	a := acct(h, LetsEncrypt)
	if a.State != AccountFailed || a.DeactivateRequested == nil || a.AcceptedTermsURL != cur {
		t.Fatalf("a failed re-registration changed the account: %+v", a)
	}
	if h.conn.deactCalls != 0 {
		t.Fatal("the pending deactivation of the old account ran with the new key")
	}
	ct := append([]byte(nil), a.KeyCT...)
	if len(ct) == 0 {
		t.Fatal("the new key was not kept")
	}
	h.conn.registerErr = nil
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	a = acct(h, LetsEncrypt)
	if a.State != AccountReady || a.DeactivateRequested != nil || len(h.conn.registered) != 1 {
		t.Fatalf("account after the CA came back: %+v", a)
	}
	if string(a.KeyCT) != string(ct) {
		t.Fatal("the key kept before the CA was asked was replaced")
	}
}

func TestRegistrationNeverAgreesToTermsTheAdminDidNotAccept(t *testing.T) {
	h := newHarness(t)
	h.enable()
	a := h.store.accounts[LetsEncrypt]
	a.State, a.KeyCT, a.KidURL = AccountTerms, nil, ""
	a.TermsURL, a.AcceptedTermsURL = "https://le.test/terms-v0", "https://le.test/terms-v0" // accepted, then the CA moved on
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	got := acct(h, LetsEncrypt)
	if len(h.conn.registered) != 0 || got.State != AccountTerms || got.AcceptedTermsURL != "" || got.TermsURL != h.conn.dir[LetsEncrypt].TermsURL {
		t.Fatalf("registered %d, account %+v", len(h.conn.registered), got)
	}
}
