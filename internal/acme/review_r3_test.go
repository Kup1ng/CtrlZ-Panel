package acme

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// Tests of the findings of review round 3 of O6.

// O6-r3-1: an error before the CA was asked holds nothing. The order is taken again at the next Tick.
func TestAnErrorBeforeTheCADoesNotHoldTheOrder(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.store.failListAccounts = errors.New("deadlock detected")
	if err := h.process(true); err == nil {
		t.Fatal("the store error was swallowed")
	}
	if o := h.orderState(id); o.NextTryAt.After(h.clk.now()) {
		t.Fatalf("an order the CA never saw is held until %v", o.NextTryAt)
	}
	h.store.failListAccounts = nil
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.obtained) != 1 {
		t.Fatalf("the order was not run at the next pass: %d asks", len(h.conn.obtained))
	}
}

// O6-r3-1: a waiting_node order whose alert could not be raised keeps its hour, and is not pulled forward to 15 minutes.
func TestAFailedRaiseKeepsTheWaitingNodeRetry(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.store.failRaise = errors.New("connection reset")
	defer h.runClock(30 * time.Second)()
	if err := h.process(false); err == nil {
		t.Fatal("the failed raise was swallowed")
	}
	o := h.orderState(id)
	if o.State != OrderWaitingNode || !o.NextTryAt.After(h.clk.now().Add(WaitingRetry-6*time.Minute)) {
		t.Fatalf("order %+v", o)
	}
}

// O6-r3-2: a missing intake key is its own code, not the one of a queued test without a staging account.
func TestAMissingIntakeKeyHasItsOwnCode(t *testing.T) {
	if CodeIntakeMissing == CodeNotReady {
		t.Fatal("the codes are the same")
	}
}

// O6-r3-3: the first failure after issuance is marked in the row, so a worker that restarts between the two tries still ends
// the order at the second, and the CA is asked twice and no more.
func TestTheRetryAfterIssueSurvivesARestart(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.store.failFinish = errors.New("permission denied")
	if err := h.process(true); err == nil {
		t.Fatal("no error from the first failure")
	}
	if o := h.orderState(id); o.ErrorCode != CodeResultInvalid || o.ErrorDetail != detailIssued || !o.NextTryAt.After(h.clk.now()) {
		t.Fatalf("the first failure is not marked and held: %+v", o)
	}
	// A restart: the count in memory is gone, the order is reset to queued and the hold is over.
	h.iss.afterIssue = map[uuid.UUID]int{}
	_ = h.store.ResetStuck(context.Background())
	h.clk.advance(OrderRetry + time.Minute)
	_ = h.process(true)
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeResultInvalid {
		t.Fatalf("the order after the second failure: %+v", o)
	}
	if len(h.conn.obtained) != 2 {
		t.Fatalf("the CA was asked %d times", len(h.conn.obtained))
	}
}

// O6-r3-3: a set whose order failed after the CA issued gets no new order from the planner for a week, and the alert is
// raised at once. A revocation of a row of the set lifts the pause, as it lifts the one of 6 hours.
func TestNoNewOrderForAWeekAfterAFailureAfterIssue(t *testing.T) {
	mk := func() (*harness, *Order) {
		h := newHarness(t)
		h.enable()
		id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
		o := h.store.order(id)
		fin := h.clk.now()
		o.State, o.ErrorCode, o.FinishedAt = OrderFailed, CodeResultInvalid, &fin
		return h, o
	}
	h, _ := mk()
	h.clk.advance(7 * time.Hour) // past the pause of 6 hours
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if len(h.openOrders()) != 0 {
		t.Fatal("a new order 7 hours after a failure that cost a certificate")
	}
	if !h.store.hasAlert(AlertRenewFailed, "wildcard") {
		t.Fatal("no cert_renew_failed at once for acme_result_invalid")
	}
	h.clk.advance(6 * day)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if len(h.openOrders()) != 0 {
		t.Fatal("a new order inside the week")
	}
	h.clk.advance(2 * day)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if len(h.openOrders()) != 1 {
		t.Fatal("no order after the week")
	}

	h, _ = mk()
	h.clk.advance(7 * time.Hour)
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
}
