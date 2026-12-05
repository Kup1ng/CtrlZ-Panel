package acme

import (
	"bytes"
	"log/slog"
	"strings"

	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// Tests of the findings of review round 4 of O6.

// O6-r1-1.1 and O6-r1-2.3: the pause after a failure past issuance counts from the end of the order, and the planner must
// see the order for all of it. An order held for days ends long after it was created, and one created more than 7 days ago
// can still fail today.
func TestThePauseAfterIssueCountsFromTheEndOfAHeldOrder(t *testing.T) {
	for _, tc := range []struct {
		name          string
		createdAgo    time.Duration // when the order was created, before the failure
		checkAt       time.Duration // after the failure, still inside the pause
		afterThePause time.Duration
	}{
		{"held two days", 2 * day, 6 * day, 7*day + time.Hour},
		{"created over a week before it failed", 8 * day, 6*day + 23*time.Hour, 7*day + time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
			o := h.store.order(id)
			failed := h.clk.now()
			o.CreatedAt = failed.Add(-tc.createdAgo)
			o.State, o.ErrorCode, o.FinishedAt = OrderFailed, CodeResultInvalid, &failed
			h.clk.advance(tc.checkAt)
			if err := h.plan(); err != nil {
				t.Fatal(err)
			}
			if len(h.openOrders()) != 0 {
				t.Fatal("a new order inside the pause of the failure that cost a certificate")
			}
			h.clk.advance(tc.afterThePause - tc.checkAt)
			if err := h.plan(); err != nil {
				t.Fatal(err)
			}
			if len(h.openOrders()) != 1 {
				t.Fatal("no order after the pause")
			}
		})
	}
}

// O6-r1-1.2 and O6-r1-2.1: an error after FinishOrder committed leaves the done order as it is. The certificate is stored, so
// nothing marks the order as lost and no renewal failure is raised, with or without the mark of an earlier attempt.
func TestAnErrorAfterTheOrderIsDoneMarksNothing(t *testing.T) {
	for _, marked := range []bool{false, true} {
		h := newHarness(t)
		h.enable()
		id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
		if marked {
			o := h.store.order(id)
			o.ErrorCode, o.ErrorDetail = CodeResultInvalid, detailIssued
		}
		closeErr := errors.New("connection reset")
		h.store.failClose = closeErr
		err := h.process(true)
		if !errors.Is(err, closeErr) {
			t.Fatalf("marked=%v: the error of Close was lost: %v", marked, err)
		}
		if errors.Is(err, ErrOrderEnded) {
			t.Fatalf("marked=%v: the done order was written again: %v", marked, err)
		}
		o := h.orderState(id)
		if o.State != OrderDone || o.CertID == nil {
			t.Fatalf("marked=%v: the order is not done with its certificate: %+v", marked, o)
		}
		if !marked && (o.ErrorCode != "" || o.ErrorDetail != "" || !o.NextTryAt.Before(h.clk.now().Add(time.Minute))) {
			t.Fatalf("a done order carries a mark: %+v", o)
		}
		if len(h.conn.obtained) != 1 || h.store.activeIssued(certcheck.Wildcard) != 1 {
			t.Fatalf("marked=%v: the CA was asked %d times, %d rows", marked, len(h.conn.obtained), h.store.activeIssued(certcheck.Wildcard))
		}
		h.store.failClose = nil
		h.clk.advance(2 * time.Minute)
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		if h.store.hasAlert(AlertRenewFailed, "wildcard") {
			t.Fatalf("marked=%v: cert_renew_failed for a stored certificate", marked)
		}
	}
}

// O6-r1-2.2: a shutdown or a lost lease that lands after the CA issued does not stop the store writes. The certificate is
// stored and the order is done, so a restart does not ask the CA again.
func TestACancelAfterTheCAIssuedStillStoresTheCertificate(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.honorCtx = true
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	err := h.withHub(true, func(ctx context.Context) error {
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		h.conn.afterObtain = cancel
		st, serr := h.store.Settings(cctx)
		if serr != nil {
			return serr
		}
		return h.iss.processOrder(cctx, st)
	})
	if err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderDone || o.CertID == nil {
		t.Fatalf("the issued certificate was not stored: %+v", o)
	}
}

// O6-r1-2.2: the same cancel with a store error marks the order, so a restart waits the hold instead of asking at once.
func TestACancelAfterIssueStillMarksAFailedStore(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.honorCtx = true
	h.store.failFinish = errors.New("deadlock detected")
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	_ = h.withHub(true, func(ctx context.Context) error {
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		h.conn.afterObtain = cancel
		st, _ := h.store.Settings(cctx)
		return h.iss.processOrder(cctx, st)
	})
	o := h.orderState(id)
	if o.ErrorCode != CodeResultInvalid || o.ErrorDetail != detailIssued || !o.NextTryAt.After(h.clk.now()) {
		t.Fatalf("the mark was not written under the cancel: %+v", o)
	}
}

// O6-r2-1.1 and O6-r2-2.1: a FinishOrder that stalls until the grace ends must not take the mark and the hold with it. The
// mark has its own grace, so the next pass finds a hold and does not ask the CA for a second certificate.
func TestAStalledFinishStillWritesTheMarkAndHold(t *testing.T) {
	old := storeGrace
	storeGrace = 200 * time.Millisecond
	t.Cleanup(func() { storeGrace = old })
	h := newHarness(t)
	h.enable()
	h.store.honorCtx = true
	h.store.blockFinish = true
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	_ = h.withHub(true, func(ctx context.Context) error {
		st, _ := h.store.Settings(ctx)
		return h.iss.processOrder(ctx, st)
	})
	o := h.orderState(id)
	if o.ErrorCode != CodeResultInvalid || o.ErrorDetail != detailIssued || !o.NextTryAt.After(h.clk.now()) {
		t.Fatalf("the mark and hold were not written after a stalled FinishOrder: %+v", o)
	}
}

// O6-r1-2.1: after two certificates the count in memory alone stops a third. The end write of the second failure fails (a
// database that was away), the row keeps the hold of the first mark (long past), a reset sends the order back to the queue,
// and the next pass must end it without asking the CA.
func TestTheCountRefusesAThirdCertificateWhenTheEndWriteFailed(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.store.failFinish = errors.New("permission denied")
	_ = h.process(true) // first certificate, marked and held
	_ = h.store.ResetStuck(context.Background())
	h.clk.advance(OrderRetry + time.Minute)
	h.store.failEnd = errors.New("connection refused")
	_ = h.process(true) // second certificate; the end is not written
	if o := h.orderState(id); o.State == OrderFailed {
		t.Fatalf("the end was written although the write failed: %+v", o)
	}
	if len(h.conn.obtained) != 2 {
		t.Fatalf("the CA was asked %d times before the outage", len(h.conn.obtained))
	}
	_ = h.store.ResetStuck(context.Background())
	_ = h.process(true)
	if len(h.conn.obtained) != 2 {
		t.Fatalf("a third certificate was asked for: %d calls", len(h.conn.obtained))
	}
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeResultInvalid {
		t.Fatalf("the order was not ended on the next pass: %+v", o)
	}
	if _, kept := h.iss.afterIssue[id]; kept {
		t.Fatal("the count outlived the end of the order")
	}
}

// O6-r1-2.4: an order that the store reports as already ended leaves no entry behind.
func TestTheCountIsDroppedWhenTheOrderHadAlreadyEnded(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.iss.afterIssue[id] = 1
	h.store.mu.Lock()
	h.store.order(id).State = OrderFailed
	h.store.mu.Unlock()
	o := h.orderState(id)
	err := h.iss.fail(context.Background(), o, CodeResultInvalid, detailIssued)
	if !errors.Is(err, ErrOrderEnded) {
		t.Fatalf("fail on an ended order: %v", err)
	}
	if _, kept := h.iss.afterIssue[id]; kept {
		t.Fatal("the entry stayed for an ended order")
	}
}

// O6-r1-2.3: a cancel that lands while the alert is closed after FinishOrder committed logs that the certificate is stored,
// not that a store write failed.
func TestTheAfterCancelLogNamesTheRightCase(t *testing.T) {
	var buf bytes.Buffer
	h := newHarness(t)
	h.iss.cfg.Log = slog.New(slog.NewTextHandler(&buf, nil))
	h.enable()
	h.store.failClose = errors.New("connection refused")
	h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	_ = h.withHub(true, func(ctx context.Context) error {
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		h.conn.afterObtain = cancel
		st, _ := h.store.Settings(cctx)
		return h.iss.processOrder(cctx, st)
	})
	if !strings.Contains(buf.String(), "certificate is stored") || strings.Contains(buf.String(), "store write failed") {
		t.Fatalf("log: %q", buf.String())
	}
}
