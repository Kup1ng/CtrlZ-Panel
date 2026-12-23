package acme

import (
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
)

// Tests of the findings of review round 2 of O6.

// O6-r2-3: a failure that persists after the CA issued must not issue a certificate at every Tick. The order is held between
// tries and ends after the second one.
func TestAPersistentFailureAfterIssueIsHeldAndEnds(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.store.failFinish = errors.New("constraint violation")
	for range 3 { // Ticks 5 s apart: only the first one reaches the CA
		if err := h.tick(); err == nil && len(h.conn.obtained) == 0 {
			t.Fatal("the first tick did nothing")
		}
		h.clk.advance(5 * time.Second)
	}
	if len(h.conn.obtained) != 1 {
		t.Fatalf("the CA was asked %d times inside the hold", len(h.conn.obtained))
	}
	h.clk.advance(OrderRetry)
	_ = h.tick()
	if len(h.conn.obtained) != 2 {
		t.Fatalf("the retry after the hold: %d asks", len(h.conn.obtained))
	}
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeResultInvalid {
		t.Fatalf("the order after the second failure: %+v", o)
	}
	h.clk.advance(OrderRetry)
	_ = h.tick()
	if len(h.conn.obtained) != 2 {
		t.Fatalf("an ended order was asked again: %d", len(h.conn.obtained))
	}
}

// O6-r2-3: a worker with no intake key for the kind of an order finds out before the CA is asked, not after it has issued.
func TestAMissingIntakeKeyFailsTheOrderBeforeTheCA(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.iss.cfg.WebIntake = intakeseal.PublicKey{} // a key file that was never mounted
	h.store.settings.AutoPanel = true
	h.caa.sets["panel.example.ir"] = []CAARecord{
		{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.test/acct/letsencrypt"},
		{Tag: "issuewild", Value: ";"},
	}
	id := h.queue(certcheck.Panel, PurposeIssue, []string{"panel.example.ir"})
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeIntakeMissing || len(h.conn.obtained) != 0 {
		t.Fatalf("order %+v, obtained %d", o, len(h.conn.obtained))
	}
}

// O6-r2-2: the end-of-life rule of 5.5 reads the CA's clock for any answer about the certificate, not only a plain refusal, so
// an `unauthorized` (a validation failure here) or an account-class answer to an expired row does not retry for ever.
func TestAnyAnswerAboutAnExpiredRowEndsItsRevocation(t *testing.T) {
	for name, kind := range map[string]FailKind{"validation": FailValidation, "account mismatch": FailAccountMismatch, "terms": FailTermsNeeded} {
		h := newHarness(t)
		h.enable()
		now := h.clk.now()
		r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
		h.revoke(r, ReasonSuperseded)
		h.clk.advance(2 * time.Hour)
		h.conn.revokeErr = &CAError{Kind: kind, CADate: now.Add(91 * day)}
		if err := h.revStep(); err != nil {
			t.Fatal(err)
		}
		if h.store.revs[r.ID].DoneAt == nil {
			t.Errorf("%s: an answer after not_after did not end the revocation", name)
		}
	}
	for name, kind := range map[string]FailKind{"unreachable": FailUnreachable, "rate limited": FailRateLimited} {
		h := newHarness(t)
		h.enable()
		now := h.clk.now()
		r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
		h.revoke(r, ReasonSuperseded)
		h.clk.advance(2 * time.Hour)
		h.conn.revokeErr = &CAError{Kind: kind, CADate: now.Add(91 * day)}
		if err := h.revStep(); err != nil {
			t.Fatal(err)
		}
		if h.store.revs[r.ID].DoneAt != nil {
			t.Errorf("%s: an outage ended the revocation", name)
		}
	}
}
