package acme

import (
	"context"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

func (h *harness) revoke(r *CertRow, reason RevokeReason) {
	h.store.revs[r.ID] = &Revocation{CertID: r.ID, Reason: reason, CreatedAt: h.clk.now(), NextTryAt: h.clk.now()}
}

func (h *harness) revStep() error {
	st, _ := h.store.Settings(context.Background())
	return h.iss.processRevocations(context.Background(), st)
}

// 5.5: with no newer row the CA is asked one hour after the request, not before.
func TestRevocationWaitsAnHourForANewerRow(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(r, ReasonSuperseded)
	h.clk.advance(59 * time.Minute)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 0 || !h.store.hasAlert(AlertRevokePending, "wildcard") {
		t.Fatalf("asked early (%d) or no alert (%v)", len(h.conn.revoked), h.store.alerts)
	}
	h.clk.advance(2 * time.Minute)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 1 || r.State != "revoked" || h.store.revs[r.ID].DoneAt == nil {
		t.Fatalf("revoked %d, state %s, rev %+v", len(h.conn.revoked), r.State, h.store.revs[r.ID])
	}
	if h.store.hasAlert(AlertRevokePending, "wildcard") {
		t.Fatal("the alert outlived the revocation")
	}
}

// With a newer row outside certificate_revocations that covers the names, the CA is asked at once.
func TestRevocationIsAskedAtOnceWhenANewerRowCoversTheNames(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	old := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now.Add(-30*day), now.Add(60*day))
	h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(old, ReasonSuperseded)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 1 {
		t.Fatal("not asked with a newer row in place")
	}
}

// A newer row that is itself being revoked is not a successor.
func TestANewerRowThatIsBeingRevokedIsNoSuccessor(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	old := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now.Add(-30*day), now.Add(60*day))
	newer := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(old, ReasonKeyCompromise)
	h.revoke(newer, ReasonKeyCompromise)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 0 {
		t.Fatal("asked although both rows are being revoked and no successor exists")
	}
}

// Only the CA's answer ends it. An unreachable CA is asked again every 6 hours, across a restart, with the alert open.
func TestRevocationRetriesEverySixHoursAcrossARestart(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(r, ReasonCessation)
	h.clk.advance(2 * time.Hour)
	h.conn.revokeErr = &CAError{Kind: FailUnreachable}
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	rv := h.store.revs[r.ID]
	if rv.DoneAt != nil || r.State != "active" || rv.ErrorCode != CodeUnreachable || !rv.NextTryAt.Equal(h.clk.now().Add(RevokeRetry)) {
		t.Fatalf("revocation: %+v, state %s", rv, r.State)
	}
	// A restart: a new Issuer over the same store keeps the schedule, because it is in the row.
	h2 := *h
	iss, err := New(Config{Store: h.store, Connector: h.conn, Sealer: h.sealer, Now: h.clk.now, Roots: h.ca.pool})
	if err != nil {
		t.Fatal(err)
	}
	h2.iss = iss
	h.clk.advance(5 * time.Hour)
	h.conn.revokeErr = nil
	if err := h2.revStep(); err != nil || len(h.conn.revoked) != 0 {
		t.Fatalf("asked before the 6 hours: %v %d", err, len(h.conn.revoked))
	}
	h.clk.advance(2 * time.Hour)
	if err := h2.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 1 || h.store.revs[r.ID].DoneAt == nil || r.State != "revoked" {
		t.Fatal("not revoked after the retry")
	}
}

func TestAlreadyRevokedEndsIt(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(r, ReasonSuperseded)
	h.clk.advance(2 * time.Hour)
	h.conn.revokeErr = &CAError{Kind: FailAlreadyRevoked}
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if r.State != "revoked" || h.store.revs[r.ID].DoneAt == nil {
		t.Fatal("alreadyRevoked did not end it")
	}
}

// A refusal whose Date header is past the row's not_after ends it; a refusal with no such date does not.
func TestRefusalAfterNotAfterEndsItAndAnyOtherRefusalDoesNot(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(r, ReasonSuperseded)
	h.clk.advance(2 * time.Hour)
	h.conn.revokeErr = &CAError{Kind: FailRefused, CADate: now.Add(91 * day)}
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.revs[r.ID].DoneAt == nil {
		t.Fatal("a refusal after not_after did not end it")
	}

	h2 := newHarness(t)
	h2.enable()
	now = h2.clk.now()
	r2 := h2.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h2.revoke(r2, ReasonSuperseded)
	h2.clk.advance(2 * time.Hour)
	h2.conn.revokeErr = &CAError{Kind: FailRefused, CADate: now.Add(2 * day)}
	if err := h2.revStep(); err != nil {
		t.Fatal(err)
	}
	if h2.store.revs[r2.ID].DoneAt != nil {
		t.Fatal("a refusal before not_after ended it")
	}
	h2.conn.revokeErr = &CAError{Kind: FailRefused}
	h2.clk.advance(7 * time.Hour)
	if err := h2.revStep(); err != nil {
		t.Fatal(err)
	}
	if h2.store.revs[r2.ID].DoneAt != nil {
		t.Fatal("a refusal with no Date ended it")
	}
}

// A revocation still runs behind a closed gate, with the account of the row's CA.
func TestRevocationRunsBehindAClosedGate(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.Enabled = false
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(r, ReasonSuperseded)
	h.clk.advance(2 * time.Hour)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 1 {
		t.Fatal("the gate stopped a revocation")
	}
}

// A row whose account is not ready is tried again later and the alert stays.
func TestRevocationWithoutAReadyAccountWaits(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.accounts[LetsEncrypt].State = AccountNew
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
	h.revoke(r, ReasonSuperseded)
	h.clk.advance(2 * time.Hour)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 0 || h.store.revs[r.ID].DoneAt != nil || !h.store.hasAlert(AlertRevokePending, "wildcard") {
		t.Fatal("a revocation without an account was ended or dropped its alert")
	}
}

// No CA is asked for an uploaded row. It is done when the admin retires it.
func TestUploadedRowIsDoneWhenRetiredAndNeverSentToTheCA(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Panel, SourceUploaded, []string{"panel.example.ir"}, now, now.Add(90*day))
	h.revoke(r, ReasonKeyCompromise)
	h.clk.advance(3 * time.Hour)
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.revoked) != 0 || h.store.revs[r.ID].DoneAt != nil || !h.store.hasAlert(AlertRevokePending, "panel") {
		t.Fatal("an uploaded row was sent to the CA, ended early or lost its alert")
	}
	r.State = "retired"
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.revs[r.ID].DoneAt == nil || h.store.hasAlert(AlertRevokePending, "panel") || len(h.conn.revoked) != 0 {
		t.Fatal("retiring the uploaded row did not end its revocation")
	}
}
