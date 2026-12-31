package acme

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// 5.10 item 5: with the switch off nothing that no person asked for goes to a CA, whatever state the accounts and rows are in.
// Catches: wantsDirectory without the switch, a registration that runs on an acceptance alone, and the daily reads of changed
// terms or ARI.
func TestSwitchOffAsksNoCA(t *testing.T) {
	h := newHarness(t)
	h.readyAccount(LetsEncrypt) // ready: its terms would be compared daily and the ARI of its rows read
	now := h.clk.now()
	h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(200*day))
	staging := h.store.accounts[LetsEncryptStaging]
	staging.State, staging.TermsURL, staging.AcceptedTermsURL = AccountTerms, "https://le-staging.test/terms-v1", "https://le-staging.test/terms-v1"
	for range 3 {
		if err := h.tick(); err != nil {
			t.Fatal(err)
		}
		h.clk.advance(25 * time.Hour)
	}
	if h.conn.dirAsks != 0 || h.conn.sessions != 0 || len(h.conn.registered) != 0 {
		t.Fatalf("with the switch off: %d directory reads, %d sessions, registered %v", h.conn.dirAsks, h.conn.sessions, h.conn.registered)
	}
	// The same rows with the switch on are asked about, so the pass above had something to do.
	h.store.settings.Enabled = true
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.conn.dirAsks == 0 || h.conn.sessions == 0 || len(h.conn.registered) != 1 {
		t.Fatalf("with the switch on: %d directory reads, %d sessions, registered %v", h.conn.dirAsks, h.conn.sessions, h.conn.registered)
	}
}

// What a person asked for runs whatever the switch says: a deactivation and a revocation (5.10 item 5; a test order is
// TestTestOrderUsesStagingAndInsertsNothing). Catches: a gate on the switch put above either.
func TestDeactivationAndRevocationRunWithTheSwitchOff(t *testing.T) {
	h := newHarness(t)
	h.readyAccount(LetsEncrypt)
	h.readyAccount(LetsEncryptStaging)
	req := h.clk.now()
	h.store.accounts[LetsEncryptStaging].DeactivateRequested = &req
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(200*day))
	h.revoke(r, ReasonKeyCompromise)
	h.clk.advance(RevokeAfter + time.Minute)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.conn.deactCalls != 1 || len(h.conn.revoked) != 1 {
		t.Fatalf("deactivations %d, revocations %d", h.conn.deactCalls, len(h.conn.revoked))
	}
}

// 5.10 item 6: cert_critical does not end when the certificate does. Catches: closing it whenever Choose picks nothing, and
// keeping it for a row the admin retired.
func TestCriticalStaysWhenTheCertificateEnds(t *testing.T) {
	h := newHarness(t)
	now := h.clk.now()
	r := h.addRow(certcheck.Panel, SourceUploaded, []string{"panel.example.ir"}, now.Add(-80*day), now.Add(10*day))
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertCritical, "panel") {
		t.Fatalf("setup: %v", h.store.alerts)
	}
	h.clk.advance(11 * day)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertCritical, "panel") || h.store.hasAlert(AlertExpiring, "panel") {
		t.Fatalf("after the end: %v", h.store.alerts)
	}
	r.State = "retired"
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertCritical, "panel") {
		t.Fatalf("the alert outlived the retired row: %v", h.store.alerts)
	}
}

// 5.10 item 6: a key that no name set has any more has its open alerts closed, at the start of a run and when the sets
// change. Catches: closeGone gone, run once only, or closing the keys that still have a set.
func TestAlertsOfAGoneSetAreClosed(t *testing.T) {
	h := newHarness(t)
	// caa_missing has a closer of its own, the records check (5.11 item 2), which ends it once nothing is wrong. So a CNAME
	// without its CAA set stands at the panel host: the alert then is true for as long as the host is set.
	h.caa.cnames["_acme-challenge.panel.example.ir"] = "_acme-challenge.dns.example.ir."
	for _, a := range [][2]string{{AlertCritical, keyWildcardPrev}, {AlertWaitingNode, keyWildcardPrev}, {AlertCAAMissing, "panel"}} {
		if err := h.store.Raise(t0ctx, "warning", a[0], a[1], nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertCritical, keyWildcardPrev) || h.store.hasAlert(AlertWaitingNode, keyWildcardPrev) {
		t.Fatalf("no zone is in transition: %v", h.store.alerts)
	}
	if !h.store.hasAlert(AlertCAAMissing, "panel") {
		t.Fatal("the panel host is set: its alert is not this rule's to close")
	}
	// The rule by itself, over an alert no other step has a say in here: a run closes and raises the alerts of a live set on
	// its own grounds, which would hide a rule that closed them first.
	if err := h.store.Raise(t0ctx, "warning", AlertWaitingNode, "panel", nil); err != nil {
		t.Fatal(err)
	}
	h.iss.goneClosed = false
	if err := h.iss.closeGone(t0ctx, wantedSets(h.store.domains, h.store.settings, true)); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertWaitingNode, "panel") || !h.store.hasAlert(AlertCAAMissing, "panel") {
		t.Fatalf("the panel host is set, and the rule closed its alerts: %v", h.store.alerts)
	}
	h.store.domains.PanelHost = ""
	h.clk.advance(OrderCheck + time.Second)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertCAAMissing, "panel") || h.store.hasAlert(AlertWaitingNode, "panel") {
		t.Fatalf("the host was cleared and its alerts stayed: %v", h.store.alerts)
	}
}

// 5.10 item 6: the revocations are read at the start of a run, after a certificate was stored and once a minute, not at every
// tick of 5 s. Catches: processRevocations on every Tick, and an order that stored a row not asking for another look.
func TestRevocationsAreReadOnceAMinute(t *testing.T) {
	h := newHarness(t)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	first := h.store.revReads
	if first == 0 {
		t.Fatal("not read at the start of a run")
	}
	for range 3 {
		h.clk.advance(tickEvery)
		if err := h.tick(); err != nil {
			t.Fatal(err)
		}
	}
	if h.store.revReads != first {
		t.Fatalf("read %d times within a minute, want %d", h.store.revReads, first)
	}
	h.clk.advance(RevokeCheck)
	// The class row reads the revocations too (status.go). It is held back here, or its read would stand in for the step under test.
	h.iss.lastStatus = h.clk.now()
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.store.revReads == first {
		t.Fatal("not read again after a minute")
	}
	// An order that stores a certificate: the next tick looks again without waiting.
	h.enable()
	h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	h.clk.advance(tickEvery)
	if err := h.tick(); err != nil || h.store.activeIssued(certcheck.Wildcard) != 1 {
		t.Fatalf("setup: no certificate was stored: %v", err)
	}
	before := h.store.revReads
	h.clk.advance(tickEvery)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.store.revReads == before {
		t.Fatal("not read again after a certificate was stored")
	}
}

// 5.10 item 1: retention runs once an hour. Catches: no call, or one at every tick.
func TestRetentionRunsHourly(t *testing.T) {
	h := newHarness(t)
	for range 3 {
		if err := h.tick(); err != nil {
			t.Fatal(err)
		}
		h.clk.advance(tickEvery)
	}
	if h.store.sweeps != 1 {
		t.Fatalf("%d sweeps in one hour", h.store.sweeps)
	}
	h.clk.advance(SweepEvery)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.store.sweeps != 2 {
		t.Fatalf("%d sweeps after an hour", h.store.sweeps)
	}
}

// 5.10 item 2: what the admin wrote since the issuer read the row is not lost, and what the issuer changed is written when
// the row still holds what it read. Catches: next written as it is, and a comparison that trips over the nanoseconds the
// database does not keep.
func TestMergeAccountKeepsTheAdminsWrites(t *testing.T) {
	at := time.Date(2026, 12, 20, 10, 0, 0, 123456789, time.UTC)
	stored := at.Truncate(time.Microsecond)
	later := at.Add(time.Hour)
	base := Account{CA: LetsEncrypt, State: AccountReady, TermsURL: "t1"}
	with := func(accepted string, req *time.Time) Account {
		a := base
		a.AcceptedTermsURL, a.DeactivateRequested = accepted, req
		return a
	}
	for _, c := range []struct {
		name            string
		cur, read, next Account
		accepted        string
		requested       *time.Time
	}{
		{"an acceptance during the call stays", with("t1", nil), with("", nil), with("", nil), "t1", nil},
		{"a request during the call stays", with("t1", &later), with("t1", nil), with("t1", nil), "t1", &later},
		{"the issuer clears what it read", with("t1", &stored), with("t1", &at), with("", nil), "", nil},
		{"the issuer's clear loses to a newer acceptance", with("t2", nil), with("t1", nil), with("", nil), "t2", nil},
		{"the issuer's request loses to the admin's", with("", &later), with("", nil), with("", &at), "", &later},
		{"the issuer's request is written", with("", nil), with("", nil), with("", &at), "", &at},
	} {
		c.cur.EABKid, c.cur.EABHMACCT = "kid", []byte{1}
		got := MergeAccount(c.cur, c.read, c.next)
		if got.AcceptedTermsURL != c.accepted || !sameStored(got.DeactivateRequested, c.requested) {
			t.Errorf("%s: accepted %q, requested %v", c.name, got.AcceptedTermsURL, got.DeactivateRequested)
		}
		if got.EABKid != "kid" || len(got.EABHMACCT) != 1 {
			t.Errorf("%s: the admin's EAB fields were lost", c.name)
		}
	}
}
