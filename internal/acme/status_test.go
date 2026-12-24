package acme

import (
	"context"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// The class `certificate` of update_status (5.10 item 7). The write over real Postgres is held by the contract case of both stores
// (contract_status_test.go) and by the product-start test of internal/app.

// judge runs the class step alone, as the pass after a minute does, and returns the row.
func (h *harness) judge() ClassStatus {
	h.t.Helper()
	h.iss.lastStatus = time.Time{}
	st, _ := h.store.Settings(context.Background())
	if err := h.iss.classStatus(context.Background(), st); err != nil {
		h.t.Fatal(err)
	}
	return h.store.status
}

// A fresh install: nothing is asked and the row says off; with the switch on and no accepted terms it says never and what it waits for.
//
// Mutations: the gate reported open with the switch off; failing for an account that only waits; no word while the terms wait for the
// owner; a next try shown while the gate is closed.
func TestClassRowOfAFreshInstall(t *testing.T) {
	h := newHarness(t)
	if got := h.judge(); got != (ClassStatus{State: ClassOff}) {
		t.Fatalf("switch off: %+v", got)
	}
	h.store.settings.Enabled = true
	if got := h.judge(); got != (ClassStatus{State: ClassNever}) {
		t.Fatalf("switch on, no account: %+v", got)
	}
	a := *h.store.accounts[LetsEncrypt]
	a.State, a.TermsURL = AccountTerms, "https://le.test/terms-v1"
	h.store.accounts[LetsEncrypt] = &a
	if got := h.judge(); got != (ClassStatus{State: ClassNever, LastError: CodeTermsNeeded}) {
		t.Fatalf("terms wait for the owner: %+v", got)
	}
}

// One pass issues: the same pass writes the row, with the success of the row it stored and the next renewal point.
//
// Mutations: the row judged before the order of the pass (never, not ok); last_ok_at taken from the clock and not from the newest issued
// row (it moves a day later with nothing issued); no next try; a write at every pass although nothing differs.
func TestClassRowAfterAnIssue(t *testing.T) {
	h := newHarness(t)
	h.enable()
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	got := h.store.status
	if got.State != ClassOK || !got.Online || got.Failures != 0 || got.LastError != "" {
		t.Fatalf("after the issue: %+v", got)
	}
	if got.LastOKAt == nil || !got.LastOKAt.Equal(t0) || got.LastTryAt == nil || !got.LastTryAt.Equal(t0) {
		t.Fatalf("after the issue: last ok %v, last try %v, want %v", got.LastOKAt, got.LastTryAt, t0)
	}
	rows, err := h.store.CertRows(context.Background())
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %d (%v)", len(rows), err)
	}
	ch, err := certcheck.ParseChain([]byte(rows[0].ChainPEM))
	if err != nil {
		t.Fatal(err)
	}
	if point := renewalPoint(ch[0].NotBefore, ch[0].NotAfter, nil); got.NextTryAt == nil || !got.NextTryAt.Equal(point) {
		t.Fatalf("next try %v, want the renewal point %v", got.NextTryAt, point)
	}
	writes := h.store.statusWrites
	h.clk.advance(day)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.store.statusWrites != writes || !h.store.status.LastOKAt.Equal(t0) {
		t.Fatalf("a day with nothing to do wrote the row %d times: %+v", h.store.statusWrites-writes, h.store.status)
	}
}

// A failed order makes the class failing with its code and the end of the pause; the success after it clears both.
//
// Mutations: the failure not counted; the next try not the end of the 6 hour pause; the count kept after a certificate was issued; the
// code of an older failure kept after the success.
func TestClassRowOfAFailureAndItsRecovery(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.conn.obtainErr = &CAError{Kind: FailRateLimited}
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	got := h.store.status
	if got.State != ClassFailing || got.Failures != 1 || got.LastError != CodeRateLimited || got.LastOKAt != nil {
		t.Fatalf("after the failure: %+v", got)
	}
	if got.NextTryAt == nil || !got.NextTryAt.Equal(t0.Add(FailurePause)) {
		t.Fatalf("next try %v, want the end of the pause %v", got.NextTryAt, t0.Add(FailurePause))
	}
	h.conn.obtainErr = nil
	h.clk.advance(FailurePause + time.Minute)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	got = h.store.status
	if got.State != ClassOK || got.Failures != 0 || got.LastError != "" || got.LastOKAt == nil {
		t.Fatalf("after the recovery: %+v", got)
	}
}

// An order that waits for a node is no failure, and the row says what it waits for and when it is tried again.
//
// Mutations: waiting counted as a failure; no word on the row; the next try not the order's own.
func TestClassRowOfAnOrderThatWaitsForNodes(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	func() {
		defer h.runClock(30 * time.Second)()
		if err := h.process(false); err != nil {
			t.Fatal(err)
		}
	}()
	got := h.judge()
	if got.State != ClassNever || got.Failures != 0 || got.LastError != CodeNodesNotReady {
		t.Fatalf("while waiting: %+v", got)
	}
	if o := h.orderState(id); got.NextTryAt == nil || !got.NextTryAt.Equal(o.NextTryAt) {
		t.Fatalf("next try %v, want the order's %v", got.NextTryAt, o.NextTryAt)
	}
}

// An uploaded certificate near its end makes the class stale although automatic issuing is off, and it stays stale after the end.
//
// Mutations: stale judged only for sets that are issued automatically; off judged before stale; the state back to off at the moment
// the certificate ends.
func TestClassRowIsStaleForACertificateThatEnds(t *testing.T) {
	h := newHarness(t)
	h.addRow(certcheck.Wildcard, SourceUploaded, zoneSet, t0.Add(-80*day), t0.Add(10*day))
	if got := h.judge(); got.State != ClassStale || got.LastOKAt != nil {
		t.Fatalf("a sixth of the life left: %+v", got)
	}
	h.clk.advance(11 * day)
	if got := h.judge(); got.State != ClassStale {
		t.Fatalf("after the end: %+v", got)
	}
}

// A restarted worker has asked no CA yet and keeps the stored last try.
//
// Mutation: the empty or older time of the new process written over the stored one.
func TestMergeStatusKeepsTheNewerLastTry(t *testing.T) {
	stored, older := t0, t0.Add(-time.Hour)
	cur := ClassStatus{State: ClassOK, LastTryAt: &stored}
	for _, next := range []ClassStatus{{State: ClassOK}, {State: ClassOK, LastTryAt: &older}} {
		if out, changed := MergeStatus(cur, next); changed || out.LastTryAt == nil || !out.LastTryAt.Equal(stored) {
			t.Fatalf("merge of %+v: %+v changed %v", next, out, changed)
		}
	}
	// What Postgres gave back to the microsecond is the same time.
	exact := stored.Add(300 * time.Nanosecond)
	if _, changed := MergeStatus(cur, ClassStatus{State: ClassOK, LastTryAt: &exact}); changed {
		t.Fatal("a sub-microsecond difference counted as a change")
	}
}
