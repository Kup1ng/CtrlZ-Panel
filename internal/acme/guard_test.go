package acme

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// Accounts that have no account yet, the panics of a pass, and a set that is due again at once: the three ways the issuer could
// ask a CA far more often than anything needs, or stop asking at all.

// every runs n passes, step apart.
func (h *harness) every(n int, step time.Duration) {
	h.t.Helper()
	for range n {
		h.clk.advance(step)
		if err := h.tick(); err != nil {
			h.t.Fatal(err)
		}
	}
}

// accept is the admin's acceptance of the terms the row shows.
func (h *harness) accept(ca CA) {
	h.t.Helper()
	at := h.clk.now()
	a := h.store.accounts[ca]
	a.AcceptedTermsURL, a.AcceptedAt = a.TermsURL, &at
}

// toRegister puts the chosen CA's account where the next pass registers it, and returns what has gone to the CA so far.
func toRegister(h *harness, ca CA) (dirs, registers int) {
	h.t.Helper()
	h.store.settings.Enabled, h.store.settings.CA = true, ca
	if err := h.tick(); err != nil {
		h.t.Fatal(err)
	}
	h.accept(ca)
	return h.conn.dirAsks, h.conn.registerAsks
}

// 5.2: a registration that gave no account waits before the next one, whatever stopped it, and a change the admin made ends the
// wait at once. Catches: the pause removed (a directory read and a newAccount every 5 s), one that ignores the admin's new
// acceptance, and a rate limit answered with the short wait.
func TestAFailedRegistrationWaitsBeforeTheNextOne(t *testing.T) {
	for name, c := range map[string]struct {
		broken func(*fakeConnector)
		code   Code
		wait   time.Duration
		// registers says the attempt reaches newAccount and not only the directory.
		registers int
	}{
		"refused":      {func(f *fakeConnector) { f.registerErr = &CAError{Kind: FailRefused} }, CodeRefused, registerRetry, 1},
		"unreachable":  {func(f *fakeConnector) { f.dirErr = &CAError{Kind: FailUnreachable} }, CodeUnreachable, registerRetry, 0},
		"rate limited": {func(f *fakeConnector) { f.registerErr = &CAError{Kind: FailRateLimited} }, CodeRateLimited, registerRetryLimited, 1},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			_, _ = toRegister(h, LetsEncrypt)
			c.broken(h.conn)
			dirs, registers := h.conn.dirAsks, h.conn.registerAsks
			asked := func() (int, int) { return h.conn.dirAsks - dirs, h.conn.registerAsks - registers }
			h.every(6, tickEvery)
			if d, r := asked(); d != 1 || r != c.registers {
				t.Fatalf("within the pause: %d directory reads and %d registrations", d, r)
			}
			if a := acct(h, LetsEncrypt); a.ErrorCode != c.code {
				t.Fatalf("account: %+v", a)
			}
			h.clk.advance(c.wait - time.Minute)
			h.every(1, 0)
			if d, _ := asked(); d != 1 {
				t.Fatalf("asked again before %v had passed", c.wait)
			}
			h.every(3, time.Minute)
			if d, r := asked(); d != 2 || r != 2*c.registers {
				t.Fatalf("after the pause: %d directory reads and %d registrations", d, r)
			}
			// A new acceptance is the admin's correction: it acts at the next pass.
			h.accept(LetsEncrypt)
			h.every(1, tickEvery)
			if d, _ := asked(); d != 3 {
				t.Fatalf("a new acceptance waited: %d directory reads", d)
			}
		})
	}
}

// The same for EAB values that are missing: the directory alone is asked, and the values the admin then writes act at once.
// Catches: the pause removed, and one that the admin's EAB fields do not end.
func TestAMissingEABWaitsAndTheAdminsValuesActAtOnce(t *testing.T) {
	h := newHarness(t)
	dirs, _ := toRegister(h, ZeroSSL)
	h.every(6, tickEvery)
	if h.conn.dirAsks-dirs != 1 || h.conn.registerAsks != 0 || acct(h, ZeroSSL).ErrorCode != CodeEABNeeded {
		t.Fatalf("%d directory reads, %d registrations, %+v", h.conn.dirAsks-dirs, h.conn.registerAsks, acct(h, ZeroSSL))
	}
	sealed, err := h.sealer.Seal([]byte("c2VjcmV0"))
	if err != nil {
		t.Fatal(err)
	}
	h.store.accounts[ZeroSSL].EABKid, h.store.accounts[ZeroSSL].EABHMACCT = "kid-1", sealed
	h.every(1, tickEvery)
	if a := acct(h, ZeroSSL); a.State != AccountReady {
		t.Fatalf("account: %+v", a)
	}
}

// A lost account goes through the other caller of register. Catches: the pause kept in the `terms` branch alone.
func TestALostAccountWaitsBetweenRegistrationsToo(t *testing.T) {
	h := newHarness(t)
	_, _ = toRegister(h, LetsEncrypt)
	h.store.accounts[LetsEncrypt].State = AccountFailed
	h.conn.registerErr = &CAError{Kind: FailRefused}
	h.every(6, tickEvery)
	if h.conn.registerAsks != 1 {
		t.Fatalf("%d registrations of a lost account within the pause", h.conn.registerAsks)
	}
}

// A panic in a step costs that step: the others of the pass still run, and it is not run again at the next Tick. Catches: a
// step outside safego (nothing is issued), and a CAA query timed after its answer (a panic every 5 s).
func TestAPanicInAStepLeavesTheOthersRunning(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.caa.panics = true
	if err := h.tick(); !errors.Is(err, errPanicked) {
		t.Fatalf("the pass: %v", err)
	}
	if h.store.activeIssued(certcheck.Wildcard) != 1 {
		t.Fatal("the order step did not run after the one that panicked")
	}
	for range 4 {
		h.clk.advance(tickEvery)
		if err := h.tick(); err != nil && !errors.Is(err, errPanicked) {
			t.Fatal(err)
		}
	}
	// The first host's query panicked in the first pass and the second host's in the next: one each until the cadence.
	if h.caa.asks != 2 {
		t.Fatalf("%d CAA queries in 20 s", h.caa.asks)
	}
}

// A revocation whose answer panics waits like one the CA did not answer. Catches: the call outside safego (the CA asked again
// every minute).
func TestAPanicInARevocationWaits(t *testing.T) {
	h := newHarness(t)
	h.enable()
	now := h.clk.now()
	r := h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(200*day))
	h.revoke(r, ReasonKeyCompromise)
	h.conn.revokePanics = true
	h.clk.advance(RevokeAfter + time.Minute)
	if err := h.tick(); !errors.Is(err, errPanicked) {
		t.Fatalf("the pass: %v", err)
	}
	if rv := h.store.revs[r.ID]; !rv.NextTryAt.Equal(h.clk.now().Add(RevokeRetry)) || rv.DoneAt != nil {
		t.Fatalf("%+v", rv)
	}
}

// A panic around the steps of a pass costs that pass: the loop goes on and the lease is given back when it ends. Catches: Tick
// run outside safego (the test process dies), and a loop that ends with the panic.
func TestRunOutlivesAPanicInAPass(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = true
	h.store.settingsPanics = 1
	lease := &fakeLease{}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	panics := make(chan error, 8)
	done := make(chan struct{})
	go func() {
		Run(ctx, h.iss, lease, func(err error) { panics <- err })
		close(done)
	}()
	select {
	case err := <-panics:
		if !errors.Is(err, errPanicked) {
			t.Fatalf("reported %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the panic was not reported")
	}
	for {
		a, _ := h.store.ListAccounts(ctx)
		if a[0].State == AccountTerms {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("no pass after the one that panicked")
		}
		time.Sleep(20 * time.Millisecond) // the pause between two looks
	}
	cancel()
	<-done
	if lease.released.Load() != 1 {
		t.Fatalf("the lease was released %d times", lease.released.Load())
	}
}

// A panic from the CA's order on may have come after the CA issued, so the order is held and marked like a certificate that
// could not be stored: one more try, then it ends. Catches: a pass that asks the CA again every 5 s, and a panic that is only
// held and never ends the order.
func TestAPanicAroundTheCAsAnswerDoesNotOrderAgainAtOnce(t *testing.T) {
	for name, broken := range map[string]func(*harness){
		"in the client": func(h *harness) { h.conn.obtainPanics = true },
		"in the store":  func(h *harness) { h.store.panicFinish = true },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			broken(h)
			id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
			if err := h.tick(); !errors.Is(err, errPanicked) {
				t.Fatalf("the pass: %v", err)
			}
			h.every(3, tickEvery)
			o := h.orderState(id)
			if len(h.conn.obtained) != 1 || o.State != OrderQueued || o.ErrorCode != CodeResultInvalid || o.ErrorDetail != detailIssued {
				t.Fatalf("%d orders at the CA, %+v", len(h.conn.obtained), o)
			}
			h.clk.advance(OrderRetry)
			if err := h.tick(); !errors.Is(err, errPanicked) {
				t.Fatalf("the second try: %v", err)
			}
			h.every(3, OrderRetry)
			if o = h.orderState(id); len(h.conn.obtained) != 2 || o.State != OrderFailed || o.ErrorCode != CodeResultInvalid {
				t.Fatalf("%d orders at the CA, %+v", len(h.conn.obtained), o)
			}
		})
	}
}

// A panic before the CA is asked holds the order, so it does not stand in front of every other one. Catches: the order left due,
// which the next pass takes again.
func TestAPanicBeforeTheCAIsAskedHoldsTheOrder(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoPanel = true
	h.caa.panics = true
	id := h.queue(certcheck.Panel, PurposeIssue, []string{"panel.example.ir"})
	if err := h.process(true); !errors.Is(err, errPanicked) {
		t.Fatalf("the order: %v", err)
	}
	if o := h.orderState(id); o.State != OrderQueued || !o.NextTryAt.Equal(h.clk.now().Add(OrderRetry)) || len(h.conn.obtained) != 0 {
		t.Fatalf("%+v", o)
	}
}

// 5.4: a certificate that is due again as soon as it is issued (here the panel's clock is half a lifetime ahead of the CA's)
// is ordered once in ReorderFloor, with cert_renew_failed open all along. Catches: the floor removed (an order a minute until
// the slots are full), no alert, and an alert that closes when the floor runs out.
func TestASetDueAgainAtOnceIsOrderedOncePerFloor(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.conn.nw = func() time.Time { return t0 } // the CA's clock stays
	h.clk.advance(50 * day)
	h.every(1, 0)
	if h.store.activeIssued(certcheck.Wildcard) != 1 {
		t.Fatal("setup: no certificate was issued")
	}
	for range 10 {
		h.every(1, OrderCheck)
		if !h.store.hasAlert(AlertRenewFailed, "wildcard") {
			t.Fatalf("no alert: %v", h.store.alerts)
		}
	}
	if n := len(h.conn.obtained); n != 1 {
		t.Fatalf("%d orders within the floor", n)
	}
	h.every(1, ReorderFloor)
	h.every(3, OrderCheck)
	if n := len(h.conn.obtained); n != 2 {
		t.Fatalf("%d orders after the floor", n)
	}
	if !h.store.hasAlert(AlertRenewFailed, "wildcard") {
		t.Fatalf("the alert closed: %v", h.store.alerts)
	}
	// A revocation of the row is a person's act: the replacement does not wait.
	rows, err := h.store.CertRows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h.clk.advance(time.Minute)
	for _, r := range rows {
		h.revoke(&r, ReasonKeyCompromise)
	}
	h.every(1, OrderCheck)
	if n := len(h.conn.obtained); n != 3 {
		t.Fatalf("%d orders after a revocation", n)
	}
}

// An ordinary renewal at half of the lifetime is not "due at once". Catches: the alert raised for any set that is due after a
// done order, and the age of that order left out.
func TestAnOrdinaryRenewalRaisesNoAlert(t *testing.T) {
	// The renewal is due by the certificate's own life, or because the CA moved the window of the old certificate into the past.
	for name, windowMoved := range map[string]bool{"half of the life": false, "the CA's window": true} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			h.every(1, 0)
			if windowMoved {
				past := t0.Add(-day)
				h.conn.ariAt = &past
			}
			h.clk.advance(30 * day)
			if !windowMoved {
				h.clk.advance(20 * day)
			}
			for range 3 {
				h.every(1, OrderCheck)
				if h.store.hasAlert(AlertRenewFailed, "wildcard") {
					t.Fatalf("alert on a normal renewal: %v", h.store.alerts)
				}
				h.conn.ariAt = nil // the successor has an ordinary window
			}
			if n := len(h.conn.obtained); n != 2 {
				t.Fatalf("%d orders", n)
			}
		})
	}
}

// 5.4: the floor protects against a certificate that is due again at once, not against its absence. A row the admin retired
// an hour after its order is replaced at the next check. Catches: the floor held whatever became of the certificate, which
// leaves the zone on the private CA for the rest of the day.
func TestARetiredRowIsReplacedWithoutWaitingForTheFloor(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.every(1, 0)
	if n := len(h.conn.obtained); n != 1 {
		t.Fatalf("setup: %d orders", n)
	}
	h.clk.advance(time.Hour)
	rows, err := h.store.CertRows(context.Background())
	if err != nil || len(rows) != 1 {
		t.Fatalf("setup: %v %v", rows, err)
	}
	if err := h.store.SetCertState(context.Background(), rows[0].ID, "retired"); err != nil {
		t.Fatal(err)
	}
	h.every(1, OrderCheck)
	if n := len(h.conn.obtained); n != 2 {
		t.Fatalf("%d orders after the only certificate was retired", n)
	}
}

// 5.4: a revocation the CA finished hours ago still lifts the 7 days after a lost result, so the next try after an ordinary
// failure waits FailurePause alone. Catches: the finished revocations read back less far than the longest pause, which brings
// the pause back once the request leaves the list, with the only certificate revoked.
func TestAFinishedRevocationStillLiftsThePauseAfterALostResult(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.every(1, 0)
	// The renewal is lost after the CA issued, which holds the set for a week.
	h.conn.signNames = []string{"other.example.ir"}
	h.clk.advance(50 * day)
	h.every(1, 0)
	if n := len(h.conn.obtained); n != 2 {
		t.Fatalf("setup: %d orders", n)
	}
	h.conn.signNames, h.conn.obtainErr = nil, &CAError{Kind: FailValidation}
	h.clk.advance(time.Hour)
	rows, err := h.store.CertRows(context.Background())
	if err != nil || len(rows) != 1 {
		t.Fatalf("setup: %v %v", rows, err)
	}
	h.revoke(&rows[0], ReasonKeyCompromise)
	h.every(1, OrderCheck) // the replacement does not wait, and fails
	if n := len(h.conn.obtained); n != 3 {
		t.Fatalf("%d orders after the revocation", n)
	}
	h.every(1, RevokeAfter)
	h.every(2, OrderCheck)
	if rv := h.store.revs[rows[0].ID]; rv.DoneAt == nil {
		t.Fatalf("setup: the CA did not finish the revocation: %+v", rv)
	}
	h.every(1, FailurePause) // more than RevokeRetry after it finished
	h.every(2, OrderCheck)
	if n := len(h.conn.obtained); n != 4 {
		t.Fatalf("%d orders after the failure pause", n)
	}
}
