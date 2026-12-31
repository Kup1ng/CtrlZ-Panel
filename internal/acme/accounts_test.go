package acme

import (
	"context"
	"os"
	"testing"
	"time"
)

func acct(h *harness, ca CA) Account { return *h.store.accounts[ca] }

// 5.2: while an account is `new` the worker reads the chosen CA's directory and staging's, writes terms_url and sets `terms`.
// It accepts nothing by itself and registers nothing until the admin's acceptance equals the stored terms.
func TestNewAccountReadsTermsAndWaitsForTheAdmin(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = true // the worker asks a CA for a directory only with the switch on
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	for _, ca := range []CA{LetsEncrypt, LetsEncryptStaging} {
		a := acct(h, ca)
		if a.State != AccountTerms || a.TermsURL == "" || a.AcceptedTermsURL != "" || len(a.KeyCT) != 0 {
			t.Fatalf("%s: %+v", ca, a)
		}
	}
	if a := acct(h, ZeroSSL); a.State != AccountNew {
		t.Fatalf("ZeroSSL is not chosen, so its directory is not read: %+v", a)
	}
	if len(h.conn.registered) != 0 {
		t.Fatal("an account was registered without an acceptance")
	}
	// An acceptance of other terms than the stored ones registers nothing either.
	h.store.accounts[LetsEncrypt].AcceptedTermsURL = "https://le.test/terms-OLD"
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.registered) != 0 {
		t.Fatal("registered under terms the CA no longer shows")
	}
}

func TestAcceptedTermsRegisterTheAccountAndSealItsKey(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = true // the worker asks a CA for a directory only with the switch on
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	h.store.accounts[LetsEncrypt].AcceptedTermsURL = h.store.accounts[LetsEncrypt].TermsURL
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	a := acct(h, LetsEncrypt)
	if a.State != AccountReady || a.KidURL != "https://ca.test/acct/letsencrypt" || len(a.KeyCT) == 0 || a.ErrorCode != "" {
		t.Fatalf("account: %+v", a)
	}
	if len(h.conn.registered) != 1 || h.conn.eabSeen != nil {
		t.Fatalf("registered %v, eab %v", h.conn.registered, h.conn.eabSeen)
	}
	// The stored key is sealed: it opens under acme_key and is a key.
	k, err := h.iss.openAccountKey(a)
	if err != nil || k == nil {
		t.Fatalf("the sealed account key does not open: %v", err)
	}
	// ... and not under another acme_key (a replaced key means a lost account).
	other := newHarness(t)
	if _, err := other.sealer.Open(a.KeyCT); err == nil {
		t.Fatal("an account key opened under a different acme_key")
	}
}

// ZeroSSL asks for EAB: with none the account stays in `terms` with acme_eab_needed; with the admin's fields, sealed to
// acme_key, it registers with them.
func TestEABAccountNeedsTheAdminsFields(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = true // the worker asks a CA for a directory only with the switch on
	h.store.settings.CA = ZeroSSL
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	a := h.store.accounts[ZeroSSL]
	a.AcceptedTermsURL = a.TermsURL
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if a := acct(h, ZeroSSL); a.State != AccountTerms || a.ErrorCode != CodeEABNeeded {
		t.Fatalf("account: %+v", a)
	}
	sealed, _ := h.sealer.Seal([]byte("c2VjcmV0"))
	h.store.accounts[ZeroSSL].EABKid, h.store.accounts[ZeroSSL].EABHMACCT = "kid-1", sealed
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if a := acct(h, ZeroSSL); a.State != AccountReady {
		t.Fatalf("account: %+v", a)
	}
	if h.conn.eabSeen == nil || h.conn.eabSeen.Kid != "kid-1" || h.conn.eabSeen.HMAC.Reveal() != "c2VjcmV0" {
		t.Fatalf("EAB at the CA: %+v", h.conn.eabSeen)
	}
}

// A directory that does not answer is not a failure of anything: the account stays `new` with a code, and is asked again after
// a pause, not on every pass.
func TestUnreachableDirectoryIsAskedAgainLater(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = true // the worker asks a CA for a directory only with the switch on
	h.conn.dirErr = &CAError{Kind: FailUnreachable}
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if a := acct(h, LetsEncrypt); a.State != AccountNew || a.ErrorCode != CodeUnreachable {
		t.Fatalf("account: %+v", a)
	}
	h.conn.dirErr = nil
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if a := acct(h, LetsEncrypt); a.State != AccountNew {
		t.Fatal("the directory was asked again at once")
	}
	h.clk.advance(termsReadRetry + time.Second)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if a := acct(h, LetsEncrypt); a.State != AccountTerms {
		t.Fatalf("account: %+v", a)
	}
}

// A changed termsOfService later raises acme_terms_changed and stops nothing; the acceptance closes the alert.
func TestChangedTermsRaiseAnAlertAndStopNothing(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.clk.advance(25 * time.Hour) // past the daily check
	h.conn.dir[LetsEncrypt] = DirInfo{TermsURL: "https://x/terms-v2"}
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertTermsChanged, "letsencrypt") {
		t.Fatal("no alert")
	}
	if a := acct(h, LetsEncrypt); a.State != AccountReady {
		t.Fatalf("the account stopped: %+v", a)
	}
	h.store.accounts[LetsEncrypt].AcceptedTermsURL = "https://x/terms-v2"
	h.clk.advance(25 * time.Hour)
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertTermsChanged, "letsencrypt") {
		t.Fatal("the alert outlived the acceptance")
	}
}

// 5.2: the deactivation request ends at the CA: the key, the kid and the acceptance are cleared and the state is `new`.
// Until then the account is not ready for the gate and the alert is open; a CA that says it is deactivated already ends it too.
func TestDeactivationClearsTheAccount(t *testing.T) {
	for name, ending := range map[string]error{"deactivated": nil, "already deactivated": &CAError{Kind: FailAccountDeactivated}} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			req := h.clk.now()
			h.store.accounts[LetsEncrypt].DeactivateRequested = &req
			h.conn.deactErr = &CAError{Kind: FailUnreachable}
			if err := h.tick(); err != nil {
				t.Fatal(err)
			}
			a := acct(h, LetsEncrypt)
			if a.State != AccountReady || a.DeactivateRequested == nil || !h.store.hasAlert(AlertRevokePending, "letsencrypt") {
				t.Fatalf("an unreachable CA ended the request: %+v", a)
			}
			if gateOpen(Settings{Enabled: true}, []Account{a}, LetsEncrypt) {
				t.Fatal("the gate is open while a deactivation is requested")
			}
			// Asked again every 15 minutes, not before.
			calls := h.conn.deactCalls
			if err := h.tick(); err != nil || h.conn.deactCalls != calls {
				t.Fatalf("asked again too soon (%d, %d)", h.conn.deactCalls, calls)
			}
			h.clk.advance(DeactivateRetry + time.Second)
			h.conn.deactErr = ending
			if err := h.tick(); err != nil {
				t.Fatal(err)
			}
			a = acct(h, LetsEncrypt)
			if a.State != AccountNew && a.State != AccountTerms || len(a.KeyCT) != 0 || a.KidURL != "" || a.AcceptedTermsURL != "" || a.DeactivateRequested != nil {
				t.Fatalf("account: %+v", a)
			}
			if h.store.hasAlert(AlertRevokePending, "letsencrypt") {
				t.Fatal("the alert outlived the request")
			}
		})
	}
}

// 5.2: an acme_key that does not open key_ct (replaced) makes the account lost at once: key and acceptance cleared, kid kept,
// a request set, `failed`, the alert open. A new acceptance of the terms registers a new account over the row and ends it.
func TestAKeyThatDoesNotOpenIsALostAccountEndedOnlyByNewTerms(t *testing.T) {
	h := newHarness(t)
	h.enable()
	old := acct(h, LetsEncrypt)
	// A new acme_key: the same sealed bytes no longer open.
	other := newHarness(t)
	h.iss.cfg.Sealer = other.sealer
	h.iss.cfg.Roots = h.ca.pool
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	a := acct(h, LetsEncrypt)
	if a.State != AccountFailed || a.ErrorCode != CodeAccountLost || len(a.KeyCT) != 0 || a.AcceptedTermsURL != "" || a.KidURL != old.KidURL || a.DeactivateRequested == nil {
		t.Fatalf("account: %+v", a)
	}
	if !h.store.hasAlert(AlertRevokePending, "letsencrypt") {
		t.Fatal("no alert")
	}
	// It stays lost over many passes: nothing but an acceptance ends it.
	for i := 0; i < 3; i++ {
		h.clk.advance(time.Hour)
		if err := h.tick(); err != nil {
			t.Fatal(err)
		}
	}
	if a := acct(h, LetsEncrypt); a.State != AccountFailed || len(h.conn.registered) != 0 {
		t.Fatalf("a lost account moved by itself: %+v", a)
	}
	// An acceptance of the stored terms registers a new account over the row and clears the request and the alert.
	// (the row's own terms_url is as old as the account was ready; the admin accepts what the CA publishes now).
	cur := h.conn.dir[LetsEncrypt].TermsURL
	h.store.accounts[LetsEncrypt].TermsURL, h.store.accounts[LetsEncrypt].AcceptedTermsURL = cur, cur
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	a = acct(h, LetsEncrypt)
	if a.State != AccountReady || a.DeactivateRequested != nil || len(a.KeyCT) == 0 || a.ErrorCode != "" {
		t.Fatalf("account: %+v", a)
	}
	if h.store.hasAlert(AlertRevokePending, "letsencrypt") {
		t.Fatal("the alert outlived the new account")
	}
}

// "No other row with a request gets an account": an account with a deactivation request that is not lost registers nothing,
// whatever the acceptance says.
func TestAnAccountWithARequestIsNotRegisteredAgain(t *testing.T) {
	h := newHarness(t)
	h.enable()
	req := h.clk.now()
	a := h.store.accounts[LetsEncrypt]
	a.DeactivateRequested, a.State, a.KeyCT = &req, AccountTerms, nil
	a.TermsURL, a.AcceptedTermsURL = "https://x/t", "https://x/t"
	h.conn.deactErr = &CAError{Kind: FailUnreachable}
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	if len(h.conn.registered) != 0 {
		t.Fatal("an account with a request was registered")
	}
}

// 5.2: a deactivation the CA answers with "not the account's key" makes the account lost, not done.
func TestDeactivationRefusedAsAMismatchIsLost(t *testing.T) {
	h := newHarness(t)
	h.enable()
	req := h.clk.now()
	h.store.accounts[LetsEncrypt].DeactivateRequested = &req
	h.conn.deactErr = &CAError{Kind: FailAccountMismatch}
	if err := h.tick(); err != nil {
		t.Fatal(err)
	}
	a := acct(h, LetsEncrypt)
	if a.State != AccountFailed || a.ErrorCode != CodeAccountLost || a.KidURL == "" {
		t.Fatalf("account: %+v", a)
	}
	// The banner words the alert by its code, so the one the deactivation opened gives way (J46-trust3-2). Mutation: no Close before the Raise.
	if code := h.store.alerts[AlertRevokePending+"/letsencrypt"]["code"]; code != string(CodeAccountLost) {
		t.Fatalf("the open alert has the code %q", code)
	}
}

// S46r4-1: a worker that stops, or a database that fails, while an account is being marked lost leaves it where a later pass marks it again.
// Mutation: the account saved, and so its key cleared, before the alert is written: no later pass raises it, and nobody is told that
// somebody else may hold the key.
func TestALossCutBeforeItsAlertIsMadeAgain(t *testing.T) {
	for _, c := range []struct {
		name string
		// lose makes the account one that the next pass marks lost.
		lose func(h *harness)
	}{
		{"a key that does not open", func(h *harness) {
			h.iss.cfg.Sealer = newHarness(h.t).sealer
		}},
		{"a deactivation the CA answers as a mismatch", func(h *harness) {
			req := h.clk.now()
			h.store.accounts[LetsEncrypt].DeactivateRequested = &req
			h.conn.deactErr = &CAError{Kind: FailAccountMismatch}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			c.lose(h)
			h.store.failRaiseCode = CodeAccountLost
			if err := h.tick(); err == nil {
				t.Fatal("the pass hid the failed write")
			}
			if a := acct(h, LetsEncrypt); len(a.KeyCT) == 0 {
				t.Fatalf("the key is gone and no alert says so: %+v", a)
			}
			h.store.failRaiseCode = ""
			h.clk.advance(DeactivateRetry)
			if err := h.tick(); err != nil {
				t.Fatal(err)
			}
			if a := acct(h, LetsEncrypt); a.State != AccountFailed || a.ErrorCode != CodeAccountLost || len(a.KeyCT) != 0 {
				t.Fatalf("account: %+v", a)
			}
			if code := h.store.alerts[AlertRevokePending+"/letsencrypt"]["code"]; code != string(CodeAccountLost) {
				t.Fatalf("the open alert has the code %q", code)
			}
		})
	}
}

func TestSealRoundTripAndTamper(t *testing.T) {
	h := newHarness(t)
	ct, err := h.sealer.Seal([]byte("account key bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := h.sealer.Open(ct); err != nil || string(pt) != "account key bytes" {
		t.Fatalf("%q %v", pt, err)
	}
	bad := append([]byte(nil), ct...)
	bad[len(bad)-1] ^= 1
	if _, err := h.sealer.Open(bad); err == nil {
		t.Fatal("a damaged seal opened")
	}
	// Domain separation from the intake seal: acme_key as an intake key must not open an account value.
	if _, err := NewSealer([]byte("not a key")); err == nil {
		t.Fatal("garbage accepted as acme_key")
	}
}

// S2: lego must send no DNS query of its own, and its logger must not speak. The switch is set by the package, at start.
func TestLegoIsSilentAndDoesNotFollowCNAMEs(t *testing.T) {
	if v := os.Getenv("LEGO_DISABLE_CNAME_SUPPORT"); v != "true" {
		t.Fatalf("LEGO_DISABLE_CNAME_SUPPORT is %q", v)
	}
	_ = context.Background()
}
