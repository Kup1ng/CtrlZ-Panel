package acme

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
)

// A wildcard order that goes right: the relay's challenge rows reach the store with the fqdn and the value of 5.3 step 2, the
// result is inserted active, issued, in slot 1, its key sealed so that only the wildcard intake key opens it, and the order is
// done.
func TestWildcardOrderIssuesARowWithASealedKey(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	o := h.orderState(id)
	if o.State != OrderDone || o.CertID == nil || o.CA != LetsEncrypt {
		t.Fatalf("order: %+v", o)
	}
	rows, _ := h.store.CertRows(context.Background())
	if len(rows) != 1 || rows[0].Source != SourceIssued || rows[0].State != "active" || rows[0].IssueSlot != 1 || rows[0].ACMECA != LetsEncrypt {
		t.Fatalf("rows: %+v", rows)
	}
	// Every identifier was presented at `_acme-challenge.<zone>` or under `verify.`, with a 43-character value.
	fq := map[string]int{}
	for _, c := range h.store.challenge {
		fq[c.FQDN]++
		if len(c.Value) != 43 {
			t.Errorf("value length %d", len(c.Value))
		}
		if c.ExpiresAt.Sub(c.CreatedAt) != ChallengeLife {
			t.Errorf("challenge life %v", c.ExpiresAt.Sub(c.CreatedAt))
		}
	}
	if fq["_acme-challenge.dns.example.ir"] != 2 || fq["_acme-challenge.verify.dns.example.ir"] != 1 || len(fq) != 2 {
		t.Errorf("challenge names: %v", fq)
	}
	// The sealed key opens under the wildcard intake key, not under the web one, and is the leaf's key.
	sealed := h.store.sealed[rows[0].ID]
	if _, err := intakeseal.Open(h.webPrv, intakeseal.Web, sealed); err == nil {
		t.Fatal("a wildcard key opened under the web intake key")
	}
	keyPEM, err := intakeseal.Open(h.wildPrv, intakeseal.Wildcard, sealed)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := certcheck.ParseKey(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certcheck.Check([]byte(rows[0].ChainPEM), certcheck.Wildcard, certcheck.Scope{Zones: []string{"dns.example.ir"}}, h.clk.now(), certcheck.Options{KeyPublic: pub, Roots: h.ca.pool}); err != nil {
		t.Fatalf("the stored row does not pass the check: %v", err)
	}
	// The key of an order never reaches the connector in a form the store keeps: the request holds a signer, the store the seal.
	if len(h.conn.obtained) != 1 || h.conn.obtained[0].Profile != "" && h.conn.obtained[0].Profile != "classic" {
		t.Errorf("obtained: %+v", h.conn.obtained)
	}
}

func TestPanelOrderIsSealedToTheWebIntake(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoPanel = true
	now := h.clk.now()
	h.store.caaSeen[certcheck.Panel] = &now
	h.setPanelCAA([]CAARecord{
		{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.test/acct/letsencrypt"},
		{Tag: "issuewild", Value: ";"},
	})
	id := h.queue(certcheck.Panel, PurposeIssue, panelNames())
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderDone {
		t.Fatalf("order: %+v", o)
	}
	rows, _ := h.store.CertRows(context.Background())
	for _, host := range panelNames() {
		if ch, err := certcheck.ParseChain([]byte(rows[0].ChainPEM)); err != nil || !certcheck.CoversHost(ch[0].DNSNames, host) {
			t.Fatalf("the panel certificate does not name %s (%v)", host, err)
		}
	}
	if _, err := intakeseal.Open(h.wildPrv, intakeseal.Web, h.store.sealed[rows[0].ID]); err == nil {
		t.Fatal("a web key opened under the wildcard intake key")
	}
	if _, err := intakeseal.Open(h.webPrv, intakeseal.Web, h.store.sealed[rows[0].ID]); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.store.challenge {
		// O6-r1-2: the CA looks up _acme-challenge.<host>, which 5.6 CNAMEs into the zone, and the nodes answer only names of
		// a live zone, so the row is at the zone's name and not at the host's.
		if c.FQDN != "_acme-challenge.dns.example.ir" {
			t.Errorf("a host's challenge is at the live zone's name (5.3 step 2): %s", c.FQDN)
		}
	}
}

// 5.1: an order of other names fails with names_unwanted and the CA is never asked.
func TestOrderNamesMustBeWanted(t *testing.T) {
	cases := map[string]struct {
		kind  certcheck.Kind
		names []string
		prep  func(*harness)
	}{
		"a zone that is not live":      {certcheck.Wildcard, certcheck.ZoneNames("ended.example.ir"), nil},
		"a zone's names but one":       {certcheck.Wildcard, []string{"dns.example.ir", "*.dns.example.ir"}, nil},
		"a zone's names and a foreign": {certcheck.Wildcard, append(append([]string{}, zoneSet...), "evil.example.ir"), nil},
		"panel with its switch off":    {certcheck.Panel, panelNames(), nil},
		"panel without the claim host": {certcheck.Panel, []string{"panel.example.ir"}, func(h *harness) { h.store.settings.AutoPanel = true }},
		"admin host named for panel":   {certcheck.Panel, []string{"admin.example.ir"}, func(h *harness) { h.store.settings.AutoPanel = true }},
		"admin with its switch off":    {certcheck.Admin, []string{"admin.example.ir"}, func(h *harness) { h.store.settings.AutoPanel = true }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			if c.prep != nil {
				c.prep(h)
			}
			id := h.queue(c.kind, PurposeIssue, c.names)
			if err := h.process(true); err != nil {
				t.Fatal(err)
			}
			if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeNamesUnwanted {
				t.Fatalf("order: %+v", o)
			}
			if len(h.conn.obtained) != 0 {
				t.Fatal("the CA was asked for names nobody wants")
			}
		})
	}
}

// 5.4: behind a closed gate nothing is a failure. The order waits and no connector call is made.
func TestClosedGateLeavesTheOrderQueued(t *testing.T) {
	for name, prep := range map[string]func(*harness){
		"switch off":        func(h *harness) { h.store.settings.Enabled = false },
		"account not ready": func(h *harness) { h.store.accounts[LetsEncrypt].State = AccountTerms },
		"deactivation requested": func(h *harness) {
			t := h.clk.now()
			h.store.accounts[LetsEncrypt].DeactivateRequested = &t
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			prep(h)
			id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
			if err := h.process(true); err != nil {
				t.Fatal(err)
			}
			if o := h.orderState(id); o.State != OrderQueued || o.ErrorCode != "" {
				t.Fatalf("order: %+v", o)
			}
			if len(h.conn.obtained) != 0 {
				t.Fatal("an order ran behind a closed gate")
			}
		})
	}
}

// 5.2: a test order always uses staging, needs only its account ready, and never writes a row.
func TestTestOrderUsesStagingAndInsertsNothing(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.Enabled = false // a test needs no switch
	h.store.settings.CA = ZeroSSL    // and no choice of CA
	id := h.queue(certcheck.Wildcard, PurposeTest, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	o := h.orderState(id)
	if o.State != OrderDone || o.CA != LetsEncryptStaging || o.CertID != nil {
		t.Fatalf("order: %+v", o)
	}
	if rows, _ := h.store.CertRows(context.Background()); len(rows) != 0 {
		t.Fatal("a test order inserted a row")
	}
}

func TestTestOrderWithoutAReadyStagingAccountFails(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = true
	h.readyAccount(LetsEncrypt) // the real account is ready, staging is not
	id := h.queue(certcheck.Wildcard, PurposeTest, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeNotReady {
		t.Fatalf("order: %+v", o)
	}
}

// 5.3 step 6: past the wait the order is waiting_node with the nodes that did not answer, the CA is not asked to validate, an
// alert is open, and the order is tried again after an hour. A test order fails instead.
func TestNodesNotReadyWaitsAndRaisesAnAlert(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	// The hub never says ready; the clock moves past 120 s while Present polls.
	defer h.runClock(30 * time.Second)()
	if err := h.process(false); err != nil {
		t.Fatal(err)
	}
	o := h.orderState(id)
	if o.State != OrderWaitingNode || o.ErrorCode != CodeNodesNotReady || !o.NextTryAt.After(h.clk.now().Add(WaitingRetry-time.Minute-5*time.Minute)) {
		t.Fatalf("order: %+v", o)
	}
	if !h.store.hasAlert(AlertWaitingNode, "wildcard") {
		t.Fatal("no acme_waiting_node alert")
	}
	if rows, _ := h.store.CertRows(context.Background()); len(rows) != 0 {
		t.Fatal("a row was inserted without validation")
	}
}

func TestNodesNotReadyFailsATestOrder(t *testing.T) {
	h := newHarness(t)
	h.enable()
	id := h.queue(certcheck.Wildcard, PurposeTest, zoneSet)
	defer h.runClock(30 * time.Second)()
	if err := h.process(false); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeNodesNotReady {
		t.Fatalf("order: %+v", o)
	}
}

// 5.3 errors: each failure of the CA is one code, the detail is cut to 300 printable bytes, and the order ends `failed`.
func TestCAFailuresBecomeCodes(t *testing.T) {
	long := ""
	for i := 0; i < 400; i++ {
		long += "x"
	}
	long = "bad\x00\xffcontrol\n" + long
	cases := []struct {
		err  error
		want Code
	}{
		{&CAError{Kind: FailUnreachable}, CodeUnreachable},
		{&CAError{Kind: FailRateLimited, Detail: long}, CodeRateLimited},
		{&CAError{Kind: FailValidation, Detail: long}, CodeValidationFailed},
		{&CAError{Kind: FailEABNeeded}, CodeEABNeeded},
		{&CAError{Kind: FailRefused}, CodeRefused},
		{context.DeadlineExceeded, CodeUnreachable},
	}
	for _, c := range cases {
		h := newHarness(t)
		h.enable()
		h.conn.obtainErr = c.err
		id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
		if err := h.process(true); err != nil {
			t.Fatal(err)
		}
		o := h.orderState(id)
		if o.State != OrderFailed || o.ErrorCode != c.want || o.FinishedAt == nil {
			t.Fatalf("%v: order %+v", c.err, o)
		}
		if len(o.ErrorDetail) > MaxErrorDetail {
			t.Fatalf("detail of %d bytes", len(o.ErrorDetail))
		}
		for _, b := range []byte(o.ErrorDetail) {
			if b < 0x20 || b > 0x7e {
				t.Fatalf("detail holds the byte %#x", b)
			}
		}
	}
}

// acme_terms_needed re-reads the terms and puts the account back to `terms`, so only a new acceptance reopens the gate.
func TestTermsNeededSendsTheAccountBackToTerms(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.conn.dir[LetsEncrypt] = DirInfo{TermsURL: "https://le.test/terms-v2"}
	h.conn.obtainErr = &CAError{Kind: FailTermsNeeded}
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.ErrorCode != CodeTermsNeeded {
		t.Fatalf("order: %+v", o)
	}
	a := h.store.accounts[LetsEncrypt]
	if a.State != AccountTerms || a.TermsURL != "https://le.test/terms-v2" || a.AcceptedTermsURL != "" {
		t.Fatalf("account: %+v", a)
	}
}

// 5.2: the CA saying the key is not the account's makes the account lost, with its alert, and the order fails.
func TestAccountMismatchMarksTheAccountLost(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.conn.obtainErr = &CAError{Kind: FailAccountMismatch}
	h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	a := h.store.accounts[LetsEncrypt]
	if a.State != AccountFailed || a.ErrorCode != CodeAccountLost || len(a.KeyCT) != 0 || a.AcceptedTermsURL != "" || a.KidURL == "" || a.DeactivateRequested == nil {
		t.Fatalf("account: %+v", a)
	}
	if !h.store.hasAlert(AlertRevokePending, "letsencrypt") {
		t.Fatal("the alert of a lost account is not open")
	}
}

// 5.3 step 8: what the CA returns is judged like an upload. A wrong name set, a key that is not ours and a chain of no root are
// acme_result_invalid, and nothing is inserted.
func TestResultThatFailsTheCheckIsRefused(t *testing.T) {
	cases := map[string]func(*harness){
		"another name set":       func(h *harness) { h.conn.signNames = []string{"dns.example.ir", "*.dns.example.ir"} },
		"a name more":            func(h *harness) { h.conn.signNames = append(append([]string{}, zoneSet...), "evil.example.ir") },
		"a key that is not ours": func(h *harness) { h.conn.signAltKey = true },
		"a private root": func(h *harness) {
			h.iss.cfg.Roots = nil // the embedded Mozilla roots: the test root is not one of them
		},
	}
	for name, prep := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.enable()
			prep(h)
			id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
			if err := h.process(true); err != nil {
				t.Fatal(err)
			}
			if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeResultInvalid {
				t.Fatalf("order: %+v", o)
			}
			if rows, _ := h.store.CertRows(context.Background()); len(rows) != 0 {
				t.Fatal("a refused result was stored")
			}
		})
	}
}

// 3.2 item 5: the 33rd active issued row of a kind is cert_slots_full, seen before the CA is asked.
func TestSlotsFullIsSeenBeforeTheCAIsAsked(t *testing.T) {
	h := newHarness(t)
	h.enable()
	for i := 0; i < MaxActiveIssued; i++ {
		h.store.certs = append(h.store.certs, &CertRow{Kind: certcheck.Wildcard, Source: SourceIssued, State: "active", IssueSlot: i + 1})
	}
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeSlotsFull {
		t.Fatalf("order: %+v", o)
	}
	if len(h.conn.obtained) != 0 {
		t.Fatal("the CA was asked with no slot free")
	}
}

// A slot taken between the check and the insert is the same code, and the order ends failed.
func TestSlotRaceAtTheInsertIsSlotsFull(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.failFinish = ErrSlotsFull
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeSlotsFull {
		t.Fatalf("order: %+v", o)
	}
}

// The row is inserted in the lowest free slot, and a freed slot is reused.
func TestIssueSlotIsTheLowestFree(t *testing.T) {
	h := newHarness(t)
	h.enable()
	for _, slot := range []int{1, 2, 4} {
		h.store.certs = append(h.store.certs, &CertRow{Kind: certcheck.Wildcard, Source: SourceIssued, State: "active", IssueSlot: slot})
	}
	h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	for _, r := range h.store.certs {
		if r.ChainPEM != "" && r.IssueSlot != 3 {
			t.Fatalf("slot %d, want 3", r.IssueSlot)
		}
	}
}

// 5.6: a panel order with no answer to the CAA question is held, with a wrong set it fails with caa_missing, and in neither
// case is the CA asked.
func TestHostOrderNeedsTheCAASet(t *testing.T) {
	good := []CAARecord{
		{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.test/acct/letsencrypt"},
		{Tag: "issuewild", Value: ";"},
	}
	setup := func() (*harness, interface{ String() string }) {
		h := newHarness(t)
		h.enable()
		h.store.settings.AutoAdmin = true
		return h, h.queue(certcheck.Admin, PurposeIssue, []string{"admin.example.ir"})
	}
	t.Run("no answer holds the order", func(t *testing.T) {
		h, id := setup()
		h.caa.err = ErrNoAnswer
		if err := h.process(true); err != nil {
			t.Fatal(err)
		}
		o := h.store.orders[0]
		if o.State != OrderQueued || len(h.conn.obtained) != 0 {
			t.Fatalf("order %s: %+v", id.String(), o)
		}
	})
	t.Run("a wrong set fails the order", func(t *testing.T) {
		h, _ := setup()
		h.caa.sets["admin.example.ir"] = []CAARecord{{Tag: "issue", Value: "letsencrypt.org"}}
		if err := h.process(true); err != nil {
			t.Fatal(err)
		}
		if o := h.store.orders[0]; o.State != OrderFailed || o.ErrorCode != CodeCAAMissing || len(h.conn.obtained) != 0 {
			t.Fatalf("order: %+v", o)
		}
	})
	t.Run("the right set lets it through", func(t *testing.T) {
		h, _ := setup()
		h.caa.sets["admin.example.ir"] = good
		if err := h.process(true); err != nil {
			t.Fatal(err)
		}
		if o := h.store.orders[0]; o.State != OrderDone {
			t.Fatalf("order: %+v", o)
		}
	})
}

// The relay refuses an identifier outside the order, so a CA cannot ask the worker to put a value anywhere else.
func TestRelayRefusesAForeignName(t *testing.T) {
	h := newHarness(t)
	id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	o := h.orderState(id)
	r := newRelay(h.store, o, "dns.example.ir", h.clk.now, time.Millisecond)
	if err := r.Present(context.Background(), "evil.example.ir", "t", "k"); err == nil {
		t.Fatal("a foreign name was presented")
	}
	if len(h.store.challenge) != 0 {
		t.Fatal("a challenge row was written for a foreign name")
	}
	if err := r.CleanUp(context.Background(), "x", "y", "z"); err != nil || len(h.store.challenge) != 0 {
		t.Fatal("CleanUp must delete nothing and do nothing")
	}
}

func TestChallengeFQDNAndValueVectors(t *testing.T) {
	for in, want := range map[string]string{
		"dns.example.ir":        "_acme-challenge.dns.example.ir",
		"*.dns.example.ir":      "_acme-challenge.dns.example.ir",
		"verify.dns.example.ir": "_acme-challenge.verify.dns.example.ir",
		"PANEL.example.ir":      "_acme-challenge.panel.example.ir",
	} {
		if got := ChallengeFQDN(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	// RFC 8555 8.4: base64url(SHA-256(keyAuthorization)), no padding.
	if got := ChallengeValue("abc"); got != "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0" {
		t.Errorf("value %s", got)
	}
}

// A result PEM the store keeps is the one certcheck wrote again, with no text of the CA's between the blocks.
func TestStoredChainHoldsOnlyCertificateBlocks(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	rows, _ := h.store.CertRows(context.Background())
	rest := []byte(rows[0].ChainPEM)
	n := 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			t.Fatalf("a %s block in the chain", b.Type)
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n < 1 || len(rest) != 0 {
		t.Fatalf("%d blocks, %d bytes of rest", n, len(rest))
	}
}

// Check admits a host leaf that covers the host and names more, so the equality with the order's names is the issuer's own
// rule, and this test is what holds it (5.3 step 8).
func TestHostResultWithAnExtraNameIsRefused(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoPanel = true
	now := h.clk.now()
	h.store.caaSeen[certcheck.Panel] = &now
	h.setPanelCAA([]CAARecord{
		{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.test/acct/letsencrypt"},
		{Tag: "issuewild", Value: ";"},
	})
	h.conn.signNames = append(panelNames(), "other.example.ir")
	id := h.queue(certcheck.Panel, PurposeIssue, panelNames())
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderFailed || o.ErrorCode != CodeResultInvalid {
		t.Fatalf("order: %+v", o)
	}
}
