package acme

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

const kid = "https://acme-v02.api.letsencrypt.org/acme/acct/123"

func goodSet() []CAARecord {
	return []CAARecord{
		{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=" + kid},
		{Tag: "issuewild", Value: ";"},
	}
}

// 5.6: exactly the two records, for our account, and nothing else.
func TestCAABindsOnlyTheExactSet(t *testing.T) {
	mod := func(f func([]CAARecord) []CAARecord) []CAARecord { return f(goodSet()) }
	cases := map[string]struct {
		set  []CAARecord
		want bool
	}{
		"the two records":  {goodSet(), true},
		"order swapped":    {[]CAARecord{goodSet()[1], goodSet()[0]}, true},
		"tags in capitals": {mod(func(s []CAARecord) []CAARecord { s[0].Tag, s[1].Tag = "ISSUE", "IssueWild"; return s }), true},
		"parameters swapped, spaces": {mod(func(s []CAARecord) []CAARecord {
			s[0].Value = "letsencrypt.org ;accounturi=" + kid + " ; validationmethods=dns-01"
			return s
		}), true},
		"empty set":      {nil, false},
		"one record":     {goodSet()[:1], false},
		"a third record": {append(goodSet(), CAARecord{Tag: "iodef", Value: "mailto:a@b"}), false},
		"a second issue": {append(goodSet()[:1], CAARecord{Tag: "issue", Value: "other.ca"}), false},
		"another account": {mod(func(s []CAARecord) []CAARecord {
			s[0].Value = "letsencrypt.org; validationmethods=dns-01; accounturi=" + kid + "9"
			return s
		}), false},
		"no accounturi":        {mod(func(s []CAARecord) []CAARecord { s[0].Value = "letsencrypt.org; validationmethods=dns-01"; return s }), false},
		"no validationmethods": {mod(func(s []CAARecord) []CAARecord { s[0].Value = "letsencrypt.org; accounturi=" + kid; return s }), false},
		"http-01 allowed": {mod(func(s []CAARecord) []CAARecord {
			s[0].Value = "letsencrypt.org; validationmethods=http-01,dns-01; accounturi=" + kid
			return s
		}), false},
		"an extra parameter": {mod(func(s []CAARecord) []CAARecord { s[0].Value += "; x=y"; return s }), false},
		"another CA": {mod(func(s []CAARecord) []CAARecord {
			s[0].Value = "zerossl.com; validationmethods=dns-01; accounturi=" + kid
			return s
		}), false},
		"issuewild allows the CA": {mod(func(s []CAARecord) []CAARecord { s[1].Value = "letsencrypt.org"; return s }), false},
		"critical flag":           {mod(func(s []CAARecord) []CAARecord { s[0].Flag = 128; return s }), false},
		"two issuewild, no issue": {[]CAARecord{goodSet()[1], goodSet()[1]}, false},
		"a parameter with no value": {mod(func(s []CAARecord) []CAARecord {
			s[0].Value = "letsencrypt.org; validationmethods=dns-01; accounturi"
			return s
		}), false},
		"a duplicated parameter": {mod(func(s []CAARecord) []CAARecord {
			s[0].Value = "letsencrypt.org; accounturi=" + kid + "; accounturi=" + kid
			return s
		}), false},
	}
	for name, c := range cases {
		if got := caaBinds(c.set, kid); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if caaBinds(goodSet(), "") {
		t.Error("an account with no kid_url is bound by a set")
	}
}

func (h *harness) caaStep() error {
	st, _ := h.store.Settings(t0ctx)
	return h.iss.checkCAA(t0ctx, st)
}

// The cadence of 5.6: every 5 minutes until seen, then hourly. A query with no answer changes nothing.
func TestCAACadenceAndNoAnswer(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.caa.err = ErrNoAnswer
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.caaSeen[certcheck.Panel] != nil {
		t.Fatal("seen with no answer")
	}
	// A query with no answer waits for the 5-minute cadence like any other; the next Tick does not ask again.
	noAnswerAsks := h.caa.asks
	if noAnswerAsks == 0 {
		t.Fatal("no query was sent")
	}
	h.clk.advance(5 * time.Second)
	h.caa.err = nil
	h.setPanelCAA(goodSet2(h))
	h.caa.sets["admin.example.ir"] = goodSet2(h)
	if err := h.caaStep(); err != nil || h.caa.asks != noAnswerAsks {
		t.Fatalf("a query with no answer was asked again inside 5 minutes (%d, %d)", h.caa.asks, noAnswerAsks)
	}
	h.clk.advance(CAAUntilSeen)
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.caaSeen[certcheck.Panel] == nil || h.store.caaSeen[certcheck.Admin] == nil {
		t.Fatal("not seen")
	}
	asks := h.caa.asks
	h.clk.advance(10 * time.Minute)
	if err := h.caaStep(); err != nil || h.caa.asks != asks {
		t.Fatalf("asked again inside the hour (%d, %d)", h.caa.asks, asks)
	}
	h.clk.advance(time.Hour)
	if err := h.caaStep(); err != nil || h.caa.asks == asks {
		t.Fatal("not asked after the hour")
	}
}

func goodSet2(h *harness) []CAARecord {
	k := h.store.accounts[LetsEncrypt].KidURL
	return []CAARecord{{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=" + k}, {Tag: "issuewild", Value: ";"}}
}

// A set that was seen and is gone stops the orders of that host (seen_at is cleared) and raises caa_missing when the automatic
// certificate is on; the set coming back closes it.
func TestCAARemovedStopsTheHostAndRaisesAnAlert(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoPanel = true
	h.setPanelCAA(goodSet2(h))
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.caaSeen[certcheck.Panel] == nil {
		t.Fatal("not seen")
	}
	h.caa.sets["panel.example.ir"] = nil
	h.clk.advance(2 * time.Hour)
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.caaSeen[certcheck.Panel] != nil || !h.store.hasAlert(AlertCAAMissing, "panel") {
		t.Fatalf("seen %v, alerts %v", h.store.caaSeen[certcheck.Panel], h.store.alerts)
	}
	// The admin host's switch is off: no alert for it, although its set is missing too.
	if h.store.hasAlert(AlertCAAMissing, "admin") {
		t.Fatal("an alert for a host with its switch off")
	}
	h.caa.sets["panel.example.ir"] = goodSet2(h)
	h.clk.advance(10 * time.Minute)
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertCAAMissing, "panel") || h.store.caaSeen[certcheck.Panel] == nil {
		t.Fatal("the set came back and the alert stayed")
	}
}

// The panel certificate names the claim host too, so the set counts as seen only when both hosts carry it: one that is missing
// or gone at the claim host leaves a stolen node able to get a certificate of it, and stops the order that names it.
func TestCAAOfThePanelNeedsTheClaimHostToo(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoPanel = true
	h.caa.sets["panel.example.ir"] = goodSet2(h)
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.caaSeen[certcheck.Panel] != nil || !h.store.hasAlert(AlertCAAMissing, "panel") {
		t.Fatalf("the claim host has no set: seen %v, alerts %v", h.store.caaSeen[certcheck.Panel], h.store.alerts)
	}
	id := h.queue(certcheck.Panel, PurposeIssue, panelNames())
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State == OrderDone || len(h.conn.obtained) != 0 {
		t.Fatalf("an order of a host with no set reached the CA: %+v", o)
	}
	h.setPanelCAA(goodSet2(h))
	h.clk.advance(CAAUntilSeen)
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.caaSeen[certcheck.Panel] == nil || h.store.hasAlert(AlertCAAMissing, "panel") {
		t.Fatalf("both hosts carry the set: seen %v, alerts %v", h.store.caaSeen[certcheck.Panel], h.store.alerts)
	}
}

// The CAA check never runs before the letsencrypt account is ready, because the records name its kid_url.
func TestCAANeedsTheLetsEncryptAccount(t *testing.T) {
	h := newHarness(t)
	h.caa.sets["panel.example.ir"] = goodSet()
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.caa.asks != 0 {
		t.Fatal("asked with no account")
	}
}

// What lego returns becomes a closed kind, from its types and statuses and never from its text.
func TestClassifyReadsTypesAndStatuses(t *testing.T) {
	pd := func(typ string, status int, detail string) error {
		return &legoacme.ProblemDetails{Type: typ, HTTPStatus: status, Detail: detail}
	}
	cases := []struct {
		name    string
		err     error
		account bool
		want    FailKind
	}{
		{"rate limited type", pd(legoacme.RateLimitedErrorType, 429, ""), false, FailRateLimited},
		{"429 of any type", pd("urn:x", http.StatusTooManyRequests, ""), false, FailRateLimited},
		{"terms", pd(legoacme.UserActionRequiredErrorType, 403, ""), false, FailTermsNeeded},
		{"eab", pd(legoacme.ExternalAccountRequiredErrorType, 403, ""), false, FailEABNeeded},
		{"already revoked", pd(legoacme.AlreadyRevokedErrorType, 400, ""), false, FailAlreadyRevoked},
		{"unauthorized in an order is a failed validation", pd(legoacme.UnauthorizedErrorType, 403, "Invalid response"), false, FailValidation},
		{"unauthorized about the account is a mismatch", pd(legoacme.UnauthorizedErrorType, 403, "key mismatch"), true, FailAccountMismatch},
		{"unauthorized about a deactivated account", pd(legoacme.UnauthorizedErrorType, 403, "Account is Deactivated"), true, FailAccountDeactivated},
		{"no such account", pd(legoacme.AccountDoesNotExistErrorType, 400, ""), true, FailAccountMismatch},
		{"dns problem", pd(legoacme.DNSErrorType, 400, ""), false, FailValidation},
		{"caa problem", pd(legoacme.CaaErrorType, 403, ""), false, FailValidation},
		{"server error", pd(legoacme.ServerInternalErrorType, 500, ""), false, FailUnreachable},
		{"a 503 of no type", pd("", 503, ""), false, FailUnreachable},
		{"another problem", pd(legoacme.MalformedErrorType, 400, ""), false, FailRefused},
		{"wrapped", errors.Join(errors.New("dns01: error presenting"), pd(legoacme.DNSErrorType, 400, "")), false, FailValidation},
		{"a deadline", errors.Join(errors.New("x"), errDeadline), false, FailUnreachable},
		{"unknown", errors.New("something else"), false, FailRefused},
		{"transport", errors.New("unable to communicate with the API server: boom"), false, FailUnreachable},
	}
	for _, c := range cases {
		got := classifyIn(c.err, c.account)
		if got.Kind != c.want {
			t.Errorf("%s: kind %d, want %d", c.name, got.Kind, c.want)
		}
	}
	if classify(nil) != nil {
		t.Error("nil is a failure")
	}
}

func TestCodeOfAndDetail(t *testing.T) {
	if codeOf(&CAError{Kind: FailTermsNeeded}) != CodeTermsNeeded || codeOf(errors.New("x")) != CodeRefused {
		t.Fatal("codeOf")
	}
	if got := printable("a\x00b\xffcéd", 10); got != "abcd" {
		t.Fatalf("printable %q", got)
	}
	if len(printable("0123456789", 4)) != 4 {
		t.Fatal("not cut")
	}
}

// O6-r1-1: lego wraps what Present returns, and Obtain must hand the order code the relay's own two answers unchanged, or
// waiting_node and names_unwanted are never reached with the real client.
func TestObtainErrorKeepsTheRelaysOwnAnswers(t *testing.T) {
	nn := &NodesNotReadyError{}
	wrapped := func(err error) error {
		// The shape of lego's: a per-name error joined into one, wrapped with %w.
		return fmt.Errorf("obtain: %w", errors.Join(errors.New("error: one or more domains had a problem"), fmt.Errorf("presenting: %w", err)))
	}
	var got *NodesNotReadyError
	if !errors.As(obtainError(wrapped(nn)), &got) || got != nn {
		t.Fatal("a NodesNotReadyError was turned into a CA error")
	}
	if !errors.Is(obtainError(wrapped(errUnwantedName)), errUnwantedName) {
		t.Fatal("errUnwantedName was turned into a CA error")
	}
	var ce *CAError
	if !errors.As(obtainError(errors.New("other")), &ce) || ce.Kind != FailRefused {
		t.Fatal("a CA failure is classified")
	}
}

// S42-2-1: a sighting is of the names that were asked and of the account the records name. After either changes it says nothing: the
// page would show the CNAME step of hosts that no CAA record limits. It goes at the next step, not after the hour, and a query with
// no answer does not bring it back.
func TestCAASightingGoesWithTheHostAndTheAccount(t *testing.T) {
	const newHost = "panel.other.ir"
	newNames := []string{newHost, "verify.other.ir"}
	subject := func(h *harness, host string) string {
		return certcheck.CAASubject(certcheck.Panel, host, h.store.accounts[LetsEncrypt].KidURL)
	}
	// seenAtOldHost returns a harness whose panel set was seen a minute ago, so the hourly cadence is far from due.
	seenAtOldHost := func(t *testing.T) *harness {
		h := newHarness(t)
		h.enable()
		h.setPanelCAA(goodSet2(h))
		if err := h.caaStep(); err != nil {
			t.Fatal(err)
		}
		if h.store.caaSeen[certcheck.Panel] == nil || h.store.caaFor[certcheck.Panel] != subject(h, "panel.example.ir") {
			t.Fatalf("not seen: %v %q", h.store.caaSeen[certcheck.Panel], h.store.caaFor[certcheck.Panel])
		}
		h.clk.advance(time.Minute)
		return h
	}
	gone := func(t *testing.T, h *harness) {
		t.Helper()
		if err := h.caaStep(); err != nil {
			t.Fatal(err)
		}
		if h.store.caaSeen[certcheck.Panel] != nil || h.store.caaFor[certcheck.Panel] != "" {
			t.Fatalf("the old sighting stays: %v %q", h.store.caaSeen[certcheck.Panel], h.store.caaFor[certcheck.Panel])
		}
	}

	t.Run("the host changes", func(t *testing.T) {
		h := seenAtOldHost(t)
		h.store.domains.PanelHost = newHost
		var asked []string
		// The admin host is on its own cadence and is not what this is about.
		h.caa.onAsk = func(host string) {
			if host != "admin.example.ir" {
				asked = append(asked, host)
			}
		}
		gone(t, h)
		// The set answers without the records, so the first host settles it.
		if !slices.Equal(asked, newNames[:1]) {
			t.Fatalf("asked %v", asked)
		}
		// Both new names carry the records: seen, for the new names.
		for _, n := range newNames {
			h.caa.sets[n] = goodSet2(h)
		}
		asked = nil
		h.clk.advance(CAAUntilSeen)
		if err := h.caaStep(); err != nil {
			t.Fatal(err)
		}
		if h.store.caaSeen[certcheck.Panel] == nil || h.store.caaFor[certcheck.Panel] != subject(h, newHost) || !slices.Equal(asked, newNames) {
			t.Fatalf("not seen at the new host: %v %q, asked %v", h.store.caaSeen[certcheck.Panel], h.store.caaFor[certcheck.Panel], asked)
		}
	})

	t.Run("the account changes", func(t *testing.T) {
		h := seenAtOldHost(t)
		h.store.accounts[LetsEncrypt].KidURL += "9"
		before := h.caa.asks
		gone(t, h) // the records name the old account
		if h.caa.asks == before {
			t.Fatal("not asked again at once for the new account")
		}
	})

	t.Run("no answer for the new host", func(t *testing.T) {
		h := seenAtOldHost(t)
		h.store.domains.PanelHost = newHost
		h.caa.err = ErrNoAnswer
		gone(t, h)
		h.clk.advance(2 * CAAAfterSeen)
		gone(t, h)
	})

	t.Run("after a restart", func(t *testing.T) {
		h := seenAtOldHost(t)
		h.store.domains.PanelHost = newHost
		h.iss.lastCAA = map[certcheck.Kind]caaLook{} // nothing of the last look survives in memory
		h.caa.err = ErrNoAnswer
		gone(t, h)
	})

	t.Run("the host is cleared", func(t *testing.T) {
		h := seenAtOldHost(t)
		h.store.domains.PanelHost = ""
		gone(t, h)
	})
}
