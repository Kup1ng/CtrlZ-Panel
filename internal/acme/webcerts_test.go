package acme

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// The issuer's rules for the certificates of the web hosts (p6-ops 5.11).

// A host order waits for its CNAME without asking the CA: it is not failed, so no pause is spent, and after a day of waiting the
// alert says why. Catches: an order taken to the CA without the CNAME, a hold that fails the order (which would pause the set
// for six hours), and an order that waits for ever with nobody told.
func TestAHostOrderWaitsForItsCNAME(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoPanel = true
	h.records("panel.example.ir", "verify.example.ir")
	delete(h.caa.cnames, "_acme-challenge.verify.example.ir") // one name of the two is enough to hold the order
	id := h.queue(certcheck.Panel, PurposeIssue, panelNames())
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	o := h.orderState(id)
	if o.State != OrderQueued || o.ErrorCode != CodeCNAMEMissing || o.FinishedAt != nil || !o.NextTryAt.Equal(h.clk.now().Add(CAAUntilSeen)) {
		t.Fatalf("the held order: %+v", o)
	}
	if len(h.conn.obtained) != 0 {
		t.Fatal("the CA was asked")
	}
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertRenewFailed, "panel") {
		t.Fatal("alert at once")
	}
	h.clk.advance(RenewFailedAfter)
	if err := h.plan(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertRenewFailed, "panel") {
		t.Fatal("no alert after a day of waiting")
	}
	// The record stands: the same order goes to the CA.
	h.records("panel.example.ir", "verify.example.ir")
	h.clk.advance(CAAUntilSeen)
	if err := h.process(true); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(id); o.State != OrderDone {
		t.Fatalf("after the CNAME: %+v", o)
	}
}

// A CNAME into our zone with no CAA set lets whoever holds a node get a certificate of that host, switch or no switch.
// Catches: the alert kept behind the switch, and an alert for a host that points nowhere.
func TestACNAMEWithoutCAARaisesAnAlertWithTheSwitchOff(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.caa.cnames["_acme-challenge.admin.example.ir"] = "_acme-challenge.dns.example.ir."
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertCAAMissing, "admin") {
		t.Fatalf("alerts: %v", h.store.alerts)
	}
	if h.store.hasAlert(AlertCAAMissing, "panel") {
		t.Fatal("an alert for a host with no CNAME and no switch")
	}
}

// A CNAME to another name is not the same as none: the way back removes the CAA records only once no CNAME stands (5.11 item 7).
// Catches: the two states stored alike, which shows a stray CNAME as gone; and a mark that stays after the record is removed.
func TestACNAMEToAnotherNameIsNotReadAsNone(t *testing.T) {
	h := newHarness(t)
	h.enable()
	name := "_acme-challenge.admin.example.ir"
	for _, step := range []struct {
		target      string
		seen, other bool
	}{
		{"_acme-challenge.old.example.ir.", false, true},
		{"_acme-challenge.dns.example.ir.", true, false},
		{"_acme-challenge.old.example.ir.", false, true},
		{"", false, false},
	} {
		h.caa.cnames[name] = step.target
		if step.target == "" {
			delete(h.caa.cnames, name)
		}
		h.clk.advance(CAAAfterSeen)
		if err := h.caaStep(); err != nil {
			t.Fatal(err)
		}
		if got := h.sighting(SlotAdmin); (got.CNAME != nil) != step.seen || got.OtherCNAME != step.other {
			t.Errorf("CNAME %q: seen %v other %v, want %v %v", step.target, got.CNAME != nil, got.OtherCNAME, step.seen, step.other)
		}
		if h.sighting(SlotPanel).OtherCNAME {
			t.Errorf("CNAME %q of the admin host marks the panel host", step.target)
		}
	}
}

// Who answers for the CNAME's target does not depend on the zones that serve now: the zone of before a change may still be delegated to the nodes,
// and a name further away may lead there. Catches: the alarm judged by the live zones, which closed it when a transition ended with the CNAMEs still
// pointing at the old zone, and which never opened it for a CNAME that reaches the zone one hop later.
func TestACNAMEAnywhereWithoutCAAKeepsTheAlarm(t *testing.T) {
	for name, target := range map[string]string{
		"the zone of before the change": "_acme-challenge.dns.example.ir.",
		"one hop further on":            "_acme-challenge.relay.example.com.",
	} {
		h := newHarness(t)
		h.enable()
		h.caa.cnames["_acme-challenge.admin.example.ir"] = target
		if err := h.caaStep(); err != nil {
			t.Fatal(err)
		}
		if !h.store.hasAlert(AlertCAAMissing, "admin") {
			t.Fatalf("%s: alerts %v", name, h.store.alerts)
		}
		// The transition is over: only the new zone serves, and nothing changed at the registrar.
		h.store.domains.CurrentZone, h.store.domains.LiveZones = "dns2.example.ir", []string{"dns2.example.ir"}
		h.clk.advance(CAAAfterSeen)
		if err := h.caaStep(); err != nil {
			t.Fatal(err)
		}
		if !h.store.hasAlert(AlertCAAMissing, "admin") {
			t.Fatalf("%s: the alarm closed although nothing changed in DNS", name)
		}
		delete(h.caa.cnames, "_acme-challenge.admin.example.ir")
		h.clk.advance(CAAAfterSeen)
		if err := h.caaStep(); err != nil {
			t.Fatal(err)
		}
		if h.store.hasAlert(AlertCAAMissing, "admin") {
			t.Fatalf("%s: the CNAME is gone and the alarm stayed", name)
		}
	}
}

// The alarm does not wait for an account of ours: a deactivated or lost one is when the CAA records are edited. Without a ready account a set is judged
// only by whether it lets a CA issue without naming an account. Catches: no query without a ready account (no alarm while a node's thief can get a
// certificate from any CA), an alarm for a set that still binds to an account, and a sighting recorded that nothing could judge.
func TestTheAlarmNeedsNoReadyAccount(t *testing.T) {
	bound := CAARecord{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.test/acct/gone"}
	noWild := CAARecord{Tag: "issuewild", Value: ";"}
	cases := map[string]struct {
		set   []CAARecord
		alarm bool
	}{
		"no record":                      {nil, true},
		"no issue record":                {[]CAARecord{noWild}, true},
		"a CA with no account":           {[]CAARecord{bound, {Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01"}}, true},
		"an empty account":               {[]CAARecord{{Tag: "ISSUE", Value: "letsencrypt.org; accounturi="}}, true},
		"bound to the account of before": {[]CAARecord{bound, noWild}, false},
		"no CA at all":                   {[]CAARecord{{Tag: "issue", Value: ";"}}, false},
	}
	for _, state := range []AccountState{AccountNew, AccountTerms, AccountFailed} {
		for name, c := range cases {
			h := newHarness(t)
			a := *h.store.accounts[LetsEncrypt]
			a.State = state
			h.store.accounts[LetsEncrypt] = &a
			h.caa.sets["admin.example.ir"] = c.set
			h.caa.cnames["_acme-challenge.admin.example.ir"] = "_acme-challenge.dns.example.ir."
			if err := h.caaStep(); err != nil {
				t.Fatal(err)
			}
			if got := h.store.hasAlert(AlertCAAMissing, "admin"); got != c.alarm {
				t.Errorf("%s, account %s: alarm %v, want %v", name, state, got, c.alarm)
			}
			if h.sighting(SlotAdmin).CAA != nil {
				t.Errorf("%s, account %s: seen with no account", name, state)
			}
			if h.store.hasAlert(AlertCAAMissing, "panel") {
				t.Errorf("%s, account %s: an alarm for hosts with no CNAME", name, state)
			}
		}
	}
}

// With the switch on and the account gone, "the records are gone" cannot be judged, so an alarm that stands is left alone until it can be, or until the
// switch is turned off. Catches: an account that goes away closing the alarm of records that are still missing.
func TestAnAccountThatGoesAwayDoesNotCloseTheAlarm(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.store.settings.AutoAdmin = true
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertCAAMissing, "admin") {
		t.Fatalf("alerts: %v", h.store.alerts)
	}
	a := *h.store.accounts[LetsEncrypt]
	a.State = AccountFailed
	h.store.accounts[LetsEncrypt] = &a
	h.clk.advance(CAAAfterSeen)
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if !h.store.hasAlert(AlertCAAMissing, "admin") {
		t.Fatal("closed with nothing put right")
	}
	h.store.settings.AutoAdmin = false
	h.clk.advance(CAAAfterSeen)
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.store.hasAlert(AlertCAAMissing, "admin") {
		t.Fatal("the switch is off, no CNAME stands, and the alarm stayed")
	}
}

// What was seen at one host says nothing about the next one: a new admin host is asked at once and starts with nothing seen.
// Catches: sightings carried over to the new host, which would open the switch or an order for a host with no CAA set.
func TestAChangeOfHostTakesTheSightingsAway(t *testing.T) {
	h := newHarness(t)
	h.enable()
	h.records("panel.example.ir", "verify.example.ir", "admin.example.ir")
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	if h.sighting(SlotAdmin).CAA == nil {
		t.Fatal("not seen")
	}
	h.store.domains.AdminHost = "console.example.ir"
	st, err := h.store.Settings(t0ctx)
	if err != nil {
		t.Fatal(err)
	}
	kid := h.store.accounts[LetsEncrypt].KidURL
	if got := st.At(SlotAdmin, h.store.domains, kid); got.CAA != nil || got.CNAME != nil {
		t.Fatalf("the old host's sighting counts for the new one: %+v", got)
	}
	asks := h.caa.asks
	if err := h.caaStep(); err != nil {
		t.Fatal(err)
	}
	st, err = h.store.Settings(t0ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The new host answers no CNAME, which is of the new names; the CAA text is gone with the time.
	want := SeenFor{CNAME: certcheck.CNAMESubject(certcheck.Admin, "console.example.ir", "dns.example.ir")}
	if h.caa.asks == asks || st.AdminFor != want || st.Seen.Admin.CAA != nil || st.Seen.Admin.CNAME != nil {
		t.Fatalf("after the change: asked %v, made for %+v, sighting %+v", h.caa.asks != asks, st.AdminFor, st.Seen.Admin)
	}
	if st.Seen.Panel.CAA == nil {
		t.Fatal("the panel host did not change and lost its sighting")
	}
}

// The panel's certificate names the claim host too, so a row without it does not serve for the set. Catches: the claim host
// never ordered on a server that already has a certificate of the panel host.
func TestAPanelRowWithoutTheClaimHostLeavesTheSetDue(t *testing.T) {
	for name, c := range map[string]struct {
		names []string
		due   bool
	}{"the panel host alone": {[]string{"panel.example.ir"}, true}, "both names": {panelNames(), false}} {
		h := newHarness(t)
		h.enable()
		h.store.settings.AutoPanel = true
		now := h.clk.now()
		h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
		h.addRow(certcheck.Panel, SourceIssued, c.names, now, now.Add(90*day))
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		if got := len(h.openOrders()) == 1; got != c.due {
			t.Errorf("%s: an order %v, want %v", name, got, c.due)
		}
	}
}

// While the owner's upload is served, an issued certificate is still kept ready: the chosen row does not count for the renewal.
// Catches: a long upload that stops the renewals, which leaves no certificate to go back to and none to take over in the last
// days of the upload.
func TestTheChosenRowDoesNotStopTheRenewal(t *testing.T) {
	for _, chosen := range []bool{false, true} {
		h := newHarness(t)
		h.enable()
		h.store.settings.AutoAdmin = true
		now := h.clk.now()
		h.addRow(certcheck.Wildcard, SourceIssued, zoneSet, now, now.Add(90*day))
		h.addRow(certcheck.Admin, SourceIssued, adminSet, now.Add(-60*day), now.Add(30*day)) // past half
		up := h.addRow(certcheck.Admin, SourceUploaded, adminSet, now, now.Add(300*day))
		if chosen {
			h.store.domains.ChosenAdmin = Choice{ID: &up.ID, At: &now}
		}
		if err := h.plan(); err != nil {
			t.Fatal(err)
		}
		if got := len(h.openOrders()) == 1; got != chosen {
			t.Errorf("chosen %v: an order %v", chosen, got)
		}
	}
}
