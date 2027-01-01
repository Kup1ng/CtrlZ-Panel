package nodeadmin_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
)

func TestValidZone(t *testing.T) {
	for zone, want := range map[string]bool{
		"dns.example.ir":         true,
		"dns.sub.example.com":    true,
		"dns.example.co.ir":      true,  // example.co.ir is a name someone owns under the public suffix co.ir
		"dns.ir":                 false, // one label after dns.
		"dns.co.ir":              false, // a public suffix
		"dns.blogspot.com":       false, // a private-section public suffix
		"example.ir":             false, // no dns. prefix
		"dnsx.example.ir":        false,
		"DNS.example.ir":         false, // the route lowers first; a capital here is refused
		"dns.example.ir.":        false,
		"dns..example.ir":        false,
		"dns.-example.ir":        false,
		"dns.exa_mple.ir":        false,
		"dns.":                   false,
		"":                       false,
		"dns.example.ir/path":    false,
		"dns.example.ir:8443":    false,
		"dns.xn--mgba3a4f16a.ir": false, // the IDN suffix of .ir that the list holds, in punycode
	} {
		if got := nodeadmin.ValidZone(zone); got != want {
			t.Errorf("ValidZone(%q) = %v, want %v", zone, got, want)
		}
	}
	// A label of 64 characters is one too long.
	long := "dns."
	for i := 0; i < 64; i++ {
		long += "a"
	}
	if nodeadmin.ValidZone(long + ".ir") {
		t.Error("a 64-character label was accepted")
	}
}

func TestCheckDomain(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	later, earlier := now.Add(24*time.Hour), now.Add(-24*time.Hour)
	set := nodeadmin.DomainState{DNSZone: "dns.example.ir"}
	phasing := nodeadmin.DomainState{DNSZone: "dns.example.ir", PrevDNSZone: "dns.old.ir", TransitionUntil: &later}
	phased := nodeadmin.DomainState{DNSZone: "dns.example.ir", PrevDNSZone: "dns.old.ir", TransitionUntil: &earlier}
	cases := []struct {
		name string
		in   nodeadmin.DomainInput
		cur  nodeadmin.DomainState
		want error
	}{
		{"first set", nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: "panel.example.ir", AdminHost: "admin.example.ir"}, nodeadmin.DomainState{}, nil},
		{"hosts cleared", nodeadmin.DomainInput{DNSZone: "dns.example.ir"}, set, nil},
		{"a host edit only", nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: "p.example.ir"}, phasing, nil},
		{"a zone change after the last one ended", nodeadmin.DomainInput{DNSZone: "dns.new.ir"}, phased, nil},
		{"a zone change", nodeadmin.DomainInput{DNSZone: "dns.new.ir"}, set, nil},
		{"a zone change during a transition", nodeadmin.DomainInput{DNSZone: "dns.new.ir"}, phasing, nodeadmin.ErrTransition},
		{"a bad zone", nodeadmin.DomainInput{DNSZone: "dns.co.ir"}, set, nodeadmin.ErrDomain},
		{"a panel under the zone", nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: "panel.dns.example.ir"}, set, nodeadmin.ErrDomain},
		{"a panel equal to the zone", nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: "dns.example.ir"}, set, nodeadmin.ErrDomain},
		{"a panel under the new zone", nodeadmin.DomainInput{DNSZone: "dns.new.ir", PanelHost: "a.dns.new.ir"}, set, nodeadmin.ErrDomain},
		{"a panel under the old zone during a transition", nodeadmin.DomainInput{DNSZone: "dns.example.ir", AdminHost: "a.dns.old.ir"}, phasing, nodeadmin.ErrDomain},
		{"a panel under the old zone after it ended", nodeadmin.DomainInput{DNSZone: "dns.example.ir", AdminHost: "a.dns.old.ir"}, phased, nil},
		{"a host that only ends like the zone", nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: "xdns.example.ir"}, set, nil},
		{"a host with a capital", nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: "Panel.example.ir"}, set, nodeadmin.ErrDomain},
		{"a host with a port", nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: "panel.example.ir:443"}, set, nodeadmin.ErrDomain},
		{"one name for both", nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: "x.example.ir", AdminHost: "x.example.ir"}, set, nodeadmin.ErrDomain},
	}
	for _, tc := range cases {
		err := nodeadmin.CheckDomain(tc.in, tc.cur, now)
		if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

// T-345: the admin gate agrees with the hub on the exact instant. The hub lists the old zone while now is before transition_until, so the window
// has ended at the instant itself, and a change of zone is allowed there; one nanosecond earlier it is still refused. Mutation it fails on:
// The claim host (verify. and the panel host without a leading "panel" label) may not be the admin host, and it must fit a Caddy file
// name: the install and domain-apply refuse both, so the settings do not take them (J46-trust1-2). The hosts in force are judged, so
// changing only the panel host or only the admin host is caught.
//
// Mutations: the requested pair alone judged; the panel host kept whole when it starts with "panel."; the length of the panel host
// judged instead of the claim host's.
func TestCheckDomainRefusesTheClaimHostAsTheAdminHost(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const zone = "dns.example.ir"
	served := nodeadmin.DomainState{DNSZone: zone, ServedPanel: "panel.example.ir", ServedAdmin: "admin.example.ir"}
	// A panel host of 249 characters is served, and its claim host, which is 7 longer, is not.
	long := strings.Repeat("a."+strings.Repeat("b", 60)+".", 3) + strings.Repeat("c", 57) + ".ir"
	if len(long) != nodeadmin.MaxServedHost {
		t.Fatalf("the long host has %d characters", len(long))
	}
	for _, tc := range []struct {
		name  string
		in    nodeadmin.DomainInput
		cur   nodeadmin.DomainState
		field string
	}{
		{"both requested", nodeadmin.DomainInput{PanelHost: "panel.example.ir", AdminHost: "verify.example.ir"}, served, "admin_host"},
		{"the admin host alone", nodeadmin.DomainInput{AdminHost: "verify.example.ir"}, served, "admin_host"},
		{"the panel host alone", nodeadmin.DomainInput{PanelHost: "panel.other.ir"},
			nodeadmin.DomainState{DNSZone: zone, ServedPanel: "panel.example.ir", ServedAdmin: "verify.other.ir"}, "admin_host"},
		{"a panel host with no panel label", nodeadmin.DomainInput{PanelHost: "example.ir", AdminHost: "verify.example.ir"}, served, "admin_host"},
		{"a claim host too long", nodeadmin.DomainInput{PanelHost: long}, served, "panel_host"},
		{"another admin host", nodeadmin.DomainInput{PanelHost: "panel.example.ir", AdminHost: "verify.admin.example.ir"}, served, ""},
		{"no panel host known", nodeadmin.DomainInput{AdminHost: "verify.example.ir"}, nodeadmin.DomainState{DNSZone: zone}, ""},
	} {
		tc.in.DNSZone = zone
		if f := nodeadmin.FailedDomainField(tc.in, tc.cur, now); f != tc.field {
			t.Errorf("%s: field %q, want %q", tc.name, f, tc.field)
		}
	}
}

// transitionRuns changed from now.Before(until) to !now.After(until), which the plus and minus 24 h cases of TestCheckDomain do not see.
func TestCheckDomainTransitionBoundary(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	in := nodeadmin.DomainInput{DNSZone: "dns.new.ir"}
	for _, tc := range []struct {
		name  string
		until time.Time
		want  error
	}{
		{"now equals the end", now, nil},
		{"now is a nanosecond before the end", now.Add(time.Nanosecond), nodeadmin.ErrTransition},
		{"now is a nanosecond after the end", now.Add(-time.Nanosecond), nil},
	} {
		until := tc.until
		cur := nodeadmin.DomainState{DNSZone: "dns.example.ir", PrevDNSZone: "dns.old.ir", TransitionUntil: &until}
		if err := nodeadmin.CheckDomain(in, cur, now); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
		// The gate and the list of live zones say the same about the instant: the old zone is live exactly when the change is refused.
		if live := len(cur.LiveZones(now)) == 2; live != (tc.want != nil) {
			t.Errorf("%s: old zone live %v, but the change is judged %v", tc.name, live, tc.want)
		}
	}
}

// A request that names no host leaves the host that serves now in force, and a zone must not swallow it (R34-r1-10); a
// host too long for the name of its Caddy snippet is refused where the admin can still change it (R34-r1-12).
func TestCheckDomainJudgesTheHostThatServes(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	served := nodeadmin.DomainState{DNSZone: "dns.old.ir", ServedPanel: "panel.dns.example.ir", ServedAdmin: "admin.example.ir"}
	in := nodeadmin.DomainInput{DNSZone: "dns.example.ir"}
	if err := nodeadmin.CheckDomain(in, served, now); !errors.Is(err, nodeadmin.ErrDomain) {
		t.Errorf("a zone over the served panel host: %v", err)
	}
	if f := nodeadmin.FailedDomainField(in, served, now); f != "panel_host" {
		t.Errorf("the failing field is %q", f)
	}
	// A request that names its own panel host is judged on that one, and the admin host that serves is outside the zone.
	in.PanelHost = "panel.example.ir"
	if err := nodeadmin.CheckDomain(in, served, now); err != nil {
		t.Errorf("a moved panel host is refused: %v", err)
	}
	// The served hosts are not judged by the grammar: a refusal for text the install chose would lock the admin out.
	odd := nodeadmin.DomainState{ServedPanel: "Panel_Odd", ServedAdmin: "admin.example.ir"}
	if err := nodeadmin.CheckDomain(nodeadmin.DomainInput{DNSZone: "dns.example.ir"}, odd, now); err != nil {
		t.Errorf("a served host of odd text blocks the zone: %v", err)
	}
	// The served hosts equal: one name for both dashboards.
	same := nodeadmin.DomainState{ServedPanel: "x.example.ir", ServedAdmin: "x.example.ir"}
	if err := nodeadmin.CheckDomain(nodeadmin.DomainInput{DNSZone: "dns.example.ir"}, same, now); !errors.Is(err, nodeadmin.ErrDomain) {
		t.Errorf("one served name for both: %v", err)
	}

	long := strings.Repeat(strings.Repeat("a", 61)+".", 4) + "bb" // 250 bytes
	if len(long) <= nodeadmin.MaxServedHost || !nodeadmin.ValidHost(long) {
		t.Fatalf("the test host is %d bytes", len(long))
	}
	if err := nodeadmin.CheckDomain(nodeadmin.DomainInput{DNSZone: "dns.example.ir", PanelHost: long}, nodeadmin.DomainState{}, now); !errors.Is(err, nodeadmin.ErrDomain) {
		t.Errorf("a host over the length of a snippet name: %v", err)
	}
}

// T-345 (D2): a new zone nested with a live one is refused as domain_invalid on dns_zone, in both directions. A node chooses the zone of a
// name by suffix, so with dns.example.ir and dns.x.dns.example.ir live the names under the inner one cannot be told apart from the outer's,
// and the reverse change would break the clients of the zone that is leaving.
func TestCheckDomainRefusesNestedZones(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	later, earlier := now.Add(24*time.Hour), now.Add(-24*time.Hour)
	outer := nodeadmin.DomainState{DNSZone: "dns.example.ir"}
	inner := nodeadmin.DomainState{DNSZone: "dns.x.dns.example.ir"}
	// The window ended with the previous zone nested under the current one: it is no longer live, so it judges nothing.
	endedNested := nodeadmin.DomainState{DNSZone: "dns.example.ir", PrevDNSZone: "dns.x.dns.example.ir", TransitionUntil: &earlier}
	// The window ended with a previous zone disjoint from the current one. Going back to it is a change to a zone that is not live, so it
	// is not compared with the stored prev: a version that counted an expired prev as live would refuse it (R4-1).
	endedDisjoint := nodeadmin.DomainState{DNSZone: "dns.new.ir", PrevDNSZone: "dns.old.ir", TransitionUntil: &earlier}
	// A running window: every change of zone is the 409, nested or not.
	running := nodeadmin.DomainState{DNSZone: "dns.example.ir", PrevDNSZone: "dns.old.ir", TransitionUntil: &later}
	cases := []struct {
		name string
		zone string
		cur  nodeadmin.DomainState
		want error
	}{
		{"below the live zone", "dns.x.dns.example.ir", outer, nodeadmin.ErrDomain},
		{"above the live zone", "dns.example.ir", inner, nodeadmin.ErrDomain},
		{"two labels below", "dns.y.x.dns.example.ir", outer, nodeadmin.ErrDomain},
		{"unchanged zone", "dns.example.ir", outer, nil},
		{"disjoint change", "dns.other.ir", outer, nil},
		{"a sibling that only ends like it", "dns.xdns.example.ir", outer, nil},
		{"a sibling under the same parent", "dns.y.example.ir", outer, nil},
		{"first set", "dns.example.ir", nodeadmin.DomainState{}, nil},
		{"after the window ended, the previous zone was nested and is not live", "dns.other.ir", endedNested, nil},
		{"return to the old zone after the window ended", "dns.old.ir", endedDisjoint, nil},
		{"nested during a running window is the transition refusal", "dns.x.dns.example.ir", running, nodeadmin.ErrTransition},
		{"back to the old zone during a window", "dns.old.ir", running, nodeadmin.ErrTransition},
	}
	for _, tc := range cases {
		in := nodeadmin.DomainInput{DNSZone: tc.zone}
		err := nodeadmin.CheckDomain(in, tc.cur, now)
		if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
		wantField := ""
		if errors.Is(tc.want, nodeadmin.ErrDomain) {
			wantField = "dns_zone"
		}
		if got := nodeadmin.FailedDomainField(in, tc.cur, now); got != wantField {
			t.Errorf("%s: field %q, want %q", tc.name, got, wantField)
		}
	}
}
