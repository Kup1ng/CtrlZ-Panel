package hubtrust_test

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// T-345 (D1): the zone the hub probes and role-checks through must not depend on how two zone names sort. LiveZones is sorted, so a
// window whose old zone sorts first used to probe the old zone for the whole window and, at transition_until, a 30 s cache could still hold
// a zone that the CA no longer covers.
func TestProbeZoneInBothSortOrders(t *testing.T) {
	now := time.Unix(2_000_000, 0)
	until := now.Add(24 * time.Hour)
	cases := []struct {
		name string
		z    store.HubZones
		at   time.Time
		want string
	}{
		{"no transition", store.HubZones{DNSZone: "dns.example.ir"}, now, "dns.example.ir"},
		{"no domain set", store.HubZones{}, now, hubtrust.PlaceholderZone},
		// The old zone sorts first (dns.example.ir < dns.zulu.ir): LiveZones puts it at [0], ProbeZone must still be the previous zone
		// until the lead and then the new one, and never the first of the sorted list by accident.
		{"old sorts first, early in the window", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}, now, "dns.example.ir"},
		{"old sorts first, just before the lead", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}, until.Add(-hubtrust.ProbeLead - time.Nanosecond), "dns.example.ir"},
		{"old sorts first, at the lead", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}, until.Add(-hubtrust.ProbeLead), "dns.zulu.ir"},
		{"old sorts first, at transition_until", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}, until, "dns.zulu.ir"},
		// The new zone sorts first: the answer is the same rule, so it is the previous zone until the lead.
		{"new sorts first, early in the window", store.HubZones{DNSZone: "dns.example.ir", PrevDNSZone: "dns.zulu.ir", TransitionUntil: until}, now, "dns.zulu.ir"},
		{"new sorts first, at the lead", store.HubZones{DNSZone: "dns.example.ir", PrevDNSZone: "dns.zulu.ir", TransitionUntil: until}, until.Add(-hubtrust.ProbeLead), "dns.example.ir"},
		{"ended window", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}, until.Add(time.Hour), "dns.zulu.ir"},
		{"previous zone fails the zone rule", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.com", TransitionUntil: until}, now, "dns.zulu.ir"},
		// dns.co.ir has the right shape; its remainder co.ir is a public suffix, so only the public-suffix part of the rule refuses it.
		{"previous zone is a public suffix", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.co.ir", TransitionUntil: until}, now, "dns.zulu.ir"},
		// A dns_zone the rule refuses is a zone the CA leaves out and no node has a leaf for: it is never the probe zone (review S1).
		{"invalid current zone, valid previous, early", store.HubZones{DNSZone: "dns.com", PrevDNSZone: "dns.example.ir", TransitionUntil: until}, now, "dns.example.ir"},
		{"invalid current zone, valid previous, after the lead", store.HubZones{DNSZone: "dns.com", PrevDNSZone: "dns.example.ir", TransitionUntil: until}, until.Add(-hubtrust.ProbeLead), "dns.example.ir"},
		{"invalid current zone, valid previous, window ended", store.HubZones{DNSZone: "dns.com", PrevDNSZone: "dns.example.ir", TransitionUntil: until}, until.Add(time.Hour), hubtrust.PlaceholderZone},
		{"invalid current zone, no window", store.HubZones{DNSZone: "dns.co.ir"}, now, hubtrust.PlaceholderZone},
		{"previous zone equals the current one", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.zulu.ir", TransitionUntil: until}, now, "dns.zulu.ir"},
		{"previous zone with no end", store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir"}, now, "dns.zulu.ir"},
	}
	for _, c := range cases {
		if got := hubtrust.ProbeZone(c.z, c.at); got != c.want {
			t.Errorf("%s: ProbeZone = %q, want %q", c.name, got, c.want)
		}
	}
}

// NextZoneChange names the two instants where the probe zone and the live list move by themselves, and none once both have passed.
func TestNextZoneChange(t *testing.T) {
	now := time.Unix(2_000_000, 0)
	until := now.Add(time.Hour)
	z := store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}
	for _, c := range []struct {
		at, want time.Time
	}{
		{now, until.Add(-hubtrust.ProbeLead)},
		{until.Add(-hubtrust.ProbeLead), until},
		{until.Add(-time.Second), until},
		{until, time.Time{}},
	} {
		if got := hubtrust.NextZoneChange(z, c.at); !got.Equal(c.want) {
			t.Errorf("NextZoneChange at %v = %v, want %v", c.at, got, c.want)
		}
	}
	if got := hubtrust.NextZoneChange(store.HubZones{DNSZone: "dns.zulu.ir"}, now); !got.IsZero() {
		t.Errorf("no transition: %v", got)
	}
}
