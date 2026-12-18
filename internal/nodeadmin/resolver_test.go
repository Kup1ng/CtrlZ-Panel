package nodeadmin

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func doh(addr string) Upstream {
	return Upstream{Kind: "doh", Address: addr, Bootstrap: netip.MustParseAddr("203.0.113.7")}
}

func known(tags ...string) func(string) bool {
	return func(t string) bool {
		for _, k := range tags {
			if k == t {
				return true
			}
		}
		return false
	}
}

func goodDoc() Resolver {
	return Resolver{
		Mode: "hybrid",
		Groups: []Group{
			{Name: "main", Upstreams: []Upstream{doh("dns.example.net/dns-query"), {Kind: "udp", Address: "198.51.100.9:53"}}},
			{Name: "streaming", Upstreams: []Upstream{{Kind: "dot", Address: "dot.example.net", Bootstrap: netip.MustParseAddr("2001:db8::53")}}},
		},
		Rules: []Rule{
			{MatchType: "suffix", MatchValue: "example.org", Group: "main"},
			{MatchType: "geosite", MatchValue: "geosite:netflix", Group: "streaming"},
			{MatchType: "qtype", MatchValue: "AAAA", Group: "main"},
			{MatchType: "tld", MatchValue: "com", Group: "main"},
			{Group: "main", Final: true},
		},
	}
}

func TestCheckAcceptsAGoodDocumentAndFillsWhatTheNodeWould(t *testing.T) {
	out, p := Check(goodDoc(), known("netflix"))
	if p != nil {
		t.Fatalf("refused: %v", p)
	}
	u := out.Groups[0].Upstreams
	if u[0].TimeoutMS != DefaultTimeoutMS || u[0].HealthSec != DefaultHealthSec {
		t.Errorf("defaults not applied: %+v", u[0])
	}
	if u[1].Address != "198.51.100.9:53" {
		t.Errorf("udp address %q", u[1].Address)
	}
	// A numeric host gives the bootstrap address by itself.
	d := goodDoc()
	d.Groups[0].Upstreams[0] = Upstream{Kind: "doh", Address: "[2001:db8::1]:8443/q"}
	out, p = Check(d, known("netflix"))
	if p != nil {
		t.Fatalf("numeric host refused: %v", p)
	}
	if got := out.Groups[0].Upstreams[0].Bootstrap; got != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("bootstrap %v", got)
	}
}

func TestCheckRefusals(t *testing.T) {
	loc := uuid.New()
	cases := []struct {
		name   string
		edit   func(d *Resolver)
		code   string
		field  string
		reason string
	}{
		{"mode", func(d *Resolver) { d.Mode = "mixed" }, CodeResolverInvalid, "mode", "invalid"},
		{"too many groups", func(d *Resolver) {
			d.Groups = nil
			for i := 0; i < MaxGroups+1; i++ {
				d.Groups = append(d.Groups, Group{Name: "g" + string(rune('a'+i)), Upstreams: []Upstream{{Kind: "udp", Address: "198.51.100.9:53"}}})
			}
			d.Rules = nil
		}, CodeResolverInvalid, "groups", "exceeded"},
		{"too many upstreams", func(d *Resolver) {
			ups := make([]Upstream, 0, MaxUpstreams+1)
			for i := 0; i <= MaxUpstreams; i++ {
				ups = append(ups, Upstream{Kind: "udp", Address: "198.51.100.9:53"})
			}
			d.Groups = []Group{{Name: "main", Upstreams: ups}}
			d.Rules = nil
		}, CodeResolverInvalid, "groups/0/upstreams", "exceeded"},
		{"too many rules", func(d *Resolver) {
			d.Rules = nil
			for i := 0; i <= MaxRules; i++ {
				d.Rules = append(d.Rules, Rule{MatchType: "domain", MatchValue: "a.example", Group: "main"})
			}
		}, CodeResolverInvalid, "rules", "exceeded"},
		{"group name", func(d *Resolver) { d.Groups[0].Name = "Main" }, CodeResolverInvalid, "groups/0/name", "invalid"},
		{"group repeated", func(d *Resolver) { d.Groups[1].Name = "main" }, CodeResolverInvalid, "groups/1/name", "duplicate"},
		{"empty group", func(d *Resolver) { d.Groups[1].Upstreams = nil; d.Rules = nil }, CodeResolverInvalid, "groups/1/upstreams", "empty"},
		{"upstream mode without upstream", func(d *Resolver) { d.Mode = "upstream"; d.Groups = nil; d.Rules = nil }, CodeResolverInvalid, "groups", "needs_upstream"},
		{"rule names no group", func(d *Resolver) { d.Rules[0].Group = "nope" }, CodeResolverInvalid, "rules/0/group", "unknown"},
		{"final not last", func(d *Resolver) { d.Rules[0].Final, d.Rules[0].MatchType, d.Rules[0].MatchValue = true, "", "" }, CodeResolverInvalid, "rules/0/final_default", "not_last"},
		{"final with a match", func(d *Resolver) { d.Rules[4].MatchType = "domain" }, CodeResolverInvalid, "rules/4/match_type", "final_has_match"},
		{"bad qtype", func(d *Resolver) { d.Rules[2].MatchValue = "NOPE" }, CodeResolverInvalid, "rules/2/match_value", "invalid"},
		{"tld of two labels", func(d *Resolver) { d.Rules[3].MatchValue = "co.uk" }, CodeResolverInvalid, "rules/3/match_value", "invalid"},
		{"unknown geosite", func(d *Resolver) { d.Rules[1].MatchValue = "geosite:nosuch" }, CodeResolverInvalid, "rules/1/match_value", "unknown_tag"},
		{"timeout", func(d *Resolver) { d.Groups[0].Upstreams[0].TimeoutMS = MaxTimeoutMS + 1 }, CodeResolverInvalid, "groups/0/upstreams/0/timeout_ms", "out_of_range"},
		{"health", func(d *Resolver) { d.Groups[0].Upstreams[0].HealthSec = -1 }, CodeResolverInvalid, "groups/0/upstreams/0/health_interval_s", "out_of_range"},
		{"scheme in address", func(d *Resolver) { d.Groups[0].Upstreams[0].Address = "https://dns.example.net" }, CodeResolverInvalid, "groups/0/upstreams/0/address", "invalid"},
		{"user part", func(d *Resolver) { d.Groups[0].Upstreams[0].Address = "u@dns.example.net" }, CodeResolverInvalid, "groups/0/upstreams/0/address", "invalid"},
		{"udp without a port", func(d *Resolver) { d.Groups[0].Upstreams[1].Address = "198.51.100.9" }, CodeResolverInvalid, "groups/0/upstreams/1/address", "invalid"},
		{"udp ipv4-mapped", func(d *Resolver) { d.Groups[0].Upstreams[1].Address = "[::ffff:198.51.100.9]:53" }, CodeResolverInvalid, "groups/0/upstreams/1/address", "invalid"},
		{"udp nat64", func(d *Resolver) { d.Groups[0].Upstreams[1].Address = "[64:ff9b::c633:6409]:53" }, CodeResolverInvalid, "groups/0/upstreams/1/address", "invalid"},
		{"udp with a bootstrap", func(d *Resolver) { d.Groups[0].Upstreams[1].Bootstrap = netip.MustParseAddr("198.51.100.9") }, CodeResolverInvalid, "groups/0/upstreams/1/bootstrap_ip", "not_for_udp"},
		{"hostname with no bootstrap", func(d *Resolver) { d.Groups[1].Upstreams[0].Bootstrap = netip.Addr{} }, CodeResolverInvalid, "groups/1/upstreams/0/bootstrap_ip", "required"},
		{"bootstrap embeds ipv4", func(d *Resolver) { d.Groups[1].Upstreams[0].Bootstrap = netip.MustParseAddr("2002:c633:6409::1") }, CodeResolverInvalid, "groups/1/upstreams/0/bootstrap_ip", "invalid"},
		{"numeric host and another bootstrap", func(d *Resolver) {
			d.Groups[0].Upstreams[0] = Upstream{Kind: "doh", Address: "203.0.113.1", Bootstrap: netip.MustParseAddr("203.0.113.2")}
		}, CodeResolverInvalid, "groups/0/upstreams/0/bootstrap_ip", "invalid"},
		{"host that reads as an address", func(d *Resolver) { d.Groups[0].Upstreams[0].Address = "127.1" }, CodeResolverInvalid, "groups/0/upstreams/0/address", "invalid"},
		{"tls name is an ip", func(d *Resolver) { d.Groups[0].Upstreams[0].TLSName = "203.0.113.7" }, CodeResolverInvalid, "groups/0/upstreams/0/tls_name", "invalid"},
		{"path on dot", func(d *Resolver) { d.Groups[1].Upstreams[0].Address = "dot.example.net/x" }, CodeResolverInvalid, "groups/1/upstreams/0/address", "path_only_for_doh"},
		{"look-alike script", func(d *Resolver) { d.Groups[0].Upstreams[0].Address = "dns.exаmple.net" }, CodeResolverInvalid, "groups/0/upstreams/0/address", "invalid"},
		{"via on dot", func(d *Resolver) { d.Groups[1].Upstreams[0].Via = loc }, CodeViaKind, "groups/1/upstreams/0/via_location_id", "kind"},
		{"via on udp", func(d *Resolver) { d.Groups[0].Upstreams[1].Via = loc }, CodeViaKind, "groups/0/upstreams/1/via_location_id", "kind"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := goodDoc()
			c.edit(&d)
			_, p := Check(d, known("netflix"))
			if p == nil {
				t.Fatal("accepted")
			}
			if p.Code != c.code || p.Field != c.field || p.Reason != c.reason {
				t.Fatalf("got %v, want %s %s %s", p, c.code, c.field, c.reason)
			}
			// A refusal never repeats the value that was refused.
			if strings.Contains(p.Error(), "example") {
				t.Fatalf("the refusal quotes a value: %v", p)
			}
		})
	}
}

func TestViaAllowedForDoH(t *testing.T) {
	d := goodDoc()
	d.Groups[0].Upstreams[0].Via = uuid.New()
	out, p := Check(d, known("netflix"))
	if p != nil {
		t.Fatalf("refused: %v", p)
	}
	if out.Groups[0].Upstreams[0].Via == uuid.Nil {
		t.Fatal("the location was dropped")
	}
}

func TestGeositeIRNeedsNoCatalog(t *testing.T) {
	d := goodDoc()
	d.Rules[1].MatchValue = "geosite:ir"
	if _, p := Check(d, nil); p != nil {
		t.Fatalf("geosite:ir refused: %v", p)
	}
}

func TestCheckLeavesItsInputAlone(t *testing.T) {
	d := goodDoc()
	_, _ = Check(d, known("netflix"))
	if d.Groups[0].Upstreams[0].TimeoutMS != 0 || d.Groups[0].Upstreams[1].Address != "198.51.100.9:53" {
		t.Fatal("the input was changed")
	}
}

func TestLoopAddr(t *testing.T) {
	if got := LoopAddr(Upstream{Kind: "udp", Address: "198.51.100.9:5353"}); got != netip.MustParseAddr("198.51.100.9") {
		t.Errorf("udp: %v", got)
	}
	if got := LoopAddr(Upstream{Kind: "dot", Address: "x.example", Bootstrap: netip.MustParseAddr("203.0.113.7")}); got != netip.MustParseAddr("203.0.113.7") {
		t.Errorf("dot: %v", got)
	}
}

// TestLoopField: the field of upstream_loop is the input the looping address was typed in.
func TestLoopField(t *testing.T) {
	for _, c := range []struct {
		u    Upstream
		want string
	}{
		{Upstream{Kind: "udp", Address: "198.51.100.9:53"}, "address"},
		{doh("dns.example.net/dns-query"), "bootstrap_ip"},
		{Upstream{Kind: "dot", Address: "dot.example.net:853", Bootstrap: netip.MustParseAddr("203.0.113.7")}, "bootstrap_ip"},
		{Upstream{Kind: "doh", Address: "203.0.113.7/dns-query", Bootstrap: netip.MustParseAddr("203.0.113.7")}, "address"},
		{Upstream{Kind: "dot", Address: "[2001:db8::1]:853", Bootstrap: netip.MustParseAddr("2001:db8::1")}, "address"},
		{Upstream{Kind: "dot", Address: "2001:db8::1", Bootstrap: netip.MustParseAddr("2001:db8::1")}, "address"},
	} {
		if got := LoopField(c.u); got != c.want {
			t.Errorf("%+v: field %q, want %q", c.u, got, c.want)
		}
	}
}
