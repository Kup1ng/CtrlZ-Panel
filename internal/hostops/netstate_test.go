package hostops

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

const addrJSON = `[
 {"ifname":"lo","mtu":65536,"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
 {"ifname":"eth0","mtu":1500,"addr_info":[{"family":"inet","local":"203.0.113.10","prefixlen":24,"scope":"global"},
   {"family":"inet6","local":"2001:db8:1::10","prefixlen":64,"scope":"global"},{"family":"inet6","local":"fe80::10","prefixlen":64,"scope":"link"}]},
 {"ifname":"eth1","mtu":1450,"addr_info":[{"family":"inet","local":"10.0.0.2","prefixlen":24,"scope":"global"}]},
 {"ifname":"br-cz-web","mtu":1500,"addr_info":[{"family":"inet","local":"10.213.1.1","prefixlen":24,"scope":"global"}]}]`
const route4JSON = `[{"dst":"default","gateway":"203.0.113.1","dev":"eth0","protocol":"dhcp"},{"dst":"203.0.113.0/24","dev":"eth0","protocol":"kernel"},
 {"dst":"10.0.0.0/24","dev":"eth1","protocol":"kernel"},{"dst":"10.9.0.0/16","gateway":"10.0.0.1","dev":"eth1","protocol":"static"},{"dst":"10.213.1.0/24","dev":"br-cz-web","protocol":"kernel"}]`
const route6JSON = `[{"dst":"default","gateway":"fe80::1","dev":"eth0","protocol":"ra"},{"dst":"2001:db8:1::/64","dev":"eth0","protocol":"ra"},{"dst":"fe80::/64","dev":"eth0","protocol":"kernel"}]`

func liveNet(t *testing.T) NetState {
	t.Helper()
	var ns NetState
	var err error
	if ns.Ifaces, err = ParseIPAddr([]byte(addrJSON)); err != nil {
		t.Fatal(err)
	}
	if ns.Routes4, err = ParseIPRoute([]byte(route4JSON), false); err != nil {
		t.Fatal(err)
	}
	if ns.Routes6, err = ParseIPRoute([]byte(route6JSON), true); err != nil {
		t.Fatal(err)
	}
	return ns
}

func TestCaptureThenCheckIsClean(t *testing.T) {
	ns := liveNet(t)
	pair := LinkPair{netip.MustParseAddr("fe80::1"), "aa:bb:cc:dd:ee:01"}
	h := CaptureHostFile(ns, []netip.Addr{netip.MustParseAddr("10.0.0.53")}, []LinkPair{pair}, nil)
	if h.Uplink4 == nil || h.Uplink4.Iface != "eth0" || h.Uplink6 != "eth0" || len(h.Router6) != 1 || h.Gateway6.IsValid() {
		t.Fatalf("captured %+v", h)
	}
	if len(h.Static4) != 1 || h.Static4[0].Iface != "eth1" || h.Static4[0].MTU != 1450 || len(h.Static4[0].Routes) != 1 {
		t.Fatalf("static4 %+v", h.Static4)
	}
	if len(h.Addr6) != 1 || len(h.Route6) != 1 {
		t.Fatalf("v6 lines %+v %+v", h.Addr6, h.Route6)
	}
	if fails := CheckNet(h, ns, []netip.Addr{netip.MustParseAddr("10.0.0.53")}); len(fails) != 0 {
		t.Fatalf("a freshly captured host fails: %v", fails)
	}
	// The same host as the host file formats and parses it.
	again, _ := ParseHostFile(FormatHostFile(h))
	if fails := CheckNet(again, ns, nil); len(fails) != 0 {
		t.Fatalf("after a round trip: %v", fails)
	}
}

func TestStaticIPv6DefaultRouteCapturesGateway6(t *testing.T) {
	ns := liveNet(t)
	ns.Routes6[0].Protocol = "static"
	ns.Routes6[0].Via = netip.MustParseAddr("2001:db8:1::1")
	h := CaptureHostFile(ns, nil, nil, nil)
	if h.Gateway6 != netip.MustParseAddr("2001:db8:1::1") || len(h.Router6) != 0 {
		t.Fatalf("%+v", h)
	}
	if fails := CheckNet(h, ns, nil); len(fails) != 0 {
		t.Fatalf("%v", fails)
	}
}

func failsText(fs []InputFailure) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.Rule)
	}
	return strings.Join(s, "|")
}

func TestCheckNetFindsEachDrift(t *testing.T) {
	pair := LinkPair{netip.MustParseAddr("fe80::1"), "aa:bb:cc:dd:ee:01"}
	base := func() (HostFile, NetState) {
		ns := liveNet(t)
		return CaptureHostFile(ns, []netip.Addr{netip.MustParseAddr("10.0.0.53")}, []LinkPair{pair}, nil), ns
	}
	cases := []struct {
		name string
		mut  func(*HostFile, *NetState, *[]netip.Addr)
		want string
	}{
		{"a new address on the private interface", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Ifaces[2].Addrs = append(ns.Ifaces[2].Addrs, NetAddr{Prefix: netip.MustParsePrefix("10.0.0.3/1"), Global: true})
		}, "its static4 lines do not name"},
		{"a /1 route by hand", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Routes4 = append(ns.Routes4, NetRoute{Prefix: netip.MustParsePrefix("0.0.0.0/1"), Dev: "eth1", Via: netip.MustParseAddr("10.0.0.99")})
		}, "IPv4 route that the static4"},
		{"an interface added after install", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Ifaces = append(ns.Ifaces, NetIface{Name: "eth2", Addrs: []NetAddr{{Prefix: netip.MustParsePrefix("172.20.0.5/12")}}})
		}, "has no static4 lines"},
		{"uplink4 address changed", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Ifaces[1].Addrs[0].Prefix = netip.MustParsePrefix("203.0.113.99/24")
		}, "uplink4 does not hold"},
		{"uplink4 gateway changed", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Routes4[0].Via = netip.MustParseAddr("203.0.113.254")
		}, "uplink4 has no default route"},
		{"default route by another interface", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Routes4 = append(ns.Routes4, NetRoute{Default: true, Dev: "eth1", Via: netip.MustParseAddr("10.0.0.1")})
		}, "a default route leaves"},
		{"forged router", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Routes6[0].Via = netip.MustParseAddr("fe80::99")
		}, "no IPv6 default route through"},
		{"new SLAAC address", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Ifaces[1].Addrs = append(ns.Ifaces[1].Addrs, NetAddr{Prefix: netip.MustParsePrefix("2001:db8:2::5/64"), Global: true})
		}, "no addr6 line names"},
		{"forged on-link prefix", func(h *HostFile, ns *NetState, _ *[]netip.Addr) {
			ns.Routes6 = append(ns.Routes6, NetRoute{Prefix: netip.MustParsePrefix("2000::/3"), Dev: "eth0", Protocol: "ra"})
		}, "no route6 line names"},
		{"a live resolver that is not pinned", func(h *HostFile, ns *NetState, live *[]netip.Addr) {
			*live = []netip.Addr{netip.MustParseAddr("10.0.0.53"), netip.MustParseAddr("8.8.8.8")}
		}, "not pinned"},
	}
	for _, c := range cases {
		h, ns := base()
		live := []netip.Addr{netip.MustParseAddr("10.0.0.53")}
		c.mut(&h, &ns, &live)
		got := failsText(CheckNet(h, ns, live))
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: failures %q, want one with %q", c.name, got, c.want)
		}
	}
}

func TestParseIPJSONRefusesGarbageAndHugeOutput(t *testing.T) {
	if _, err := ParseIPAddr([]byte("not json")); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := ParseIPRoute(make([]byte, maxIPJSON+1), false); err == nil {
		t.Error("huge output accepted")
	}
}

func TestParseNeighboursKeepsOnlyEntriesWithALinkAddress(t *testing.T) {
	got, err := ParseNeighbours([]byte(`[{"dst":"fe80::1","dev":"eth0","lladdr":"AA:BB:CC:DD:EE:01","router":true,"state":["REACHABLE"]},` +
		`{"dst":"fe80::2","dev":"eth0","state":["FAILED"]},{"dst":"not-an-address","lladdr":"aa:bb:cc:dd:ee:03"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[netip.MustParseAddr("fe80::1")] != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("got %v, want the one entry with a link address, lower-cased", got)
	}
	if _, err := ParseNeighbours([]byte("nope")); err == nil {
		t.Error("a non-JSON answer was accepted")
	}
}

func TestReadNeighboursRefusesAnOddInterfaceName(t *testing.T) {
	if _, err := ReadNeighbours(context.Background(), nil, "eth0; reboot"); err == nil {
		t.Fatal("an interface name with a shell word reached the runner")
	}
}
