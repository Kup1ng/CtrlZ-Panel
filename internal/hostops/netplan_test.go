package hostops

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// S51-2-2: each uplink is judged by itself. A host whose two uplinks are two interfaces is refused for either one that netplan does not
// manage, and a second interface netplan does not manage is still written under its own name.
func TestNetplanRefusesEitherUplinkItDoesNotManage(t *testing.T) {
	h, fails := ParseHostFile("uplink4 eth0 203.0.113.10/24 203.0.113.1\nuplink6 eth2\nstatic4 eth1 addr 10.0.0.2/24\n")
	if len(fails) != 0 {
		t.Fatal(fails)
	}
	managed := netplanDef{id: "x", kind: "ethernet"}
	for _, lost := range []string{"eth0", "eth2"} {
		carries := map[string]netplanDef{"eth0": managed, "eth2": {id: "y", kind: "ethernet"}}
		delete(carries, lost)
		if err := netplanBlocked(h, carries); err == nil || !strings.Contains(err.Error(), "does not manage "+lost) {
			t.Errorf("%s unmanaged: %v", lost, err)
		}
	}
	if err := netplanBlocked(h, map[string]netplanDef{"eth0": managed, "eth2": {id: "y", kind: "ethernet"}}); err != nil {
		t.Errorf("an unmanaged second interface: %v", err)
	}
}

// S51-2-3: a definition of a type the override has no section for is left out of it: under `ethernets:` netplan refuses the whole file,
// and `install` stopped there on every run of a host with a tunnel. Its lines are then no reason to refuse either.
// Mutation: writing such a definition as an ethernet puts wg0 into the file.
func TestNetplanOverrideLeavesOutADefinitionItHasNoSectionFor(t *testing.T) {
	pre := netip.MustParsePrefix
	h, fails := ParseHostFile("uplink4 eth0 203.0.113.10/24 203.0.113.1\nstatic4 wg0 addr 10.8.0.1/24\nstatic4 dum0 addr 10.7.0.1/32\n")
	if len(fails) != 0 {
		t.Fatal(fails)
	}
	k := newInstallKit(t)
	env, _, _ := k.env(t, goodFacts())
	run := &fakeRun{netplanStatus: `{"eth0": {"type": "ethernet", "id": "eth0"}, "wg0": {"type": "tunnel", "id": "wg0"},
		"dum0": {"type": "dummy-device", "id": "all"}, "dum1": {"type": "dummy-device", "id": "all"}}`}
	env.Run, env.Sleep = run, func(time.Duration) {}
	env.Net = func(context.Context) (NetState, error) {
		return NetState{Ifaces: []NetIface{{Name: "wg0", Addrs: []NetAddr{{Prefix: pre("10.8.0.9/24")}}}}}, nil
	}
	if err := (&installRun{env: env}).applyNetplan(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(env.Paths.Netplan)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "wg0") || strings.Contains(string(got), "dum0") || !strings.Contains(string(got), "\n    eth0:\n") {
		t.Errorf("the override:\n%s", got)
	}
}

// S51-2-4: a route a second interface holds and its lines do not name goes with DHCPv4 like an address does: it is refused before
// anything is written, and a named one is waited for after the apply.
// Mutations: looking at addresses only; leaving routes out of reachedBy.
func TestNetplanOverrideThatWouldTakeARouteAwayIsNotWritten(t *testing.T) {
	pre, ip := netip.MustParsePrefix, netip.MustParseAddr
	h, _ := ParseHostFile(sampleHostFile)
	addrs := []NetIface{{Name: "eth1", Addrs: []NetAddr{{Prefix: pre("10.0.0.2/24")}}}}
	named := NetRoute{Prefix: pre("10.9.0.0/16"), Via: ip("10.0.0.1"), Dev: "eth1", Protocol: "dhcp"}
	// The kernel's route of the address, a route of the address's own subnet and a route of an interface with no lines are not asked for.
	fine := NetState{Ifaces: addrs, Routes4: []NetRoute{named,
		{Prefix: pre("10.0.0.0/24"), Dev: "eth1", Protocol: "kernel"},
		{Prefix: pre("10.0.0.0/24"), Dev: "eth1", Protocol: "dhcp"},
		{Prefix: pre("172.16.0.0/24"), Dev: "eth9", Protocol: "dhcp"}}}
	if err := takenAway(h, fine); err != nil {
		t.Errorf("%v", err)
	}
	for _, c := range []struct {
		r    NetRoute
		want string
	}{
		{NetRoute{Prefix: pre("10.20.0.0/16"), Via: ip("10.0.0.1"), Dev: "eth1", Protocol: "dhcp"}, "the route to 10.20.0.0/16 through 10.0.0.1"},
		{NetRoute{Prefix: pre("10.30.0.1/32"), Dev: "eth1"}, "the route to 10.30.0.1/32 on the link"},
	} {
		ns := fine
		ns.Routes4 = append([]NetRoute{c.r}, fine.Routes4...)
		if err := takenAway(h, ns); err == nil || !strings.Contains(err.Error(), "eth1 has "+c.want) {
			t.Errorf("error %v, want %s", err, c.want)
		}
	}
	has := reachedBy(h, fine)
	if !has["the route to 10.9.0.0/16 of eth1 through 10.0.0.1"] || has["the route to 172.16.0.0/24 of eth9 on the link"] ||
		has["the route to 10.0.0.0/24 of eth1 on the link"] {
		t.Errorf("reached by %v", has)
	}
}

// S51-2-4, the other side: a route the override itself gave is changed or dropped by changing its line, so the old one is neither refused
// nor waited for. A route the override did not give stays in.
func TestNetplanReleasesARouteTheOverrideGave(t *testing.T) {
	pre, ip := netip.MustParsePrefix, netip.MustParseAddr
	old, fails := ParseHostFile("uplink4 eth0 203.0.113.10/24 203.0.113.1\nstatic4 eth1 addr 10.0.0.2/24\nstatic4 eth1 route 10.9.0.0/16 via 10.0.0.1\n" +
		"static4 eth1 route 10.30.0.1/32\n")
	if len(fails) != 0 {
		t.Fatal(fails)
	}
	applied := []byte(RenderNetplan(old, nil))
	now, _ := ParseHostFile("uplink4 eth0 203.0.113.10/24 203.0.113.1\nstatic4 eth1 addr 10.0.0.2/24\nstatic4 eth1 route 10.9.0.0/16 via 10.0.0.9\n")
	given := []NetRoute{
		{Prefix: pre("10.9.0.0/16"), Via: ip("10.0.0.1"), Dev: "eth1", Protocol: "static"},
		{Prefix: pre("10.30.0.1/32"), Dev: "eth1", Protocol: "static"},
	}
	other := NetRoute{Prefix: pre("10.40.0.0/16"), Via: ip("10.0.0.1"), Dev: "eth1", Protocol: "dhcp"}
	got := released(now, NetState{Routes4: append([]NetRoute{other}, given...)}, applied)
	if len(got.Routes4) != 1 || got.Routes4[0] != other {
		t.Errorf("left in: %+v", got.Routes4)
	}
	// With the lines unchanged nothing is released.
	if got := released(old, NetState{Routes4: given}, applied); len(got.Routes4) != 2 {
		t.Errorf("unchanged lines: %+v", got.Routes4)
	}
}
