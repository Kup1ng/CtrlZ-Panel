package hostops

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const sampleHostFile = `uplink4 eth0 203.0.113.10/24 203.0.113.1
uplink6 eth0
router6 fe80::1 AA:BB:CC:DD:EE:01
dhcp6 fe80::3 aa:bb:cc:dd:ee:03
addr6 2001:db8:1::10/64
route6 2001:db8:1::/64
static4 eth1 addr 10.0.0.2/24
static4 eth1 route 10.9.0.0/16 via 10.0.0.1
static4 eth1 mtu 1450
resolver 10.0.0.53
resolver 2001:4860:4860::8888
`

func TestHostFileRoundTrip(t *testing.T) {
	h, fails := ParseHostFile(sampleHostFile)
	if len(fails) != 0 {
		t.Fatalf("failures %v", fails)
	}
	if h.Uplink4.Iface != "eth0" || h.Router6[0].MAC != "aa:bb:cc:dd:ee:01" || len(h.Static4) != 1 || h.Static4[0].MTU != 1450 || len(h.Resolvers) != 2 {
		t.Fatalf("parsed %+v", h)
	}
	again, fails := ParseHostFile(FormatHostFile(h))
	if len(fails) != 0 || !reflect.DeepEqual(h, again) {
		t.Fatalf("round trip differs: %v\n%+v\n%+v", fails, h, again)
	}
	if FormatHostFile(again) != FormatHostFile(h) {
		t.Fatal("the formatted file is not stable")
	}
}

func TestHostFileBadLinesAreLeftOutAndNeverQuoted(t *testing.T) {
	const marker = "ZZ-MARKER"
	h, fails := ParseHostFile("uplink4 eth0 " + marker + "\nresolver 10.0.0.53\nresolver 10.0.0.54\nresolver 10.0.0.55\nresolver 10.0.0.56\nfoo " + marker + "\n" +
		"router6 fe80::1 aa:bb:cc:dd:ee:01\nrouter6 fe80::2 aa:bb:cc:dd:ee:02\nrouter6 fe80::4 aa:bb:cc:dd:ee:04\nstatic4 br\"x addr 10.0.0.1/24\n")
	if h.Uplink4 != nil || len(h.Resolvers) != 3 || len(h.Router6) != 2 || len(h.Static4) != 0 {
		t.Fatalf("parsed %+v", h)
	}
	if len(fails) != 5 {
		t.Fatalf("failures %v", fails)
	}
	for _, f := range fails {
		if strings.Contains(f.String(), marker) {
			t.Fatalf("a failure quotes a value: %s", f)
		}
	}
}

func TestIfaceNamesCannotEndAQuotedString(t *testing.T) {
	for _, bad := range []string{"", `a"b`, "a b", "a\nb", "abcdefghijklmnop", "-x", "a;b", "a{b"} {
		if ValidIface(bad) {
			t.Errorf("%q is accepted", bad)
		}
	}
	if !ValidIface("br-lan") || !ValidIface("ens3") || !ValidIface("eth0.100") {
		t.Fatal("a good name is refused")
	}
}

func TestNetplanOverride(t *testing.T) {
	h, _ := ParseHostFile(sampleHostFile)
	got := RenderNetplan(h, nil)
	for _, want := range []string{
		"    eth0:\n      dhcp4-overrides:\n        use-dns: false\n        use-ntp: false\n        use-domains: false\n",
		"      dhcp6-overrides:\n        use-dns: false\n        use-ntp: false\n        use-domains: false\n",
		"      ra-overrides:\n        use-dns: false\n        use-domains: false\n",
		"      nameservers:\n        addresses: [10.0.0.53, 2001:4860:4860::8888]\n",
		"    eth1:\n      dhcp4: false\n      addresses:\n        - 10.0.0.2/24\n      routes:\n        - to: 10.9.0.0/16\n          via: 10.0.0.1\n      mtu: 1450\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the override lacks %q\n%s", want, got)
		}
	}
	// A private interface must not keep DHCPv4, the uplink says nothing of it (the provider's definition decides: a static uplink
	// must not wait for a lease), and a static one gets no resolver of its own.
	if strings.Contains(got, "dhcp4: true") || strings.Count(got, "dhcp4-overrides") != 1 || strings.Count(got, "nameservers") != 1 {
		t.Errorf("one uplink, one resolver list:\n%s", got)
	}
	if RenderNetplan(HostFile{}, nil) != "" {
		t.Fatal("an empty host file makes an override")
	}
}

func TestWorkerDNSLinesRepeatTheFirstAndBlackholeWithNone(t *testing.T) {
	l, pinned := WorkerDNSLines([]netip.Addr{netip.MustParseAddr("10.0.0.53")})
	if !pinned || !reflect.DeepEqual(l, []string{"CTRLZ_WORKER_DNS1=10.0.0.53", "CTRLZ_WORKER_DNS2=10.0.0.53", "CTRLZ_WORKER_DNS3=10.0.0.53"}) {
		t.Fatalf("%v %v", l, pinned)
	}
	l, pinned = WorkerDNSLines(nil)
	if pinned || l[0] != "CTRLZ_WORKER_DNS1=192.0.2.53" || l[2] != "CTRLZ_WORKER_DNS3=192.0.2.53" {
		t.Fatalf("%v %v", l, pinned)
	}
}

func TestReplaceEnvLinesTouchesOnlyItsKeys(t *testing.T) {
	out, changed := ReplaceEnvLines("A=1\nCTRLZ_WORKER_DNS1=x\n# note\nB=2\n", []string{"CTRLZ_WORKER_DNS1=y", "CTRLZ_WORKER_DNS2=y"})
	if !changed || out != "A=1\nCTRLZ_WORKER_DNS1=y\n# note\nB=2\nCTRLZ_WORKER_DNS2=y\n" {
		t.Fatalf("%q", out)
	}
	if _, changed := ReplaceEnvLines(out, []string{"CTRLZ_WORKER_DNS1=y", "CTRLZ_WORKER_DNS2=y"}); changed {
		t.Fatal("a second pass changed the file")
	}
}

func TestParseProxy(t *testing.T) {
	for _, ok := range []string{"", "http://10.0.0.1:3128", "socks5://u:p@10.0.0.1:1080", "http://[2001:db8::1]:8080/"} {
		if _, err := ParseProxy(ok); err != nil {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"10.0.0.1:3128", "http://proxy.example:3128", "http://10.0.0.1", "https://10.0.0.1:1", "http://0.0.0.0:80", "socks5://u:SECRETVALUE@host:1"} {
		_, err := ParseProxy(bad)
		if err == nil {
			t.Errorf("%q accepted", bad)
		} else if strings.Contains(err.Error(), "SECRETVALUE") || strings.Contains(err.Error(), "host") {
			t.Errorf("error quotes the line: %v", err)
		}
	}
}

// Every uplink definition carries all three override blocks and the resolvers, whichever family it was named for. networkd refuses a
// definition with DHCPv4 and DHCPv6 on and unlike overrides, and a family left alone keeps its resolvers (O10-r1-3 and O10-r1-8 of
// round 2): the two uplinks on two interfaces, and an uplink4 with no uplink6.
func TestNetplanOverrideGivesEveryUplinkAllThreeBlocks(t *testing.T) {
	const three = "      dhcp4-overrides:\n        use-dns: false\n        use-ntp: false\n        use-domains: false\n" +
		"      dhcp6-overrides:\n        use-dns: false\n        use-ntp: false\n        use-domains: false\n" +
		"      ra-overrides:\n        use-dns: false\n        use-domains: false\n" +
		"      nameservers:\n        addresses: [10.0.0.53]\n"
	for name, text := range map[string]string{
		"two interfaces": "uplink4 eth0 203.0.113.10/24 203.0.113.1\nuplink6 eth1\nresolver 10.0.0.53\n",
		"no uplink6":     "uplink4 eth0 203.0.113.10/24 203.0.113.1\nresolver 10.0.0.53\n",
		"no uplink4":     "uplink6 eth1\nresolver 10.0.0.53\n",
	} {
		h, fails := ParseHostFile(text)
		if len(fails) != 0 {
			t.Fatalf("%s: %v", name, fails)
		}
		got := RenderNetplan(h, nil)
		want := strings.Count(text, "uplink")
		if strings.Count(got, three) != want || strings.Count(got, "dhcp6-overrides") != want {
			t.Errorf("%s: want %d definitions with all three blocks:\n%s", name, want, got)
		}
		if strings.Contains(got, "dhcp4: true") || strings.Contains(got, "dhcp6: true") {
			t.Errorf("%s: the override turns a DHCP family on:\n%s", name, got)
		}
	}
}
