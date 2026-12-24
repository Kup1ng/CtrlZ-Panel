package hostfw

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// roundTrip is the guarantee that matters: whatever Build writes, Parse accepts whole.
func roundTrip(t *testing.T, f File, lab bool) Sets {
	t.Helper()
	b, err := Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	s, at, err := Parse(b, lab)
	if err != nil {
		t.Fatalf("Parse refused what Build wrote: %v", err)
	}
	if !Fresh(at, t0) {
		t.Error("the file is not fresh at its own time")
	}
	return s
}

func TestBuildPlacesEachAddressInItsSets(t *testing.T) {
	nodes := []Node{
		{Live: true, DNSAdvertised: ip("185.12.64.1"), PanelSource: ip("10.0.0.5"), DNSBind: ip("10.1.1.1"), FreeAdvertised: ip("185.12.64.9")},
		// A bind address that equals the advertised one, and a public one, are sources; a private one behind NAT is not (above).
		{Live: true, DNSAdvertised: ip("185.12.64.2"), DNSBind: ip("185.12.64.2")},
		{Live: true, DNSAdvertised: ip("185.12.64.3"), DNSBind: ip("185.12.64.33")},
		// A node that is not live opens nothing.
		{Live: false, DNSAdvertised: ip("185.12.64.4"), FreeAdvertised: ip("185.12.64.44")},
	}
	enrols := []Enrolment{
		{State: "issued", BoundIP: ip("185.12.70.1")},
		{State: "pending_approval", EnrollSource: ip("185.12.70.2")},
		{State: "approved", EnrollSource: ip("185.12.70.3"), NodeLive: true},
		{State: "approved", EnrollSource: ip("185.12.70.4"), NodeLive: true, HasCertificate: true}, // done: no source
		{State: "approved", EnrollSource: ip("185.12.70.5"), NodeLive: false},                      // its node is gone
		{State: "rejected", EnrollSource: ip("185.12.70.6")},
		{State: "expired", BoundIP: ip("185.12.70.7")},
	}
	f, err := Build(nodes, enrols, t0, false)
	if err != nil {
		t.Fatal(err)
	}
	want := File{
		Nodes:       []string{"10.0.0.5", "185.12.64.1", "185.12.64.2", "185.12.64.3", "185.12.64.33"},
		Sources9443: []string{"10.0.0.5", "185.12.64.1", "185.12.64.2", "185.12.64.3", "185.12.64.33", "185.12.70.1", "185.12.70.2", "185.12.70.3"},
		Probes:      []string{"185.12.64.1", "185.12.64.2", "185.12.64.3"},
		RoleProbes:  []string{"185.12.64.9"},
		WrittenAt:   t0,
	}
	if !reflect.DeepEqual(f, want) {
		t.Fatalf("got  %+v\nwant %+v", f, want)
	}
	roundTrip(t, f, false)
}

// An issued enrolment opens 9443 to its bound address and to nothing else; one without an address (a panel of the release
// before issued it) adds nothing, and the file never says enrol_open, which a host tool of that release would act on.
//
// Mutations it catches: the writer setting enrol_open for an unbound enrolment, or writing the retired field at all; an
// unbound enrolment adding a source.
func TestBuildNeverOpensForAnEnrolmentWithoutAnAddress(t *testing.T) {
	f, err := Build(nil, []Enrolment{{State: "issued"}, {State: "issued", BoundIP: ip("185.12.70.1")}, {State: "issued", BoundIP: ip("2a01:4f8::71")}}, t0, false)
	if err != nil || !slices.Equal(f.Sources9443, []string{"185.12.70.1", "2a01:4f8::71"}) || len(f.Nodes) != 0 {
		t.Fatalf("9443 %v, nodes %v, err %v", f.Sources9443, f.Nodes, err)
	}
	b, err := Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if f.RetiredEnrolOpen != nil || strings.Contains(string(b), "enrol_open") {
		t.Errorf("the writer wrote the retired field: %s", b)
	}
}

func TestBuildKeepsAForgedRowFromRefusingTheWholeFile(t *testing.T) {
	// A row that holds a private or odd address for a probe, or a loopback, is left out of the set, so the reader never has to refuse the
	// file whole (which would stop every node's access until the row is fixed).
	nodes := []Node{
		{Live: true, DNSAdvertised: ip("192.168.1.1"), FreeAdvertised: ip("10.9.9.9")},
		{Live: true, DNSAdvertised: ip("127.0.0.1"), PanelSource: ip("::ffff:1.2.3.4")},
		{Live: true, DNSAdvertised: ip("185.12.64.1"), PanelSource: ip("fe80::1")},
	}
	f, err := Build(nodes, nil, t0, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Probes) != 1 || f.Probes[0] != "185.12.64.1" || len(f.RoleProbes) != 0 {
		t.Fatalf("probes %v, role probes %v", f.Probes, f.RoleProbes)
	}
	roundTrip(t, f, false)
	lab, _ := Build(nodes[:1], nil, t0, true)
	if len(lab.Probes) != 1 || len(lab.RoleProbes) != 1 {
		t.Errorf("a lab build keeps private probes: %v %v", lab.Probes, lab.RoleProbes)
	}
	roundTrip(t, lab, true)
}

func TestBuildRefusesMoreThanTheReaderTakes(t *testing.T) {
	var nodes []Node
	for i := 0; i < MaxAddrs+1; i++ {
		nodes = append(nodes, Node{Live: true, DNSAdvertised: ip("185.12.64." + strconv.Itoa(i+1))})
	}
	if _, err := Build(nodes, nil, t0, false); err != ErrTooMany {
		t.Fatalf("got %v, want ErrTooMany", err)
	}
	if _, err := Build(nodes[:MaxAddrs], nil, t0, false); err != nil {
		t.Fatalf("exactly 64: %v", err)
	}
}

func TestBuildIsStableSoAnUnchangedSetWritesTheSameBytes(t *testing.T) {
	a := []Node{{Live: true, DNSAdvertised: ip("185.12.64.2")}, {Live: true, DNSAdvertised: ip("185.12.64.1")}, {Live: true, DNSAdvertised: ip("185.12.64.1")}}
	f1, _ := Build(a, nil, t0, false)
	f2, _ := Build([]Node{a[1], a[0]}, nil, t0, false)
	b1, _ := Marshal(f1)
	b2, _ := Marshal(f2)
	if string(b1) != string(b2) {
		t.Fatalf("order of rows changed the file:\n%s\n%s", b1, b2)
	}
}

// A node that dials the panel from a private address stays in the nodes set after `Poll` has issued its certificate: from
// then on the enrolment opens nothing, so panel_source_ip is all that lets it reach the hub and chrony (p6-ops 9.5). The
// first case is a node behind 1:1 NAT on a private network it shares with the panel, which dials from its DNS bind address.
//
// Mutations it catches: PanelSource dropping a private bind address that differs from the advertised one; Build leaving
// panel_source_ip out.
func TestAnEnrolSourceStaysInTheNodesSetAfterTheCertificate(t *testing.T) {
	for _, from := range []string{"10.0.0.5", "10.20.0.7"} {
		bind, adv, proxy := ip("10.0.0.5"), ip("185.12.64.7"), ip("10.0.0.6")
		n := Node{Live: true, DNSAdvertised: adv, DNSBind: bind, ProxyBind: proxy, PanelSource: PanelSource(ip(from), adv, netip.Addr{}, []netip.Addr{proxy})}
		f, err := Build([]Node{n}, []Enrolment{{State: "approved", EnrollSource: ip(from), NodeLive: true, HasCertificate: true}}, t0, false)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(f.Nodes, from) || !slices.Contains(f.Sources9443, from) {
			t.Errorf("a node that dials from %s: nodes %v, 9443 %v", from, f.Nodes, f.Sources9443)
		}
	}
}

// A proxy address set or changed after the confirmation takes the panel source out of every set, and keeps an enrolment
// source out too (p6-ops 9.5, "No proxy address is in a set").
//
// Mutations it catches: Build not judging panel_source_ip, the Enroll source or bound_ip against the proxy addresses; only
// the bind or only the advertised address counting; only live rows counting; no ErrProxySource.
func TestBuildKeepsProxyAddressesOutOfEverySet(t *testing.T) {
	node := Node{Live: true, DNSAdvertised: ip("185.12.64.1"), PanelSource: ip("10.20.0.7")}
	enrols := []Enrolment{
		{State: "pending_approval", EnrollSource: ip("10.20.0.8")},
		{State: "issued", BoundIP: ip("10.20.0.9")},
	}
	f, err := Build([]Node{node}, enrols, t0, false)
	if err != nil || !slices.Equal(f.Nodes, []string{"10.20.0.7", "185.12.64.1"}) ||
		!slices.Equal(f.Sources9443, []string{"10.20.0.7", "10.20.0.8", "10.20.0.9", "185.12.64.1"}) {
		t.Fatalf("before any proxy address: %v %v %v", f.Nodes, f.Sources9443, err)
	}
	// One proxy address at a time, on another row that is not live.
	for _, c := range []struct {
		what    string
		other   Node
		nodes   []string
		sources []string
	}{
		{"the panel source as a proxy bind", Node{ProxyBind: ip("10.20.0.7")}, []string{"185.12.64.1"}, []string{"10.20.0.8", "10.20.0.9", "185.12.64.1"}},
		{"the panel source as a proxy advertised", Node{ProxyAdvertised: ip("10.20.0.7")}, []string{"185.12.64.1"}, []string{"10.20.0.8", "10.20.0.9", "185.12.64.1"}},
		{"the Enroll source", Node{ProxyBind: ip("10.20.0.8")}, []string{"10.20.0.7", "185.12.64.1"}, []string{"10.20.0.7", "10.20.0.9", "185.12.64.1"}},
		{"a bound address", Node{ProxyBind: ip("10.20.0.9")}, []string{"10.20.0.7", "185.12.64.1"}, []string{"10.20.0.7", "10.20.0.8", "185.12.64.1"}},
	} {
		f, err := Build([]Node{node, c.other}, enrols, t0, false)
		if !errors.Is(err, ErrProxySource) || errors.Is(err, ErrSourcesCut) {
			t.Errorf("%s: %v", c.what, err)
		}
		if !slices.Equal(f.Nodes, c.nodes) || !slices.Equal(f.Sources9443, c.sources) {
			t.Errorf("%s: nodes %v, 9443 %v", c.what, f.Nodes, f.Sources9443)
		}
		roundTrip(t, f, false)
	}
}

// More 9443 sources than the reader takes leave the enrolment sources out and nothing else: the file is still written, so
// a revoked node leaves every set while the tokens stand.
//
// Mutations it catches: ErrTooMany for the sources (the last file would keep a revoked node); dropping the node addresses
// from the sources.
func TestBuildCutsOnlyTheEnrolmentSourcesWhenTheyOverflow(t *testing.T) {
	var enrols []Enrolment
	for i := 0; i <= MaxAddrs; i++ {
		enrols = append(enrols, Enrolment{State: "issued", BoundIP: ip("185.12.65." + strconv.Itoa(i+1))})
	}
	live := Node{Live: true, DNSAdvertised: ip("185.12.64.1"), PanelSource: ip("10.20.0.7")}
	revoked := live
	revoked.Live = false
	for _, c := range []struct {
		node Node
		want []string
	}{{live, []string{"10.20.0.7", "185.12.64.1"}}, {revoked, []string{}}} {
		f, err := Build([]Node{c.node}, enrols, t0, false)
		if !errors.Is(err, ErrSourcesCut) || errors.Is(err, ErrTooMany) {
			t.Fatalf("got %v, want ErrSourcesCut", err)
		}
		if !slices.Equal(f.Nodes, c.want) || !slices.Equal(f.Sources9443, c.want) {
			t.Fatalf("live %t: nodes %v, 9443 %v", c.node.Live, f.Nodes, f.Sources9443)
		}
		roundTrip(t, f, false)
	}
}
