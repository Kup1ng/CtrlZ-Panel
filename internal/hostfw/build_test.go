package hostfw

import (
	"net/netip"
	"reflect"
	"strconv"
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
		EnrolOpen:   false, WrittenAt: t0,
	}
	if !reflect.DeepEqual(f, want) {
		t.Fatalf("got  %+v\nwant %+v", f, want)
	}
	roundTrip(t, f, false)
}

func TestBuildOpensEnrolmentOnlyWhileAnIssuedOneHasNoBoundIP(t *testing.T) {
	f, _ := Build(nil, []Enrolment{{State: "issued"}}, t0, false)
	if !f.EnrolOpen {
		t.Error("an issued enrolment with no bound_ip must open 9443")
	}
	f, _ = Build(nil, []Enrolment{{State: "issued", BoundIP: ip("185.12.70.1")}, {State: "pending_approval", EnrollSource: ip("185.12.70.2")}}, t0, false)
	if f.EnrolOpen {
		t.Error("bound or approving enrolments must not open 9443 to everyone")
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
