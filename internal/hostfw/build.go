package hostfw

import (
	"errors"
	"net/netip"
	"sort"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/netclass"
)

// Node is what the worker's writer knows of a node row for the node file (p6-ops 9.5, "Sets").
type Node struct {
	// Live says the node is `pending` or `active`: only those open anything.
	Live bool
	// DNSAdvertised is dns_advertised_ip, PanelSource panel_source_ip, DNSBind dns_bind_ip and FreeAdvertised free_advertised_ip (D82);
	// an invalid address is "none".
	DNSAdvertised, PanelSource, DNSBind, FreeAdvertised netip.Addr
	// ProxyBind and ProxyAdvertised open nothing: they are read so that no source address that is one of them is in a set.
	ProxyBind, ProxyAdvertised netip.Addr
}

// Enrolment is what the writer knows of an enrolment row.
type Enrolment struct {
	// State is the enrolment's state: issued, pending_approval, approved, or another (which opens nothing).
	State string
	// BoundIP is bound_ip, EnrollSource the source address `Enroll` saw. NodeLive says the enrolment's node row is pending or active, and
	// HasCertificate that `Poll` has issued one already.
	BoundIP, EnrollSource netip.Addr
	NodeLive              bool
	HasCertificate        bool
}

// ErrTooMany is returned when a set of node rows would hold more than MaxAddrs addresses: the reader refuses such a file whole, so the
// writer says so and keeps the file it wrote last (the worker records the failure) instead of writing one that opens nothing new.
var ErrTooMany = errors.New("hostfw: a set would hold more than 64 addresses")

// The two errors that come with a File to be written: each names what Build left out of it.
var (
	// ErrSourcesCut says the 9443 sources would be more than MaxAddrs, so they are the node addresses alone. Only enrolments can
	// make them that many, and they must not stop a revocation from reaching the firewall by keeping the last file.
	ErrSourcesCut = errors.New("hostfw: more than 64 sources of 9443, the enrolment sources are left out")
	// ErrProxySource says a panel_source_ip or an enrolment source is a proxy address of a node, and is in no set. A node that
	// dials the panel from it is cut off, so the worker says so.
	ErrProxySource = errors.New("hostfw: a source address is a proxy address and is left out")
)

// Build makes the node file from the rows. It is the one place that says which address goes into which set, so the worker's job is only to
// read the rows and call it. lab keeps private addresses in the probe sets, as Parse does (a lab build only).
//
//   - Nodes: dns_advertised_ip and panel_source_ip of each live node, and its dns_bind_ip when that is public or equals dns_advertised_ip.
//     A private bind address that differs is not there for being the bind address, since another machine may hold it on the panel's
//     networks; it is there when `Enroll` came from it, as panel_source_ip (PanelSource).
//   - Sources9443: Nodes, the bound_ip of each issued enrolment, the Enroll source of each enrolment in pending_approval, or approved with a
//     live node and no certificate yet. Nothing opens 9443 to every address (owner decision 9): an issued enrolment with no
//     bound_ip, which only a panel of the release before could make, adds nothing.
//   - No proxy address: a panel_source_ip or an enrolment source that is the proxy bind or advertised address of any node row is left out
//     (ErrProxySource). It is judged here and not only at confirmation, because a proxy address can be set or changed afterwards.
//   - Probes: dns_advertised_ip of each live node; RoleProbes: free_advertised_ip of each live node that has one. Both only when public (lab:
//     any), because a probe address that is not public would turn the hub's accept toward a container or a private network.
//
// A File comes with a nil error, ErrSourcesCut, ErrProxySource or both; with ErrTooMany there is no File.
func Build(nodes []Node, enrols []Enrolment, now time.Time, lab bool) (File, error) {
	var nodeSet, srcSet, probeSet, roleSet, proxySet addrSet
	// Every row counts, a revoked node's too: what its host does with its addresses is no longer ours to say.
	for _, n := range nodes {
		proxySet.add(n.ProxyBind.Unmap())
		proxySet.add(n.ProxyAdvertised.Unmap())
	}
	leftProxy := false
	// source adds an address that is in a set only because a host dials the panel from it.
	source := func(s *addrSet, a netip.Addr) {
		if _, ok := proxySet[a]; ok {
			leftProxy = true
			return
		}
		s.add(a)
	}
	for _, n := range nodes {
		if !n.Live {
			continue
		}
		nodeSet.add(n.DNSAdvertised)
		source(&nodeSet, n.PanelSource)
		if n.DNSBind.IsValid() && (netclass.IsPublic(n.DNSBind) || n.DNSBind == n.DNSAdvertised) {
			nodeSet.add(n.DNSBind)
		}
		if n.DNSAdvertised.IsValid() && (lab || netclass.IsPublic(n.DNSAdvertised)) {
			probeSet.add(n.DNSAdvertised)
		}
		if n.FreeAdvertised.IsValid() && (lab || netclass.IsPublic(n.FreeAdvertised)) {
			roleSet.add(n.FreeAdvertised)
		}
	}
	srcSet.merge(nodeSet)
	for _, e := range enrols {
		switch {
		case e.State == "issued":
			// The invalid address of a row without bound_ip is dropped by the set.
			source(&srcSet, e.BoundIP)
		case e.State == "pending_approval", e.State == "approved" && e.NodeLive && !e.HasCertificate:
			source(&srcSet, e.EnrollSource)
		}
	}
	f := File{Nodes: nodeSet.strings(), Sources9443: srcSet.strings(), Probes: probeSet.strings(), RoleProbes: roleSet.strings(),
		WrittenAt: now.UTC()}
	for _, s := range [][]string{f.Nodes, f.Probes, f.RoleProbes} {
		if len(s) > MaxAddrs {
			return File{}, ErrTooMany
		}
	}
	var left []error
	if len(f.Sources9443) > MaxAddrs {
		f.Sources9443 = nodeSet.strings() // no more than Nodes, which fits
		left = append(left, ErrSourcesCut)
	}
	if leftProxy {
		left = append(left, ErrProxySource)
	}
	return f, errors.Join(left...)
}

// PanelSource is the one rule of nodes.panel_source_ip when a node is confirmed (p6-ops 9.5): from is the source address
// `Enroll` saw, which the admin saw on the record, and bound the bound_ip the admin wrote for this enrolment. It is kept
// when it is a private path to the panel, or when it is the address the admin wrote: a public source may be a NAT that many
// hosts share, so the panel keeps one only on the admin's word, and without it a node that calls from a third public address
// would be shut out once its certificate is issued. It is dropped when it is the node's advertised DNS address (the sets
// hold that by their own rule) and when it is a proxy address of any node (a proxy address is in no set). The private DNS
// bind address of a node behind 1:1 NAT is kept like any other private source: Build does not add a private bind address of
// its own, so dropping it here would cut off a node that shares a private network with the panel. The invalid address means
// "none". A form the column or the reader would refuse is dropped too, so an odd source never fails a confirmation.
func PanelSource(from, dnsAdv, bound netip.Addr, proxies []netip.Addr) netip.Addr {
	from = from.Unmap()
	named := bound.IsValid() && from == bound.Unmap()
	if !Usable(from) || (netclass.IsPublic(from) && !named) || netclass.EmbedsIPv4(from) || from == dnsAdv.Unmap() {
		return netip.Addr{}
	}
	for _, p := range proxies {
		if from == p.Unmap() {
			return netip.Addr{}
		}
	}
	return from
}

// Usable says the reader would accept a as a value: one unicast address with no zone and no IPv4-mapped form. The route
// that takes a source address from the admin asks the same question, so it cannot accept one the firewall would drop.
func Usable(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() &&
		a.IsGlobalUnicast() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !a.IsMulticast()
}

// addrSet is a set of addresses that keeps only what the reader would accept as a value. A value the reader would refuse is
// dropped here, so one bad row cannot make the reader refuse the whole file.
type addrSet map[netip.Addr]struct{}

func (s *addrSet) add(a netip.Addr) {
	if !Usable(a) {
		return
	}
	if *s == nil {
		*s = addrSet{}
	}
	(*s)[a] = struct{}{}
}

func (s *addrSet) merge(o addrSet) {
	for a := range o {
		s.add(a)
	}
}

// strings lists the set in a stable order, so an unchanged set gives the same bytes and the worker writes the file only when its content
// changes (and every minute at least, for written_at).
func (s addrSet) strings() []string {
	out := make([]string, 0, len(s))
	for a := range s {
		out = append(out, a.String())
	}
	sort.Strings(out)
	return out
}
