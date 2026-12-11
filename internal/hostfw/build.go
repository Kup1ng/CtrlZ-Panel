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

// ErrTooMany is returned when a set would hold more than MaxAddrs addresses: the reader refuses such a file whole, so the writer says so
// and keeps the file it wrote last (the worker records the failure) instead of writing one that opens nothing new.
var ErrTooMany = errors.New("hostfw: a set would hold more than 64 addresses")

// Build makes the node file from the rows. It is the one place that says which address goes into which set, so the worker's job is only to
// read the rows and call it. lab keeps private addresses in the probe sets, as Parse does (a lab build only).
//
//   - Nodes: dns_advertised_ip and panel_source_ip of each live node, and its dns_bind_ip when that is public or equals dns_advertised_ip (a
//     private bind address behind 1:1 NAT is never a source the panel sees).
//   - Sources9443: Nodes, the bound_ip of each issued enrolment, the Enroll source of each enrolment in pending_approval, or approved with a
//     live node and no certificate yet.
//   - EnrolOpen: an issued enrolment has no bound_ip, so the install command may fetch node.sh from any address.
//   - Probes: dns_advertised_ip of each live node; RoleProbes: free_advertised_ip of each live node that has one. Both only when public (lab:
//     any), because a probe address that is not public would turn the hub's accept toward a container or a private network.
func Build(nodes []Node, enrols []Enrolment, now time.Time, lab bool) (File, error) {
	var nodeSet, srcSet, probeSet, roleSet addrSet
	for _, n := range nodes {
		if !n.Live {
			continue
		}
		nodeSet.add(n.DNSAdvertised)
		nodeSet.add(n.PanelSource)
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
	open := false
	for _, e := range enrols {
		switch {
		case e.State == "issued":
			if e.BoundIP.IsValid() {
				srcSet.add(e.BoundIP)
			} else {
				open = true
			}
		case e.State == "pending_approval", e.State == "approved" && e.NodeLive && !e.HasCertificate:
			srcSet.add(e.EnrollSource)
		}
	}
	f := File{Nodes: nodeSet.strings(), Sources9443: srcSet.strings(), Probes: probeSet.strings(), RoleProbes: roleSet.strings(), EnrolOpen: open,
		WrittenAt: now.UTC()}
	for _, s := range [][]string{f.Nodes, f.Sources9443, f.Probes, f.RoleProbes} {
		if len(s) > MaxAddrs {
			return File{}, ErrTooMany
		}
	}
	return f, nil
}

// addrSet is a set of addresses that keeps only what the reader would accept as a value: one unicast address with no zone and no
// IPv4-mapped form. A value the reader would refuse is dropped here, so one bad row cannot make the reader refuse the whole file.
type addrSet map[netip.Addr]struct{}

func (s *addrSet) add(a netip.Addr) {
	if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
		return
	}
	if !a.IsGlobalUnicast() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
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
