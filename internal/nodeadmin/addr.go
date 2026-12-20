// Package nodeadmin is what the admin routes of nodes need and no route should write twice (p4-nodes 4.2,
// 9.2): the checks of a node's addresses, the PairTable a change of membership would produce and its
// validity, and the install command shown once when an enrolment is made.
//
// None of it touches the database or the clock: the store hands rows in and the route hands the time in,
// so every rule here can be tested with plain values.
package nodeadmin

import (
	"errors"
	"net/netip"

	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// ErrAddress is the one refusal of an address. Its text names the rule, never the value: the answer to the
// admin is the code address_refused with the field that failed.
var ErrAddress = errors.New("nodeadmin: address refused")

// ParseAddr reads an address typed by the admin or sent by a host. A zone, a prefix length and any text
// netip does not read as a plain address are refused; so is every form that embeds an IPv4 address in an
// IPv6 one (SC 11) or sits in the local-use NAT64 prefix (netclass.EmbedsIPv4, the one rule the wire validator of a
// NodeConfig applies too, S-r2-5), because the database CHECKs of nodes refuse them and a node judged by its embedded
// address would be judged by an address nobody typed.
func ParseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || embedsIPv4(a) {
		return netip.Addr{}, ErrAddress
	}
	return a, nil
}

// embedsIPv4 is netclass.EmbedsIPv4, the one rule of embedded-IPv4 forms the wire validator of a NodeConfig applies as
// well: the five forms that carry an IPv4 address and the whole local-use NAT64 prefix. This package used to keep its own
// copy of the list, which fell behind when the prefix was added, so the form accepted an address the node then refused
// (S-r2-5). It stays a function of its own because the network-cut lint lists callers by function.
func embedsIPv4(a netip.Addr) bool { return netclass.EmbedsIPv4(a) }

// CheckBind judges an address a node binds its listeners to. It may be private (1:1 NAT, 4.2 step 4) but
// must be an address a socket can be bound to.
func CheckBind(a netip.Addr) error {
	if !a.IsValid() || a.Zone() != "" || embedsIPv4(a) || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		return ErrAddress
	}
	return nil
}

// CheckAdvertised judges an address the node is reached on from outside: public, except in a lab build
// (SC 8a.7), the same rule zone.Build applies to the table, so the refusal comes at the form and not at the
// table.
func CheckAdvertised(a netip.Addr) error {
	if err := CheckBind(a); err != nil {
		return err
	}
	if netclass.ClassOf(a) == netclass.Public || (netclass.AllowPrivatePairAddrs && netclass.ClassOf(a) == netclass.Private) {
		return nil
	}
	return ErrAddress
}

// AddrText is the text of an operator's node address for the admin API and the install command. It is one
// function so that the string form of an address, which the network-cut lint treats as a way to cut a
// client's network, is made in one place that handles infrastructure addresses only.
func AddrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.Unmap().String()
}

// PrefixText is the text of a claimed prefix for the report of a node, for the same reason as AddrText: one place
// renders addresses and prefixes of this package's callers.
func PrefixText(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return p.String()
}

// CheckFreePair judges the FREE_IP pair of a node (SC 5.2b) against the node's own other addresses: both set or both unset, the bind one a
// valid bind address, the advertised one public (outside lab builds), and each different from the dns and proxy address of the same kind
// after unmapping, which is the rule the node's own validator applies (wire.ValidateFreeAddrs), so the refusal comes here and not as a
// NodeConfig the node then refuses. Both unset is no pair and passes.
func CheckFreePair(freeBind, freeAdv, dnsBind, dnsAdv, proxyBind, proxyAdv netip.Addr) error {
	if !freeBind.IsValid() && !freeAdv.IsValid() {
		return nil
	}
	if !freeBind.IsValid() || !freeAdv.IsValid() {
		return ErrAddress
	}
	if CheckBind(freeBind) != nil || CheckAdvertised(freeAdv) != nil {
		return ErrAddress
	}
	raw := func(a netip.Addr) []byte {
		if !a.IsValid() {
			return nil
		}
		return a.AsSlice()
	}
	if wire.ValidateFreeAddrs("free", raw(freeBind), raw(freeAdv), raw(dnsBind), raw(dnsAdv), raw(proxyBind), raw(proxyAdv)) != nil {
		return ErrAddress
	}
	return nil
}
