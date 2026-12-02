package wire

import (
	"net/netip"
	"strconv"
	"strings"

	enrollv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/enroll/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// MinFreeIPNodeVersion is the first node release that serves free DNS on its
// own third address (D82, contract 5.2b, Mixed versions). A node below it keeps
// the free path on DNS_IP, where a claim can identify a free user, so the hub
// refuses to switch free DNS on while an active node reports less, and sends
// FreeDnsOff to one that goes back to it. It follows the shared contract
// version of the change that introduced the field.
const MinFreeIPNodeVersion = "1.11.0"

// NodeVersionAtLeast compares two semantic versions of the form
// [v]MAJOR.MINOR.PATCH with an optional -prerelease or +build suffix, which
// compares as its release. A version that does not parse counts as below any
// minimum, and an unparsable minimum is never met, so a missing or garbled
// Heartbeat.node_version cannot pass the gate by accident.
func NodeVersionAtLeast(v, min string) bool {
	a, ok := parseSemver(v)
	if !ok {
		return false
	}
	b, ok := parseSemver(min)
	if !ok {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return true
}

func parseSemver(s string) ([3]uint64, bool) {
	var out [3]uint64
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		// ParseUint takes a plus sign and underscores in some bases; digits only.
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return out, false
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// ValidateFreeAddrs checks the two free addresses of a node (D82, contract
// 5.2b) against the node's own other addresses, given as they travel: bind and
// advertised free address, then the dns and proxy bind and advertised ones.
// Both free addresses are empty (no third address) or both set. A set address
// is 4 or 16 bytes, is not of an embedded-IPv4 form, and differs from the
// node's own dns and proxy address of the same kind after netip.Addr.Unmap: the
// node tells a free query from an identified one by the socket it arrived on,
// so two roles on one bind address would mix the two paths. The dns and proxy
// addresses may be mapped forms (an agent config written by hand), so they are
// unmapped here; the free ones may not.
func ValidateFreeAddrs(w string, freeBind, freeAdv, dnsBind, dnsAdv, proxyBind, proxyAdv []byte) error {
	if len(freeBind) == 0 && len(freeAdv) == 0 {
		return nil
	}
	if len(freeBind) == 0 || len(freeAdv) == 0 {
		return bad(reason.BadSection, w, "free_bind_ip and free_advertised_ip are both set or both empty")
	}
	var fb, fa netip.Addr
	for i, b := range [][]byte{freeBind, freeAdv} {
		if !validIP(b) {
			return bad(reason.BadSection, w, "free address length")
		}
		a, _ := netip.AddrFromSlice(b)
		if netclass.EmbedsIPv4(a) {
			return bad(reason.BadSection, w, "free address is an IPv4-embedding IPv6 form")
		}
		if i == 0 {
			fb = a
		} else {
			fa = a
		}
	}
	same := func(a netip.Addr, b []byte) bool {
		o, ok := netip.AddrFromSlice(b)
		return ok && o.Unmap() == a
	}
	if same(fb, dnsBind) || same(fb, proxyBind) {
		return bad(reason.BadSection, w, "free_bind_ip equals a dns or proxy bind address")
	}
	if same(fa, dnsAdv) || same(fa, proxyAdv) {
		return bad(reason.BadSection, w, "free_advertised_ip equals a dns or proxy advertised address")
	}
	return nil
}

// ValidateRoleHold checks the hub's hold message (contract 5.2b, Role check).
// Both values of held are meaningful, so only a missing message is refused.
func ValidateRoleHold(m *hubv1.RoleHold) error {
	if m == nil {
		return bad(reason.BadSection, "role_hold", "missing")
	}
	return nil
}

// ValidateEnrollFreeAddrs applies ValidateFreeAddrs to an EnrollRequest, so the
// hub refuses a request with one free address and not the other, and the same
// bind and advertised rules hold at enrolment as in the NodeConfig that follows.
func ValidateEnrollFreeAddrs(r *enrollv1.EnrollRequest) error {
	if r == nil {
		return bad(reason.BadSection, "enroll_request", "missing")
	}
	return ValidateFreeAddrs("enroll_request", r.FreeBindIp, r.FreeAdvertisedIp,
		r.DnsBindIp, r.DnsAdvertisedIp, r.ProxyBindIp, r.ProxyAdvertisedIp)
}
