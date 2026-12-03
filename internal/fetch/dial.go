package fetch

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"syscall"

	"github.com/Kup1ng/CtrlZ-Shared/netclass"
)

// errRefused marks a refusal made by this package itself. It is wrapped inside net/http's own
// errors on its way out, and Get finds it with errors.Is to answer CodeRefused.
var errRefused = errors.New("fetch: refused")

// rules are what a lab build adds to a class (lab.go); a release build adds nothing.
type rules struct {
	hosts   []string
	ports   []string
	private []netip.Prefix
}

// guard holds the destination rules of one client. It is built once and never changes, so the
// transport's dial hook, the redirect check and the first check of a request all read one
// answer.
type guard struct {
	hosts map[string]bool
	ports map[string]bool
	// private is the lab's addresses a dial may reach besides public ones; empty in a release
	// binary.
	private []netip.Prefix
}

func newGuard(base []string, extra rules) *guard {
	g := &guard{hosts: map[string]bool{}, ports: map[string]bool{"443": true}, private: extra.private}
	for _, h := range base {
		g.hosts[h] = true
	}
	for _, h := range extra.hosts {
		g.hosts[h] = true
	}
	for _, p := range extra.ports {
		g.ports[p] = true
	}
	return g
}

// checkURL is the one judgement of a URL, made before the first request and again for every
// redirect: https, a port the client allows (443; the lab adds one), no user information and a
// host on the class's list. An IP address never matches, since no list holds one.
func (g *guard) checkURL(u *url.URL) error {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return errRefused
	}
	if p := u.Port(); p != "" && !g.ports[p] {
		return errRefused
	}
	h, ok := normHost(u.Hostname())
	if !ok || !g.hosts[h] {
		return errRefused
	}
	return nil
}

// checkAddr is the address rule: a dial goes only to an address of netclass public (6.5), on a
// port the client allows. It is the Control hook of the dialer, so it runs on the address the
// socket is about to connect to, after the name was resolved, and a name that answers a private
// address (a rebind, a poisoned resolver, a hosts entry) is refused whatever its list entry
// says. A host that answers both kinds is dialled on its public addresses only.
func (g *guard) checkAddr(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !g.ports[strconv.Itoa(int(ap.Port()))] {
		return errRefused
	}
	if netclass.IsPublic(ap.Addr()) {
		return nil
	}
	for _, p := range g.private {
		if p.Contains(ap.Addr().Unmap()) {
			return nil
		}
	}
	return errRefused
}

// control is net.Dialer.Control.
func (g *guard) control(_, address string, _ syscall.RawConn) error { return g.checkAddr(address) }
