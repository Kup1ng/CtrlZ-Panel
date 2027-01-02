package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// The authority is the whole DNS of the lab. The client machine holds the addresses the node's own root hints name, and one
// server on them answers every question itself, with authority: a resolver that asks a root for a name under the lab's
// suffix gets the address and no referral. So the lab needs no TLD servers, and the node keeps its hints and its
// configuration as installed.

type rootHints struct {
	names []string            // the root servers, in the order of the file
	v4    map[string][]net.IP // by lower-case name
	v6    map[string][]net.IP
}

func readHints(r io.Reader) (rootHints, error) {
	h := rootHints{v4: map[string][]net.IP{}, v6: map[string][]net.IP{}}
	zp := dns.NewZoneParser(io.LimitReader(r, 1<<20), ".", "")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		name := strings.ToLower(rr.Header().Name)
		switch r := rr.(type) {
		case *dns.NS:
			h.names = append(h.names, strings.ToLower(r.Ns))
		case *dns.A:
			h.v4[name] = append(h.v4[name], r.A)
		case *dns.AAAA:
			h.v6[name] = append(h.v6[name], r.AAAA)
		}
	}
	if err := zp.Err(); err != nil {
		return rootHints{}, fmt.Errorf("the root hints do not parse: %w", err)
	}
	if len(h.names) == 0 || len(h.v4) == 0 {
		return rootHints{}, errors.New("the root hints name no server with an address")
	}
	return h, nil
}

// addresses are every address of every root server, once each.
func (h rootHints) addresses() []string {
	var out []string
	for _, m := range []map[string][]net.IP{h.v4, h.v6} {
		for _, ips := range m {
			for _, ip := range ips {
				out = append(out, ip.String())
			}
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

type authority struct {
	roots  rootHints
	suffix string // lower case, with the final dot
	answer net.IP
	dead   *deadZone     // set for the scenario secrecy
	signed []*signedZone // set for the scenarios of the night kit
}

func newAuthority(roots rootHints, suffix, answer string) (*authority, error) {
	ip := net.ParseIP(answer).To4()
	if ip == nil {
		return nil, errors.New("--answer is not an IPv4 address")
	}
	suffix = strings.ToLower(dns.Fqdn(suffix))
	if _, ok := dns.IsDomainName(suffix); !ok || suffix == "." {
		return nil, errors.New("--suffix is not a domain name")
	}
	return &authority{roots: roots, suffix: suffix, answer: ip}, nil
}

const (
	authorityTTL = 3600
	negativeTTL  = 30
)

func header(name string, t uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
}

// reply answers one question. A name that is only on the way to one that exists ("com.", "root-servers.net.") is NODATA and
// never NXDOMAIN: a resolver that minimises its questions asks for it first, and takes NXDOMAIN to mean that nothing is below.
func (a *authority) reply(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req) // echoes the question as sent, letter case included, which the resolver checks
	m.Authoritative = true
	if opt := req.IsEdns0(); opt != nil {
		m.SetEdns0(1232, false)
	}
	if len(req.Question) != 1 || req.Question[0].Qclass != dns.ClassINET {
		m.Rcode = dns.RcodeRefused
		return m
	}
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	addresses := func(owner, server string) []dns.RR {
		var out []dns.RR
		for _, ip := range a.roots.v4[server] {
			out = append(out, &dns.A{Hdr: header(owner, dns.TypeA, authorityTTL), A: ip})
		}
		for _, ip := range a.roots.v6[server] {
			out = append(out, &dns.AAAA{Hdr: header(owner, dns.TypeAAAA, authorityTTL), AAAA: ip})
		}
		return out
	}
	soa := &dns.SOA{Hdr: header(".", dns.TypeSOA, negativeTTL), Ns: a.roots.names[0], Mbox: "lab.invalid.",
		Serial: 1, Refresh: 1800, Retry: 900, Expire: 604800, Minttl: negativeTTL}
	_, isServer := a.roots.v4[name]
	// The parent answers a DS question itself and refers every other one.
	if a.dead != nil && q.Qtype != dns.TypeDS && dns.IsSubDomain(a.dead.zone, name) {
		a.dead.refer(m)
		return m
	}
	switch {
	case name == "." && q.Qtype == dns.TypeNS:
		for _, n := range a.roots.names {
			m.Answer = append(m.Answer, &dns.NS{Hdr: header(".", dns.TypeNS, authorityTTL), Ns: n})
			m.Extra = append(m.Extra, addresses(n, n)...)
		}
	case name == "." && q.Qtype == dns.TypeSOA:
		m.Answer = []dns.RR{soa}
	case isServer:
		for _, rr := range addresses(q.Name, name) {
			if rr.Header().Rrtype == q.Qtype {
				m.Answer = append(m.Answer, rr)
			}
		}
	case a.signedZone(name) != nil:
		opt := req.IsEdns0()
		if err := a.signedZone(name).reply(m, q, a.answer, opt != nil && opt.Do()); err != nil {
			m.Answer, m.Rcode = nil, dns.RcodeServerFailure
		}
	case dns.IsSubDomain(a.suffix, name):
		if q.Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: header(q.Name, dns.TypeA, authorityTTL), A: a.answer}}
		}
	case !a.onTheWay(name):
		m.Rcode = dns.RcodeNameError
	}
	if len(m.Answer) == 0 {
		m.Ns = []dns.RR{soa}
	}
	return m
}

func (a *authority) onTheWay(name string) bool {
	if name == "." || dns.IsSubDomain(name, a.suffix) {
		return true
	}
	if slices.ContainsFunc(a.signed, func(z *signedZone) bool { return dns.IsSubDomain(name, z.name) }) {
		return true
	}
	return slices.ContainsFunc(a.roots.names, func(n string) bool { return dns.IsSubDomain(name, n) })
}

// serve listens on every address, UDP and TCP, until ctx ends. A single address that cannot be bound stops it: a resolver
// that asked there would time out, and the run would blame the node. started, when set, is told each bound UDP address.
func (a *authority) serve(ctx context.Context, addrs []string, port string, started func(udp string)) error {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(a.reply(r)) })
	refusing := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(a.dead.refuse(r)) })
	var servers []*dns.Server
	failed := make(chan error, 2*len(addrs))
	defer func() {
		for _, s := range servers {
			_ = s.Shutdown()
		}
	}()
	for _, addr := range addrs {
		at := net.JoinHostPort(addr, port)
		var lc net.ListenConfig
		pc, err := lc.ListenPacket(ctx, "udp", at)
		if err != nil {
			return fmt.Errorf("listening on %s over UDP: %w", at, err)
		}
		l, err := lc.Listen(ctx, "tcp", pc.LocalAddr().String())
		if err != nil {
			_ = pc.Close()
			return fmt.Errorf("listening on %s over TCP: %w", at, err)
		}
		h := handler
		if a.dead != nil && slices.Contains(a.dead.addrs, addr) {
			h = refusing
		}
		for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: l, Handler: h}} {
			ready := make(chan struct{})
			s.NotifyStartedFunc = func() { close(ready) }
			servers = append(servers, s)
			go func() { failed <- s.ActivateAndServe() }()
			select {
			case <-ready:
			case err := <-failed:
				return fmt.Errorf("serving on %s: %w", at, err)
			}
		}
		if started != nil {
			started(pc.LocalAddr().String())
		}
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return fmt.Errorf("a server stopped: %w", err)
	}
}
