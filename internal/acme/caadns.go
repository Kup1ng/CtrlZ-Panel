package acme

import (
	"context"
	"net"
	"time"

	"github.com/miekg/dns"
)

// DNSResolver is the CAAResolver over the container's resolvers (5.6). Servers are `host:port` addresses taken from the
// container's resolver configuration by the wiring, which has already refused a host-namespace forward
// (internal/resolvguard); this type reads no file itself.
type DNSResolver struct {
	Servers []string
	// Timeout is for one server; zero is 3 seconds.
	Timeout time.Duration
}

// LookupCAA asks each server in turn. A server that answers settles it, whether the set is empty or not; no server that
// answers is ErrNoAnswer.
func (r *DNSResolver) LookupCAA(ctx context.Context, host string) ([]CAARecord, error) {
	resp, err := r.query(ctx, host, dns.TypeCAA)
	if err != nil {
		return nil, err
	}
	var out []CAARecord
	for _, rr := range resp.Answer {
		if c, ok := rr.(*dns.CAA); ok && dns.CanonicalName(c.Hdr.Name) == dns.CanonicalName(host) {
			out = append(out, CAARecord{Flag: c.Flag, Tag: c.Tag, Value: c.Value})
		}
	}
	return out, nil
}

// LookupCNAME asks for the CNAME record at name itself. Only that one hop is read: the question is what the owner wrote there.
func (r *DNSResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	resp, err := r.query(ctx, name, dns.TypeCNAME)
	if err != nil {
		return "", err
	}
	for _, rr := range resp.Answer {
		if c, ok := rr.(*dns.CNAME); ok && dns.CanonicalName(c.Hdr.Name) == dns.CanonicalName(name) {
			return c.Target, nil
		}
	}
	return "", nil
}

// query is the answer of the first server that gave one for the name and the type, an empty one and NXDOMAIN included.
func (r *DNSResolver) query(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	to := r.Timeout
	if to <= 0 {
		to = 3 * time.Second
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = true
	for _, srv := range r.Servers {
		if _, _, err := net.SplitHostPort(srv); err != nil {
			continue
		}
		resp, err := r.ask(ctx, q, srv, to)
		if err != nil || resp == nil {
			continue
		}
		if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
			continue // SERVFAIL and the like say nothing about the records
		}
		return resp, nil
	}
	return nil, ErrNoAnswer
}

func (r *DNSResolver) ask(ctx context.Context, q *dns.Msg, srv string, to time.Duration) (*dns.Msg, error) {
	c := &dns.Client{Net: "udp", Timeout: to}
	resp, _, err := c.ExchangeContext(ctx, q, srv)
	if err == nil && resp != nil && resp.Truncated {
		c.Net = "tcp"
		resp, _, err = c.ExchangeContext(ctx, q, srv)
	}
	return resp, err
}
