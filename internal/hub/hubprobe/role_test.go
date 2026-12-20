package hubprobe

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// reply builds the answer a node gives to query: the question echoed and, when txt is not nil, one TXT record of name holding txt as one
// string. The knobs make each wrong answer the rule names.
type reply struct {
	flags    uint16 // added to QR
	rcode    uint16
	id       *[2]byte
	name     string
	txt      *string
	answers  int
	extraTXT bool
}

func (r reply) build(query []byte) []byte {
	out := make([]byte, 12)
	copy(out, query[:2])
	if r.id != nil {
		copy(out, r.id[:])
	}
	binary.BigEndian.PutUint16(out[2:], 0x8000|r.flags|r.rcode)
	binary.BigEndian.PutUint16(out[4:], 1)
	an := r.answers
	if an == 0 && r.txt != nil {
		an = 1
	}
	binary.BigEndian.PutUint16(out[6:], uint16(an))
	out = append(out, query[12:]...)
	for i := 0; i < an && r.txt != nil; i++ {
		if r.name == "" {
			out = append(out, 0xc0, 0x0c) // a pointer to the question's name
		} else {
			q, _ := RoleQuery(r.name)
			out = append(out, q[12:len(q)-4]...)
		}
		out = append(out, 0, 16, 0, 1, 0, 0, 0, 0)
		s := *r.txt
		rd := append([]byte{byte(len(s))}, s...)
		if r.extraTXT {
			rd = append(rd, 1, 'x')
		}
		out = append(out, byte(len(rd)>>8), byte(len(rd)))
		out = append(out, rd...)
	}
	return out
}

func serveRole(t *testing.T, r reply) *Prober {
	t.Helper()
	return New(Config{
		Zone: func() string { return "dns.example.test" }, Timeout: time.Second,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				var lb [2]byte
				if _, err := io.ReadFull(s, lb[:]); err != nil {
					return
				}
				q := make([]byte, int(lb[0])<<8|int(lb[1]))
				if _, err := io.ReadFull(s, q); err != nil {
					return
				}
				resp := r.build(q)
				_, _ = s.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...))
			}()
			return c, nil
		},
	})
}

func strp(s string) *string { return &s }

func TestRoleVerdicts(t *testing.T) {
	dns, free := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.20")
	v6 := netip.MustParseAddr("2001:db8::1")
	wrongID := [2]byte{0xde, 0xad}
	for _, c := range []struct {
		name string
		r    reply
		role string
		addr netip.Addr
		want Verdict
	}{
		{"match on DNS_IP", reply{txt: strp("dns 203.0.113.10")}, "dns", dns, Match},
		{"match on FREE_IP", reply{txt: strp("free 203.0.113.20")}, "free", free, Match},
		{"an IPv6 address in another spelling still matches", reply{txt: strp("dns 2001:0db8:0:0:0:0:0:1")}, "dns", v6, Match},
		{"crossed: DNS_IP answers as free", reply{txt: strp("free 203.0.113.20")}, "dns", dns, Mismatch},
		{"crossed: FREE_IP answers as dns", reply{txt: strp("dns 203.0.113.10")}, "free", free, Mismatch},
		{"the right role at another address", reply{txt: strp("dns 203.0.113.99")}, "dns", dns, Mismatch},
		{"REFUSED is no result", reply{rcode: 5}, "dns", dns, NoResult},
		{"SERVFAIL is no result", reply{rcode: 2}, "dns", dns, NoResult},
		{"a truncated answer is no result", reply{flags: 0x0200, txt: strp("free 203.0.113.20")}, "dns", dns, NoResult},
		{"a wrong id is no result", reply{id: &wrongID, txt: strp("free 203.0.113.20")}, "dns", dns, NoResult},
		{"an empty answer is no result", reply{}, "dns", dns, NoResult},
		{"two answers are no result", reply{txt: strp("free 203.0.113.20"), answers: 2}, "dns", dns, NoResult},
		{"two strings in one record are no result", reply{txt: strp("free 203.0.113.20"), extraTXT: true}, "dns", dns, NoResult},
		{"another owner name is no result", reply{name: "other.verify.dns.example.test.", txt: strp("free 203.0.113.20")}, "dns", dns, NoResult},
		{"a string that is no role and address is no result", reply{txt: strp("hello")}, "dns", dns, NoResult},
		{"a third role is no result", reply{txt: strp("proxy 203.0.113.10")}, "dns", dns, NoResult},
		{"an address that does not parse is no result", reply{txt: strp("dns not-an-address")}, "dns", dns, NoResult},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := serveRole(t, c.r).Role(context.Background(), dns, "dns.example.test", c.role, c.addr); got != c.want {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestRoleNoResultWhenNobodyAnswers(t *testing.T) {
	p := New(Config{Zone: func() string { return "dns.example.test" }, Timeout: 100 * time.Millisecond,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, _ := net.Pipe() // the other end never reads or writes
			return c, nil
		}})
	if got := p.Role(context.Background(), netip.MustParseAddr("203.0.113.10"), "dns.example.test", "dns", netip.MustParseAddr("203.0.113.10")); got != NoResult {
		t.Fatalf("a silent host is %v, want no result", got)
	}
	failing := New(Config{Timeout: 100 * time.Millisecond, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, io.ErrClosedPipe }})
	if got := failing.Role(context.Background(), netip.MustParseAddr("203.0.113.10"), "dns.example.test", "dns", netip.MustParseAddr("203.0.113.10")); got != NoResult {
		t.Fatalf("a refused connection is %v, want no result", got)
	}
}
