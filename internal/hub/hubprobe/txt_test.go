package hubprobe_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
)

const challengeName = "_acme-challenge." + zoneName

// txtFault opens each field CheckTXT judges to a fault.
type txtFault struct {
	noAA, wrongID, wrongQuestion, refused bool
	// extra records: another owner, another type, and a value split into two character strings.
	otherOwner, otherType, split bool
}

// txtAnswer builds the answer a node gives to `<name> TXT` with the given values, as the node's dns process does for an ACME challenge.
func txtAnswer(q []byte, qname string, values []string, f txtFault) []byte {
	resp := append([]byte(nil), q...)
	flags := uint16(0x8000)
	if !f.noAA {
		flags |= 0x0400
	}
	if f.refused {
		flags |= 5
	}
	binary.BigEndian.PutUint16(resp[2:], flags)
	if f.wrongID {
		resp[0] ^= 0xff
	}
	if f.wrongQuestion {
		resp[13] ^= 0x01
	}
	type rr struct {
		owner string
		typ   uint16
		data  []byte
	}
	var rrs []rr
	for _, v := range values {
		var rd []byte
		if f.split && len(v) > 4 {
			rd = append(rd, byte(4))
			rd = append(rd, v[:4]...)
			rd = append(rd, byte(len(v)-4))
			rd = append(rd, v[4:]...)
		} else {
			rd = append([]byte{byte(len(v))}, v...)
		}
		rrs = append(rrs, rr{qname, 16, rd})
	}
	if f.otherOwner {
		rrs = append(rrs, rr{"other." + qname, 16, append([]byte{3}, "bad"...)})
	}
	if f.otherType {
		rrs = append(rrs, rr{qname, 1, []byte{192, 0, 2, 9}})
	}
	binary.BigEndian.PutUint16(resp[6:], uint16(len(rrs)))
	for _, r := range rrs {
		resp = append(resp, name(r.owner)...)
		resp = binary.BigEndian.AppendUint16(resp, r.typ)
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint32(resp, 30)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(r.data)))
		resp = append(resp, r.data...)
	}
	return resp
}

// txtNode is a DoT listener that answers every TXT question with the current values.
type txtNode struct {
	ln    net.Listener
	cur   []string
	fault txtFault
}

func newTXTNode(t *testing.T, p pki, values []string, f txtFault) *txtNode {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{p.cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	n := &txtNode{ln: ln, cur: values, fault: f}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, int(lb[0])<<8|int(lb[1]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				a := txtAnswer(q, challengeName, n.cur, n.fault)
				_, _ = c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return n
}

func (n *txtNode) prober(roots *x509.CertPool) *hubprobe.Prober {
	return hubprobe.New(hubprobe.Config{
		Roots: func() *x509.CertPool { return roots },
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, n.ln.Addr().String())
		},
		Now: time.Now,
	})
}

// The probe returns the values the node serves, with a value split into character strings joined as RFC 8555 8.4 reads it, and it skips a record
// of another owner or another type instead of trusting it.
func TestTXTReturnsTheValuesOfTheNameAndSkipsOtherRecords(t *testing.T) {
	p := newPKI(t)
	n := newTXTNode(t, p, []string{"abcdefgh-value-one", "second"}, txtFault{otherOwner: true, otherType: true, split: true})
	got, err := n.prober(p.pool).TXT(context.Background(), addr, zoneName, challengeName)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "abcdefgh-value-one" || got[1] != "second" {
		t.Fatalf("values %q", got)
	}
}

// A node that answers no record gives an empty list, not an error: the caller asks again until the value shows.
func TestTXTWithNoRecordIsEmptyNotAnError(t *testing.T) {
	p := newPKI(t)
	n := newTXTNode(t, p, nil, txtFault{})
	got, err := n.prober(p.pool).TXT(context.Background(), addr, zoneName, challengeName)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %q err %v", got, err)
	}
}

// Each wrong answer is an error, so a node that answers from the wrong place never counts as holding the challenge.
func TestTXTFailsOnEachWrongAnswer(t *testing.T) {
	p := newPKI(t)
	for name, f := range map[string]txtFault{
		"not authoritative": {noAA: true},
		"wrong id":          {wrongID: true},
		"wrong question":    {wrongQuestion: true},
		"refused":           {refused: true},
	} {
		n := newTXTNode(t, p, []string{"v"}, f)
		if got, err := n.prober(p.pool).TXT(context.Background(), addr, zoneName, challengeName); err == nil {
			t.Errorf("%s: no error, got %q", name, got)
		}
	}
}

// The handshake is the same check as the SOA part: a certificate from another root fails before any record is read.
func TestTXTFailsOnAWrongChain(t *testing.T) {
	p := newPKI(t)
	other := newPKI(t)
	n := newTXTNode(t, p, []string{"v"}, txtFault{})
	if _, err := n.prober(other.pool).TXT(context.Background(), addr, zoneName, challengeName); err == nil {
		t.Fatal("a certificate from another root was accepted")
	}
}

// A list longer than the bound is refused rather than read.
func TestTXTRefusesTooManyAnswers(t *testing.T) {
	p := newPKI(t)
	vals := make([]string, 40)
	for i := range vals {
		vals[i] = strings.Repeat("a", 3)
	}
	n := newTXTNode(t, p, vals, txtFault{})
	if _, err := n.prober(p.pool).TXT(context.Background(), addr, zoneName, challengeName); err == nil {
		t.Fatal("40 answers were read")
	}
}
