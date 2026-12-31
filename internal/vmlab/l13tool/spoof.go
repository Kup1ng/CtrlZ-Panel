package main

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// sourcePorts are the source ports of the spoofed packets: a few fixed ones below the ephemeral range of Linux (32768), so
// that no reply lands on a socket a real source has open, and so that the flood makes a bounded number of flows.
const (
	firstSourcePort = 1025
	sourcePorts     = 16
)

// sender writes one whole IPv4 packet towards dst.
type sender interface {
	send(dst netip.Addr, packet []byte) error
	close()
}

type spoofPlan struct {
	dst     netip.Addr
	ports   []uint16
	sources []netip.Addr
	// payloads are the UDP payloads sent in turn; empty for SYNs. fresh marks those whose first label is new in every packet,
	// made of seed and the packet's number.
	payloads [][]byte
	fresh    []bool
	seed     [8]byte
	syn      bool
	rate     int
	duration time.Duration
}

// packet is the n-th packet of the plan: every source, port and payload comes up in turn.
func (p *spoofPlan) packet(n int) []byte {
	src := p.sources[n%len(p.sources)]
	sport := uint16(firstSourcePort + (n/len(p.sources))%sourcePorts)
	dport := p.ports[n%len(p.ports)]
	if p.syn {
		return synPacket(src, sport, p.dst, dport, uint32(n))
	}
	i := n % len(p.payloads)
	payload := p.payloads[i]
	if i < len(p.fresh) && p.fresh[i] {
		payload = slices.Clone(payload)
		var b [16]byte
		copy(b[:], p.seed[:])
		binary.BigEndian.PutUint64(b[8:], uint64(n))
		// The label follows the 12 bytes of the header and its length byte.
		verifyLabel().Encode(payload[13:13+verifyLabelLen], b[:])
	}
	return udpPacket(src, sport, p.dst, dport, payload)
}

// A verify label is 26 characters of [a-z2-7], which 16 bytes make (SC 5.2 step 4a).
const (
	freshLabel     = "{n}"
	verifyLabelLen = 26
)

func verifyLabel() *base32.Encoding {
	return base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
}

// flood sends the plan at its rate and returns how many packets the socket took and how many it refused.
func flood(p *spoofPlan, s sender) (sent, failed int) {
	start := time.Now()
	total := int(float64(p.rate) * p.duration.Seconds())
	for n := 0; n < total; {
		due := int(time.Since(start).Seconds()*float64(p.rate)) + 1
		for ; n < min(due, total); n++ {
			if err := s.send(p.dst, p.packet(n)); err != nil {
				failed++
			} else {
				sent++
			}
		}
		// A host that cannot keep the rate stops at the duration: the judge then sees a smaller count, not a longer run.
		if time.Since(start) > p.duration+p.duration/2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return sent, failed
}

func cmdSpoof(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("spoof", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	mode := fs.String("mode", "", "")
	dst := fs.String("dst", "", "")
	ports := fs.String("ports", "", "")
	src := fs.String("src", "", "")
	names := fs.String("names", "", "")
	packets := fs.String("packets", "", "")
	var p spoofPlan
	fs.IntVar(&p.rate, "rate", 0, "")
	fs.DurationVar(&p.duration, "duration", 0, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || p.rate < 1 || p.duration <= 0 {
		return errUsage
	}
	var err error
	if p.dst, err = netip.ParseAddr(*dst); err != nil || !p.dst.Is4() {
		return errUsage
	}
	if p.ports, err = portList(*ports); err != nil {
		return err
	}
	if p.sources, err = addrList(*src); err != nil {
		return err
	}
	switch *mode {
	case "dns":
		list, err := fromStdin(*names, stdin)
		if err != nil {
			return err
		}
		if p.payloads, p.fresh, err = dnsPayloads(list); err != nil {
			return err
		}
		if _, err := rand.Read(p.seed[:]); err != nil {
			return err
		}
	case "syn":
		p.syn = true
	case "udp":
		f, err := os.Open(*packets)
		if err != nil {
			return err
		}
		defer f.Close()
		if p.payloads, err = readPackets(f); err != nil {
			return err
		}
		if len(p.ports) != 1 {
			return errors.New("captured datagrams go to one port")
		}
	default:
		return errUsage
	}
	s, err := openRaw()
	if err != nil {
		return err
	}
	defer s.close()
	sent, failed := flood(&p, s)
	fmt.Fprintf(stdout, "sent=%d failed=%d\n", sent, failed)
	if sent == 0 {
		return errors.New("no packet left this host")
	}
	return nil
}

// dnsPayloads are the queries of "name/TYPE,..."; TYPE is A when left out. A name whose first label is {n} gets a new verify
// label in every packet, so that a flood of `verify` queries fills the node's table of them as real ones would (SC 8a.10).
func dnsPayloads(list string) ([][]byte, []bool, error) {
	var out [][]byte
	var fresh []bool
	for _, item := range strings.Split(list, ",") {
		name, typ, ok := strings.Cut(strings.TrimSpace(item), "/")
		if !ok {
			typ = "A"
		}
		qtype, known := dns.StringToType[typ]
		if name == "" || !known {
			return nil, nil, fmt.Errorf("%q is not a name or a name/TYPE", item)
		}
		rest, isFresh := strings.CutPrefix(name, freshLabel+".")
		if isFresh {
			name = strings.Repeat("a", verifyLabelLen) + "." + rest
		}
		if strings.Contains(name, freshLabel) {
			return nil, nil, fmt.Errorf("%q has %s anywhere but as its first label", item, freshLabel)
		}
		b, err := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype).Pack()
		if err != nil {
			return nil, nil, err
		}
		binary.BigEndian.PutUint16(b, uint16(len(out)+1))
		out = append(out, b)
		fresh = append(fresh, isFresh)
	}
	return out, fresh, nil
}
