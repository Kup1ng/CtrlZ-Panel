package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Catches: a range that leaves out its last address (one source of run B silently missing), and a bad list taken as empty.
func TestAddrList(t *testing.T) {
	got, err := addrList("11.77.0.20,11.77.0.100-102")
	if err != nil || len(got) != 4 || got[3] != netip.MustParseAddr("11.77.0.102") {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "11.77.0.9-3", "11.77.0.9-300", "x", "fd00::1"} {
		if _, err := addrList(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// onesSum is the check a receiver makes: the sum of a correct block, its checksum included, is 0xffff, so checksum is 0.
func onesSum(t *testing.T, packet []byte, proto byte) {
	t.Helper()
	if checksum(packet[:20]) != 0 {
		t.Error("the IPv4 header checksum is wrong")
	}
	src, _ := netip.AddrFromSlice(packet[12:16])
	dst, _ := netip.AddrFromSlice(packet[16:20])
	if int(binary.BigEndian.Uint16(packet[2:])) != len(packet) || packet[9] != proto {
		t.Error("the IPv4 header does not describe the packet")
	}
	if checksum(pseudoHeader(src, dst, proto, len(packet)-20), packet[20:]) != 0 {
		t.Error("the transport checksum is wrong")
	}
}

// Catches: a wrong checksum or length, which the node's kernel would drop without a trace, so that the flood of the lab would
// never reach a limiter and every judgement about it would be empty.
func TestPacketsAreWellFormed(t *testing.T) {
	src, dst := netip.MustParseAddr("11.77.0.20"), netip.MustParseAddr("10.77.0.111")
	u := udpPacket(src, 1025, dst, 53, []byte("odd"))
	onesSum(t, u, protoUDP)
	if binary.BigEndian.Uint16(u[20:]) != 1025 || binary.BigEndian.Uint16(u[22:]) != 53 || !bytes.Equal(u[28:], []byte("odd")) {
		t.Error("the UDP datagram is not the one asked for")
	}
	s := synPacket(src, 1026, dst, 853, 7)
	onesSum(t, s, protoTCP)
	if s[33] != 0x02 || int(s[32]>>4)*4 != len(s)-20 {
		t.Error("the segment is not a SYN")
	}
}

type countSender struct {
	src, ports map[string]int
}

func (c *countSender) send(_ netip.Addr, p []byte) error {
	a, _ := netip.AddrFromSlice(p[12:16])
	c.src[a.String()]++
	c.ports[string(p[20:24])]++
	return nil
}
func (c *countSender) close() {}

// Catches: a flood that sends from one source only, or stops short of rate times duration.
func TestFloodUsesEverySourceAtTheRate(t *testing.T) {
	sources, _ := addrList("11.77.0.100-103")
	payloads, _, err := dnsPayloads("example.com,ns1.dns.lab.test/A,dns.lab.test/NS")
	if err != nil {
		t.Fatal(err)
	}
	c := &countSender{src: map[string]int{}, ports: map[string]int{}}
	sent, failed := flood(&spoofPlan{dst: netip.MustParseAddr("10.77.0.111"), ports: []uint16{53}, sources: sources, payloads: payloads,
		rate: 2000, duration: 200 * time.Millisecond}, c)
	if sent != 400 || failed != 0 {
		t.Fatalf("sent %d, failed %d, want 400 and 0", sent, failed)
	}
	for _, s := range sources {
		if c.src[s.String()] != 100 {
			t.Errorf("%s sent %d, want 100", s, c.src[s.String()])
		}
	}
	if len(c.ports) != sourcePorts {
		t.Errorf("%d port pairs, want %d", len(c.ports), sourcePorts)
	}
	if _, _, err := dnsPayloads("a.test/NOPE"); err == nil {
		t.Error("an unknown type was accepted")
	}
}

// Catches: a capture that keeps every retransmission (the replay would then be one connection), and a file that loses the
// boundaries of the datagrams.
func TestCaptureKeepsTheFirstFlightOfEachConnection(t *testing.T) {
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	c, err := net.DialUDP("udp", nil, sink.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	initial := func(id string, n byte) []byte {
		return append(append([]byte{0xc3, 0, 0, 0, 1, byte(len(id))}, id...), n)
	}
	for _, d := range [][]byte{initial("aaaaaaaa", 1), initial("aaaaaaaa", 2), initial("aaaaaaaa", 3), []byte("not quic"), initial("bbbbbbbb", 1)} {
		if _, err := c.Write(d); err != nil {
			t.Fatal(err)
		}
	}
	packets, seen := capture(sink, 2)
	if seen != 2 || len(packets) != 3 {
		t.Fatalf("%d connections and %d datagrams, want 2 and 3", seen, len(packets))
	}
	var b bytes.Buffer
	if err := writePackets(&b, packets); err != nil {
		t.Fatal(err)
	}
	cut := b.Bytes()[:b.Len()-1]
	back, err := readPackets(bytes.NewReader(b.Bytes()))
	if err != nil || len(back) != 3 || !bytes.Equal(back[2], packets[2]) {
		t.Fatalf("the file gave %d datagrams back, %v", len(back), err)
	}
	if _, err := readPackets(bytes.NewReader(cut)); err == nil {
		t.Error("a cut file was accepted")
	}
}

// fakeNode answers the named queries always, an ordinary name with TC=1 every second time, nothing for a name under "drop.",
// and on TCP one answer and then a close after the idle time.
type fakeNode struct {
	addr netip.AddrPort
	tcp  atomic.Int32
}

func startFakeNode(t *testing.T) *fakeNode {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	f := &fakeNode{addr: l.Addr().(*net.TCPAddr).AddrPort()}
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(f.addr))
	if err != nil {
		t.Skip("the TCP port is taken for UDP on this machine")
	}
	t.Cleanup(func() { _ = u.Close() })
	answer := func(q *dns.Msg) *dns.Msg {
		r := new(dns.Msg).SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + " 1 IN A 10.0.0.1")
		r.Answer = []dns.RR{rr}
		return r
	}
	go func() {
		b := make([]byte, 2048)
		var ordinary int
		for {
			n, from, err := u.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if q.Unpack(b[:n]) != nil {
				continue
			}
			r := answer(q)
			switch name := q.Question[0].Name; {
			case strings.HasPrefix(name, "drop."):
				continue
			case strings.HasSuffix(name, ".l13.invalid."):
				if ordinary++; ordinary%2 == 0 {
					r.Answer, r.Truncated = nil, true
				} else {
					r.Answer, r.Rcode = nil, dns.RcodeNameError
				}
			}
			out, _ := r.Pack()
			_, _ = u.WriteToUDPAddrPort(out, from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.tcp.Add(1)
			go func() {
				defer c.Close()
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(size[:]))
				q := new(dns.Msg)
				if _, err := io.ReadFull(c, body); err != nil || q.Unpack(body) != nil {
					return
				}
				out, _ := answer(q).Pack()
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
				time.Sleep(100 * time.Millisecond)
			}()
		}
	}()
	return f
}

// Catches: a TC=1 answer that is not retried over TCP, a lost query reported as an answer, and a named query or a direct TCP
// query left out of the rows. These rows are all the judge of L13 reads.
func TestLoadWritesOneRowPerQuery(t *testing.T) {
	node := startFakeNode(t)
	lo := netip.MustParseAddr("127.0.0.1")
	var b bytes.Buffer
	out := &rows{w: &b, n: map[string]int{}}
	err := load(context.Background(), loadConfig{
		server: node.addr, zone: "dns.lab.test", run: "a", sources: []netip.Addr{lo}, udpRate: 20, duration: 2 * time.Second,
		endpoint: "e.dns.lab.test", unknown: "drop.dns.lab.test", direct: lo, directRate: 5,
		udpWait: 500 * time.Millisecond, tcpWait: 2 * time.Second, holdWait: 2 * time.Second,
	}, out)
	if err != nil {
		t.Fatal(err)
	}
	if out.n["ordinary"] != 40 || out.n["direct"] != 10 {
		t.Fatalf("rows %v, want 40 ordinary and 10 direct", out.n)
	}
	tc := 0
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 6 {
			t.Fatalf("row %q has %d fields", line, len(f))
		}
		switch class, udp, records, tcp := f[1], f[3], f[4], f[5]; {
		case class == "ordinary" && udp == "TC":
			tc++
			if records != "0" || tcp != "NOERROR" {
				t.Errorf("a truncated answer: %q", line)
			}
		case class == "ordinary" && (udp != "NXDOMAIN" || tcp != "-"):
			t.Errorf("an ordinary answer: %q", line)
		case class == "direct" && tcp != "NOERROR":
			t.Errorf("a direct query: %q", line)
		case class == "unknown-rid" && udp != "TIMEOUT":
			t.Errorf("a lost query was reported as %q", line)
		case (class == "endpoint" || class == "ns1" || class == "apex-ns") && (udp != "NOERROR" || records != "1"):
			t.Errorf("a named query: %q", line)
		}
	}
	if tc != 20 || node.tcp.Load() != 30 {
		t.Errorf("%d truncated answers and %d connections, want 20 and 30", tc, node.tcp.Load())
	}
}

// Catches: a command line without a rate or a source list that starts anyway and sends nothing.
func TestRunRefusesAnIncompleteCommandLine(t *testing.T) {
	for _, args := range [][]string{nil, {"x"}, {"load"}, {"spoof", "--mode", "syn"}, {"capture"}} {
		var stderr bytes.Buffer
		if code := run(args, strings.NewReader(""), io.Discard, &stderr); code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, code, stderr.String())
		}
	}
}

// Catches: "-" taken as a name itself, standard input kept with its line end, and a value that is not "-" read from it.
func TestAFlagReadsStandardInputForADash(t *testing.T) {
	for flag, want := range map[string]string{"-": "rid.zone.test", "other.zone.test": "other.zone.test"} {
		got, err := fromStdin(flag, strings.NewReader("rid.zone.test\n"))
		if err != nil || got != want {
			t.Errorf("%q read %q (%v), want %q", flag, got, err, want)
		}
	}
}

// A {n} name gives a new verify label in every packet, well formed, and the rest of the query unchanged. Catches: one label
// sent over and over, which fills no table and so floods nothing the case is about; a label the node does not take for a
// verify one; a packet whose checksum was made before the label.
func TestAFreshLabelIsNewInEveryPacket(t *testing.T) {
	payloads, fresh, err := dnsPayloads("{n}.verify.dns.lab.test")
	if err != nil {
		t.Fatal(err)
	}
	src, dst := netip.MustParseAddr("11.77.0.100"), netip.MustParseAddr("10.77.0.112")
	p := spoofPlan{dst: dst, ports: []uint16{53}, sources: []netip.Addr{src}, payloads: payloads, fresh: fresh, seed: [8]byte{1}}
	seen := map[string]bool{}
	for n := range 50 {
		packet := p.packet(n)
		onesSum(t, packet, protoUDP)
		m := new(dns.Msg)
		if err := m.Unpack(packet[28:]); err != nil {
			t.Fatal(err)
		}
		label, rest, _ := strings.Cut(m.Question[0].Name, ".")
		if !regexp.MustCompile(`^[a-z2-7]{26}$`).MatchString(label) || rest != "verify.dns.lab.test." {
			t.Fatalf("packet %d asks %q", n, m.Question[0].Name)
		}
		seen[label] = true
	}
	if len(seen) != 50 {
		t.Errorf("%d labels in 50 packets", len(seen))
	}
	if _, _, err := dnsPayloads("a.{n}.test"); err == nil {
		t.Error("a label after the first was accepted")
	}
}
