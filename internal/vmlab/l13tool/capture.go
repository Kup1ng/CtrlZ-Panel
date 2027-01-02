package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

// firstFlight is how many datagrams of one connection are kept: a ClientHello with a post-quantum key share takes two.
const firstFlight = 2

// longHeaderDCID returns the destination connection ID of a QUIC long header packet of version 1.
func longHeaderDCID(b []byte) (string, bool) {
	if len(b) < 7 || b[0]&0x80 == 0 || binary.BigEndian.Uint32(b[1:5]) != 1 {
		return "", false
	}
	n := int(b[5])
	if n == 0 || n > 20 || len(b) < 6+n {
		return "", false
	}
	return string(b[6 : 6+n]), true
}

// capture reads datagrams until connections of them are seen, or the deadline of the socket ends it. It returns the kept
// datagrams and the number of connections. It answers nothing, so every client times out on its own.
func capture(conn *net.UDPConn, connections int) (packets [][]byte, seen int) {
	kept := map[string]int{}
	b := make([]byte, 65535)
	full := 0
	for full < connections {
		n, _, err := conn.ReadFromUDPAddrPort(b)
		if err != nil {
			break
		}
		id, ok := longHeaderDCID(b[:n])
		if !ok || kept[id] >= firstFlight {
			continue
		}
		if kept[id] == 0 {
			full++
		}
		kept[id]++
		packets = append(packets, append([]byte(nil), b[:n]...))
	}
	return packets, len(kept)
}

// writePackets and readPackets are the file of captured datagrams: each one after its length in two bytes.
func writePackets(w io.Writer, packets [][]byte) error {
	for _, p := range packets {
		if _, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)); err != nil {
			return err
		}
	}
	return nil
}

func readPackets(r io.Reader) ([][]byte, error) {
	var out [][]byte
	for {
		var size [2]byte
		if _, err := io.ReadFull(r, size[:]); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, errors.New("the packet file is cut")
		}
		p := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(r, p); err != nil {
			return nil, errors.New("the packet file is cut")
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("the packet file holds no datagram")
	}
	return out, nil
}

func cmdCapture(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("capture", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "", "")
	out := fs.String("out", "", "")
	connections := fs.Int("connections", 0, "")
	wait := fs.Duration("wait", 0, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *out == "" || *connections < 1 || *wait <= 0 {
		return errUsage
	}
	addr, err := netip.ParseAddrPort(*listen)
	if err != nil {
		return errUsage
	}
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(8 << 20)
	_ = conn.SetReadDeadline(time.Now().Add(*wait))
	packets, seen := capture(conn, *connections)
	if seen == 0 {
		return errors.New("no QUIC connection reached the sink")
	}
	f, err := os.Create(*out)
	if err != nil {
		return err
	}
	err = writePackets(f, packets)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	fmt.Fprintf(stdout, "connections=%d datagrams=%d\n", seen, len(packets))
	return err
}
