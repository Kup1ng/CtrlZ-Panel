package main

import (
	"encoding/binary"
	"net/netip"
)

// The IPv4 packets of the spoofed traffic, built whole because a raw socket with IPPROTO_RAW sends the header it is given.

const (
	protoTCP = 6
	protoUDP = 17
)

// checksum is the Internet checksum (RFC 1071) of the parts read as one stream; every part but the last has an even length.
func checksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, b := range parts {
		for ; len(b) >= 2; b = b[2:] {
			sum += uint32(binary.BigEndian.Uint16(b))
		}
		if len(b) == 1 {
			sum += uint32(b[0]) << 8
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func pseudoHeader(src, dst netip.Addr, proto byte, length int) []byte {
	s, d := src.As4(), dst.As4()
	b := append(append(make([]byte, 0, 12), s[:]...), d[:]...)
	return binary.BigEndian.AppendUint16(append(b, 0, proto), uint16(length))
}

func ipv4Packet(src, dst netip.Addr, proto byte, segment []byte) []byte {
	b := make([]byte, 20, 20+len(segment))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(20+len(segment)))
	b[6] = 0x40 // don't fragment
	b[8] = 64
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[10:], checksum(b))
	return append(b, segment...)
}

func udpPacket(src netip.Addr, sport uint16, dst netip.Addr, dport uint16, payload []byte) []byte {
	seg := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(seg[0:], sport)
	binary.BigEndian.PutUint16(seg[2:], dport)
	binary.BigEndian.PutUint16(seg[4:], uint16(8+len(payload)))
	seg = append(seg, payload...)
	sum := checksum(pseudoHeader(src, dst, protoUDP, len(seg)), seg)
	if sum == 0 {
		sum = 0xffff // 0 means "no checksum" in UDP
	}
	binary.BigEndian.PutUint16(seg[6:], sum)
	return ipv4Packet(src, dst, protoUDP, seg)
}

// synPacket is the first packet of a TCP handshake, with an MSS option as every stack sends one.
func synPacket(src netip.Addr, sport uint16, dst netip.Addr, dport uint16, seq uint32) []byte {
	seg := make([]byte, 24)
	binary.BigEndian.PutUint16(seg[0:], sport)
	binary.BigEndian.PutUint16(seg[2:], dport)
	binary.BigEndian.PutUint32(seg[4:], seq)
	seg[12] = 6 << 4 // 24 bytes of header
	seg[13] = 0x02   // SYN
	binary.BigEndian.PutUint16(seg[14:], 64240)
	copy(seg[20:], []byte{2, 4, 0x05, 0xb4}) // MSS 1460
	binary.BigEndian.PutUint16(seg[16:], checksum(pseudoHeader(src, dst, protoTCP, len(seg)), seg))
	return ipv4Packet(src, dst, protoTCP, seg)
}
