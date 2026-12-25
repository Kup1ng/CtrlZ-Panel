package main

import (
	"context"
	"errors"
	"io"
	"strconv"

	"github.com/miekg/dns"
)

// The smallest HTTP/3 client that asks one DoH question (RFC 9114, RFC 9204). The panel's module has no HTTP/3 library, and
// the Node's ctrlz-probe takes the DoH path, which identifies an Endpoint, on its command line. It sends an empty SETTINGS,
// its headers as literals of the static-table-free form, and reads only the DATA frames of the answer: a refusal of the
// request has no DNS message in its body and is a failed question all the same.

const (
	h3Data     = 0x00
	h3Headers  = 0x01
	h3Settings = 0x04
	h3Control  = 0x00 // the type of the unidirectional control stream
)

// appendVarint is the variable-length integer of QUIC (RFC 9000 16), for the values this client writes.
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, 0x40|byte(v>>8), byte(v))
	}
	return append(b, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func readVarint(r io.ByteReader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	v := uint64(first & 0x3f)
	for range (1 << (first >> 6)) - 1 {
		c, err := r.ReadByte()
		if err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		v = v<<8 | uint64(c)
	}
	return v, nil
}

// appendPrefixed is the prefixed integer of HPACK and QPACK: what fits in the low bits of first, and the rest in 7-bit bytes.
func appendPrefixed(b []byte, first byte, bits int, v int) []byte {
	limit := 1<<bits - 1
	if v < limit {
		return append(b, first|byte(v))
	}
	b = append(b, first|byte(limit))
	for v -= limit; v >= 128; v >>= 7 {
		b = append(b, byte(v%128)|0x80)
	}
	return append(b, byte(v))
}

// fieldSection is a QPACK field section that uses no table: the two zero bytes of its prefix, then each field as a literal
// name and a literal value, neither Huffman coded.
func fieldSection(fields [][2]string) []byte {
	b := []byte{0, 0}
	for _, f := range fields {
		b = appendPrefixed(b, 0x20, 3, len(f[0]))
		b = append(b, f[0]...)
		b = appendPrefixed(b, 0x00, 7, len(f[1]))
		b = append(b, f[1]...)
	}
	return b
}

func appendFrame(b []byte, kind uint64, body []byte) []byte {
	b = appendVarint(b, kind)
	b = appendVarint(b, uint64(len(body)))
	return append(b, body...)
}

// h3Request is the two frames of one DoH request.
func h3Request(authority, path string, wire []byte) []byte {
	b := appendFrame(nil, h3Headers, fieldSection([][2]string{
		{":method", "POST"}, {":scheme", "https"}, {":authority", authority}, {":path", path},
		{"content-type", "application/dns-message"}, {"accept", "application/dns-message"},
		{"content-length", strconv.Itoa(len(wire))},
	}))
	return appendFrame(b, h3Data, wire)
}

type byteStream interface {
	io.Reader
	io.ByteReader
}

// h3Body joins the DATA frames of a response; every other frame is passed over.
func h3Body(r byteStream) ([]byte, error) {
	var body []byte
	for {
		kind, err := readVarint(r)
		if errors.Is(err, io.EOF) {
			return body, nil
		}
		if err != nil {
			return nil, err
		}
		n, err := readVarint(r)
		if err != nil || n > 65536 || uint64(len(body))+n > 65536 {
			return nil, io.ErrUnexpectedEOF
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(r, frame); err != nil {
			return nil, err
		}
		if kind == h3Data {
			body = append(body, frame...)
		}
	}
}

func (a *asker) overHTTP3(ctx context.Context, s stream, addr string, q *dns.Msg) (*dns.Msg, error) {
	q.Id = 0
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	conn, done, err := a.dialQUIC(ctx, s, addr, "h3")
	if err != nil {
		return nil, err
	}
	defer done()
	control, err := conn.NewSendOnlyStream(ctx)
	if err != nil {
		return nil, err
	}
	control.SetWriteContext(ctx)
	if _, err := control.Write(appendFrame([]byte{h3Control}, h3Settings, nil)); err != nil {
		return nil, err
	}
	if err := control.Flush(); err != nil {
		return nil, err
	}
	st, err := conn.NewStream(ctx)
	if err != nil {
		return nil, err
	}
	st.SetReadContext(ctx)
	st.SetWriteContext(ctx)
	if _, err := st.Write(h3Request(s.SNI, s.Path, wire)); err != nil {
		return nil, err
	}
	st.CloseWrite()
	body, err := h3Body(st)
	if err != nil {
		return nil, err
	}
	return unpack(body)
}
