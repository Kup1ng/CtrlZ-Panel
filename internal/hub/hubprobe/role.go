package hubprobe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
)

// The role probe of SC 5.2b (Role check, D82). A node tells the free path from the identified one by the listener a packet reaches, and under
// 1:1 NAT the panel cannot see how its public addresses map to the bind addresses, so the hub asks each address of a node what it believes it
// is: a TXT query for role.verify.<zone> over TCP, answered `dns <dns_advertised_ip>` on DNS_IP and `free <free_advertised_ip>` on FREE_IP.
//
// TCP, because an off-path attacker cannot answer it, and a reply that a limit or an attacker can cause is never read as a mismatch: only a
// well formed answer of the right name that names another role or address is one. Everything else is no result, which neither holds a node
// nor frees it.

// Verdict is what one role query found.
type Verdict int

const (
	// NoResult is a timeout, a refusal, a truncated, malformed or empty answer: it neither starts nor ends a hold.
	NoResult Verdict = iota
	// Match is an answer that names the role and address asked.
	Match
	// Mismatch is a well formed answer that names another role or another address.
	Mismatch
)

func (v Verdict) String() string {
	switch v {
	case Match:
		return "match"
	case Mismatch:
		return "mismatch"
	}
	return "no_result"
}

// RoleName is the name asked: role.verify.<zone>, in the form of a DNS name with a final dot.
func RoleName(zone string) string { return "role.verify." + fqdn(zone) }

// RoleQuery builds `<name> TXT IN` with a random id and recursion not desired.
func RoleQuery(name string) ([]byte, error) {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	q := make([]byte, 12, 96)
	copy(q, id[:])
	binary.BigEndian.PutUint16(q[4:], 1) // QDCOUNT
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" || len(l) > 63 {
			return nil, errors.New("probe: bad role name")
		}
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 16, 0, 1) // root, QTYPE TXT, QCLASS IN
	return q, nil
}

// Role asks addr, on TCP port 53, which role it holds, and judges the answer against wantRole ("dns" or "free") and wantAddr, the
// advertised address of that role. The address is compared as an address and not as text, so the spelling of an IPv6 address does not make
// a mismatch.
func (p *Prober) Role(ctx context.Context, addr netip.Addr, zoneName, wantRole string, wantAddr netip.Addr) Verdict {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	name := RoleName(zoneName)
	q, err := RoleQuery(name)
	if err != nil {
		return NoResult
	}
	conn, err := p.dial(ctx, addr, p.cfg.DNSPort)
	if err != nil {
		return NoResult
	}
	defer conn.Close()
	_ = conn.SetDeadline(p.cfg.Now().Add(p.cfg.Timeout))
	if _, err := conn.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)); err != nil {
		return NoResult
	}
	var lenb [2]byte
	if _, err := io.ReadFull(conn, lenb[:]); err != nil {
		return NoResult
	}
	n := int(lenb[0])<<8 | int(lenb[1])
	if n < 12 || n > maxBody {
		return NoResult
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return NoResult
	}
	return CheckRole(q, resp, name, wantRole, wantAddr)
}

// CheckRole is the judgment of one answer, for the query Role sent: NOERROR, not truncated, the query id, the question echoed byte for byte
// and exactly one answer, a TXT of that name holding one string of the form `<role> <address>`. That string equal to the role and address
// asked is a match; a well formed one that differs is a mismatch; everything else is no result.
func CheckRole(query, resp []byte, name, wantRole string, wantAddr netip.Addr) Verdict {
	if len(resp) < 12 || len(query) < 12 {
		return NoResult
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	// QR must be set, TC must not (a truncated answer is a limit, not a verdict), and the rcode must be NOERROR.
	if flags&0x8000 == 0 || flags&0x0200 != 0 || flags&0x000f != 0 {
		return NoResult
	}
	if resp[0] != query[0] || resp[1] != query[1] {
		return NoResult
	}
	ql := len(query) - 12
	if len(resp) < 12+ql || string(resp[12:12+ql]) != string(query[12:]) || binary.BigEndian.Uint16(resp[4:]) != 1 {
		return NoResult
	}
	if binary.BigEndian.Uint16(resp[6:]) != 1 {
		return NoResult
	}
	owner, off, err := readName(resp, 12+ql)
	if err != nil || !strings.EqualFold(owner, fqdn(name)) {
		return NoResult
	}
	if len(resp) < off+10 || binary.BigEndian.Uint16(resp[off:]) != 16 || binary.BigEndian.Uint16(resp[off+2:]) != 1 {
		return NoResult
	}
	rdlen := int(binary.BigEndian.Uint16(resp[off+8:]))
	off += 10
	if rdlen < 2 || len(resp) < off+rdlen {
		return NoResult
	}
	rd := resp[off : off+rdlen]
	// One character-string and nothing after it.
	if int(rd[0])+1 != len(rd) {
		return NoResult
	}
	role, text, ok := strings.Cut(string(rd[1:]), " ")
	if !ok || (role != "dns" && role != "free") {
		return NoResult
	}
	got, err := netip.ParseAddr(text)
	if err != nil {
		return NoResult
	}
	if role == wantRole && got.Unmap() == wantAddr.Unmap() {
		return Match
	}
	return Mismatch
}
