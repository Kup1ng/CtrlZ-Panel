package hubprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// The TXT question of the ACME relay (p6-ops 5.3 step 4): after a node says it holds a challenge, the hub asks that node over DoT for the TXT set of
// the challenge's name and counts the node only when the value is in the answer, because the agent acks as soon as the challenge is queued for
// its dns process, also while that process is down (p6-ops 0, finding 1). The names are zone names, so the node answers them without identity
// (SC 5.2 step 3). Like the SOA part this reads one question and the answers by hand.

// maxTXTAnswers bounds the records a TXT answer is read for: two challenges of one zone name make two, and a node that lists more is hostile or broken.
const maxTXTAnswers = 32

// TXTQuery builds the query `<name> TXT`.
func TXTQuery(name string) ([]byte, error) { return query(fqdn(name), 16) }

// TXT asks the node at addr, over DoT with the certificate of zoneName, for the TXT records of name, and returns the text of each record (the
// character strings of one record joined, as RFC 8555 8.4 reads them). It fails when the node answers anything but an authoritative NOERROR to
// that question, so a wrong answer never reads as "the value is not there yet" in a way that hides a fault, and a missing name is an error the
// caller asks again about.
func (p *Prober) TXT(ctx context.Context, addr netip.Addr, zoneName, name string) ([]string, error) {
	q, err := TXTQuery(name)
	if err != nil {
		return nil, err
	}
	resp, err := p.exchange(ctx, addr, fqdn(zoneName), q)
	if err != nil {
		return nil, err
	}
	return CheckTXT(q, resp, name)
}

// CheckTXT judges the answer to a TXTQuery: NOERROR, AA=1, the query id, the question echoed byte for byte, then the TXT records whose owner is name.
// A record of another type or owner in the answer is skipped, not trusted.
func CheckTXT(query, resp []byte, name string) ([]string, error) {
	if len(resp) < 12 || len(query) < 12 {
		return nil, errors.New("probe: short answer")
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	if flags&0x8000 == 0 || flags&0x0400 == 0 || flags&0x000f != 0 {
		return nil, errors.New("probe: not an authoritative NOERROR")
	}
	if resp[0] != query[0] || resp[1] != query[1] {
		return nil, errors.New("probe: wrong ID")
	}
	ql := len(query) - 12
	if len(resp) < 12+ql || string(resp[12:12+ql]) != string(query[12:]) || binary.BigEndian.Uint16(resp[4:]) != 1 {
		return nil, errors.New("probe: question not echoed")
	}
	an := int(binary.BigEndian.Uint16(resp[6:]))
	if an > maxTXTAnswers {
		return nil, errors.New("probe: too many answers")
	}
	want := fqdn(name)
	off := 12 + ql
	var out []string
	for i := 0; i < an; i++ {
		owner, next, err := readName(resp, off)
		if err != nil {
			return nil, err
		}
		off = next
		if len(resp) < off+10 {
			return nil, errors.New("probe: short record")
		}
		typ, class := binary.BigEndian.Uint16(resp[off:]), binary.BigEndian.Uint16(resp[off+2:])
		rdlen := int(binary.BigEndian.Uint16(resp[off+8:]))
		off += 10
		if len(resp) < off+rdlen {
			return nil, errors.New("probe: record runs past the message")
		}
		rdata := resp[off : off+rdlen]
		off += rdlen
		if typ != 16 || class != 1 || !strings.EqualFold(owner, want) {
			continue
		}
		var sb strings.Builder
		for j := 0; j < len(rdata); {
			l := int(rdata[j])
			if j+1+l > len(rdata) {
				return nil, errors.New("probe: a TXT string runs past its record")
			}
			sb.Write(rdata[j+1 : j+1+l])
			j += 1 + l
		}
		out = append(out, sb.String())
	}
	return out, nil
}
