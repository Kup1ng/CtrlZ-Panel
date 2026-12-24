package parse

import (
	"bytes"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// listParser holds the state of one Parse call. The adblock format needs the whole list before it can say what it blocks
// (an @@ rule removes entries that came earlier), so it keeps its rules until finish.
type listParser struct {
	spec Spec
	st   *Stats
	emit EmitFunc
	ad   *adblock
	// lineNo and raw are the line being read, kept for Spec.Note.
	lineNo int64
	raw    []byte
}

// skip tells Spec.Note why the line being read, or a part of it, did not become a rule.
func (p *listParser) skip(why Why, unread bool) {
	if p.spec.Note != nil {
		p.spec.Note(Note{Line: p.lineNo, Why: why, Unread: unread, Text: p.raw})
	}
}

// skipName is skip for text that canonical refused.
func (p *listParser) skipName(b []byte, unread bool) {
	if p.spec.Note != nil {
		p.skip(whyNotName(b), unread)
	}
}

func (p *listParser) collected() int64 {
	if p.ad != nil {
		return int64(len(p.ad.rules))
	}
	return p.st.Entries
}

func (p *listParser) line(b []byte, lineNo int64) error {
	p.lineNo, p.raw = lineNo, b
	switch p.spec.Format {
	case source.FormatDomains:
		return p.domainsLine(b)
	case source.FormatHosts:
		return p.hostsLine(b)
	default:
		if p.ad == nil {
			p.ad = &adblock{}
		}
		p.adblockLine(b)
		return nil
	}
}

func (p *listParser) finish() error {
	if p.ad == nil {
		// A list whose only adblock line was an over-long exception has no rules, but its exception still counts (S1-r2-1).
		p.ad = &adblock{}
		if p.spec.Format != source.FormatAdblockDNS {
			return nil
		}
	}
	return p.ad.resolve(p.st, p.emit)
}

// stripComment cuts a trailing " # comment". A # inside a token is not one: only a # that follows white space starts it.
func stripComment(b []byte) []byte {
	for i := 1; i < len(b); i++ {
		if b[i] == '#' && (b[i-1] == ' ' || b[i-1] == '\t') {
			return bytes.TrimSpace(b[:i-1])
		}
	}
	return b
}

// domainsLine: one name a line. The source's match says whether the name is a suffix or exact. A line that is a bare IP address
// is left out as the hosts format leaves its address names out: a DNS filter judges the name asked for, so it blocks nothing.
func (p *listParser) domainsLine(b []byte) error {
	b = stripComment(b)
	// The trailing dot is the one names.ParseUser would strip, so both see the same lines as addresses. Its bracket form is not
	// taken: "[abc]" is damage and not an address.
	if isIP(bytes.TrimSuffix(b, []byte("."))) {
		p.st.drop(DropAddress)
		p.skip(WhyIPAddress, false)
		return nil
	}
	n, short, ok := canonical(b, p.spec.AnySuffixOK)
	if !ok {
		p.st.Bad++
		p.skipName(b, false)
		return nil
	}
	p.st.Names++
	if short {
		p.st.drop(DropShort)
		p.skip(WhyShort, false)
		return nil
	}
	e := Entry{Name: n, Exact: p.spec.Match == source.MatchExact}
	p.st.Entries++
	return p.emit(&e)
}

// isLocalName lists the names a hosts file carries for the machine itself. They are not blocklist entries.
func isLocalName(s string) bool {
	switch s {
	case "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "ip6-localnet",
		"ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts":
		return true
	}
	return false
}

// hostsLine: "0.0.0.0 name [name...]" or "127.0.0.1 ...". Names are exact, because a hosts file matches the host it lists
// and nothing under it.
func (p *listParser) hostsLine(b []byte) error {
	b = stripComment(b)
	f := bytes.Fields(b)
	if len(f) < 2 {
		p.st.Bad++
		p.skip(WhyNoName, false)
		return nil
	}
	if s := string(f[0]); s != "0.0.0.0" && s != "127.0.0.1" {
		p.st.drop(DropRule)
		p.skip(WhyOtherAddress, false)
		return nil
	}
	badLine := false
	for _, tok := range f[1:] {
		low := strings.ToLower(string(tok))
		if isLocalName(low) || isIP([]byte(low)) {
			p.st.drop(DropLocal)
			p.skip(WhyLocal, false)
			continue
		}
		n, short, ok := canonical([]byte(low), p.spec.AnySuffixOK)
		if !ok {
			badLine = true
			p.skipName([]byte(low), false)
			continue
		}
		p.st.Names++
		if short {
			p.st.drop(DropShort)
			p.skip(WhyShort, false)
			continue
		}
		e := Entry{Name: n, Exact: true}
		p.st.Entries++
		if err := p.emit(&e); err != nil {
			return err
		}
	}
	if badLine {
		p.st.Bad++
	}
	return nil
}
