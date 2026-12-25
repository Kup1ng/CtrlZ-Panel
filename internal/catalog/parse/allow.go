package parse

import (
	"strings"

	"golang.org/x/net/publicsuffix"
)

// An @@ rule that names no single name (6.2): a `*` inside it, or no bar, which matches any part of a host's end. Upstream lists
// carry a few, and each lets through names that a suffix or an exact exception cannot say. All of the ones read here are anchored
// at the end of the name, so what they match can be told exactly: an entry that is one name is asked, and an entry that stands for
// a name and all under it goes whole where the rule can reach under it, as for a named exception below a suffix entry.

// anchor says where a pattern must begin in a name.
type anchor uint8

const (
	anchorAny   anchor = iota // no bar: anywhere in the name
	anchorLabel               // ||: at the start of a label
	anchorStart               // |: at the start of the name
)

// maxPatterns bounds the patterns of one list, because each of them is asked of every blocking rule. The DNS filter of AdGuard has
// about a dozen; one past the bound is unread.
const maxPatterns = 200

type pattern struct {
	anchor anchor
	// parts are the literal pieces between the stars, in order; a star stands for any run of bytes, dots among them.
	parts []string
}

// newPattern reads the text of an allow rule between its bars and its end anchor. ok is false for one that holds a byte no name
// holds (a regular expression, a path, a port, a non-ASCII letter) and for one whose end names no domain of its own.
func newPattern(a anchor, text string) (*pattern, bool) {
	text = strings.ToLower(text)
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '*') {
			return nil, false
		}
	}
	parts := strings.Split(text, "*")
	if !specific(parts[len(parts)-1]) {
		return nil, false
	}
	return &pattern{anchor: a, parts: parts}, true
}

// specific says the whole labels of a pattern's end name more than a public suffix. A suffix entry whose name ends with that end
// goes whole (takes), so without this one rule such as `@@||ads*.com^` or `@@||ads*.co.uk^` would take every entry under the
// suffix out of the list, counted only as removed by an allow rule. The text before the end's first dot is left aside because it
// may be a piece of a label: the end "s.com" of `@@||ad*s.com^` fixes no more than "com". Private suffixes count too, for the
// names under one belong to different owners. An allow rule that names a whole suffix outright (`@@||co.uk^`) is no pattern and
// is applied as it says.
func specific(end string) bool {
	_, whole, ok := strings.Cut(end, ".")
	if !ok {
		return false
	}
	whole = strings.TrimLeft(whole, ".")
	suffix, _ := publicsuffix.PublicSuffix(whole)
	return suffix != whole
}

// String is the text of the rule without its end anchor, for the key a $badfilter rule finds it by.
func (p *pattern) String() string {
	return []string{"", "||", "|"}[p.anchor] + strings.Join(p.parts, "*")
}

// begins reports whether first stands in name[:end] where the anchor allows.
func (p *pattern) begins(name string, end int, first string) bool {
	switch p.anchor {
	case anchorStart:
		return strings.HasPrefix(name[:end], first)
	case anchorLabel:
		for at := 0; at+len(first) <= end; {
			if strings.HasPrefix(name[at:], first) {
				return true
			}
			dot := strings.IndexByte(name[at:], '.')
			if dot < 0 {
				break
			}
			at += dot + 1
		}
		return false
	}
	return strings.Contains(name[:end], first)
}

// matches reports whether the rule lets this one name through. The last part ends the name; the parts before it are taken from the
// right, each as far right as it goes, which leaves the most room for those before it, so no other choice can match where this
// one does not.
func (p *pattern) matches(name string) bool {
	last := len(p.parts) - 1
	if !strings.HasSuffix(name, p.parts[last]) {
		return false
	}
	end := len(name) - len(p.parts[last])
	if last == 0 {
		switch p.anchor {
		case anchorStart:
			return end == 0
		case anchorLabel:
			return end == 0 || name[end-1] == '.'
		}
		return true
	}
	for i := last - 1; i > 0; i-- {
		at := strings.LastIndex(name[:end], p.parts[i])
		if at < 0 {
			return false
		}
		end = at
	}
	return p.begins(name, end, p.parts[0])
}

// takes reports whether the rule takes an entry out. An exact entry is one name and goes when the rule matches it. A suffix entry
// stands for a name and everything under it, and goes in two cases: the rule matches the name itself, or the rule's end lies at or
// under it (the end is the name, or ends with a dot and the name; `@@||cdn*static.example.com^` has no dot at the front of its
// end), where the rule may let through a part of what the entry blocks, which the list cannot say
// ("all of it but that"), so the entry goes whole, as a suffix entry above a named exception does.
//
// An entry that lies below the end's domain and is not matched stays. Taking every entry under the end would let one rule such as
// `@@||ssl-a*.google.com^` unblock every listed host of google.com, none of which it names (R1FIX-C2-1). The price is that a name
// under a kept entry which the rule's first parts happen to match (ssl-a.x.ads.google.com under the entry ads.google.com) stays
// blocked although upstream lets it through: such names are contrived, and blocking them is the smaller error.
func (p *pattern) takes(name string, exact bool) bool {
	if p.matches(name) {
		return true
	}
	end := p.parts[len(p.parts)-1]
	return !exact && (end == name || strings.HasSuffix(end, "."+name))
}

// takenByPattern reports whether a pattern of the list takes the rule out. As with a named exception, a rule marked important is
// overridden only by an important one.
func takenByPattern(patterns []*adRule, r *adRule, name string) bool {
	for _, p := range patterns {
		if r.important && !p.important {
			continue
		}
		if p.pat.takes(name, r.exact) {
			return true
		}
	}
	return false
}
