package parse

import (
	"errors"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

// The adblock-dns format of 6.2. A DNS filter list is written in a rule language of which a resolver can say only a small
// part exactly, so this parser keeps that part and drops the rest, counted. The rule it holds to is the last sentence of the
// spec: a list that cannot be said exactly blocks less, never more.
//
//	||name^         suffix: the name and everything under it
//	|name^          exact: the name alone
//	@@||name^       an exception: removes the matching entries of this list
//	@@||a*.name^    an exception with a `*`, or with no bar: see allow.go
//	rule$badfilter  switches the rule it names off
//
// Modifiers other than important, badfilter, all, third-party and document drop a blocking rule. An exception is applied
// even when its modifiers are not understood, because ignoring it would block more than the list does.

type adRule struct {
	wire      string   // canonical wire form of the name, empty for a pattern
	pat       *pattern // set for an exception that names no single name
	exact     bool
	exception bool
	important bool
	badfilter bool
	mods      string // the sorted modifiers without badfilter, so a badfilter rule finds the rule it names
}

type adblock struct {
	rules    []adRule
	patterns int
}

func (p *listParser) adblockLine(b []byte) {
	st := p.st
	line := string(b)
	exception := strings.HasPrefix(line, "@@")
	body := strings.TrimPrefix(line, "@@")
	if exception {
		st.Exceptions++
	}
	// A blocking rule that cannot be said exactly is dropped, which blocks less. An exception that cannot be read must not be
	// dropped silently, because the entries it would remove stay blocked and the list would block more than upstream says; it is
	// counted instead, and too many of them fail the source (resolve).
	unreadable := func(why Why) {
		if exception {
			st.UnreadExceptions++
		} else {
			st.drop(DropRule)
		}
		p.skip(why, exception)
	}
	// dropped is a rule that is left out whether it blocks or allows.
	dropped := func(why Why) {
		st.drop(DropRule)
		p.skip(why, false)
	}
	var exact bool
	where := anchorAny
	switch {
	case strings.HasPrefix(body, "||"):
		body, where = body[2:], anchorLabel
	case strings.HasPrefix(body, "|"):
		body, where, exact = body[1:], anchorStart, true
	case exception && !strings.HasPrefix(body, "/"):
		// An allow rule with no bar matches any part of a name. It is read where it is anchored at the end (below); a regular
		// expression is not read at all.
	default:
		unreadable(WhyNoBar)
		return
	}
	var modText string
	if i := strings.LastIndexByte(body, '$'); i >= 0 {
		modText, body = body[i+1:], body[:i]
	}
	if exception {
		// The spellings of an allow rule that a resolver can still say: a trailing end anchor ("name^|", "name|") and a leading
		// wildcard label ("*.name^"), each read as a suffix exception on the name, which removes at least what upstream removes;
		// and, as a pattern, a `*` inside the name or no bar. A rule with neither a separator nor an end anchor ("@@||name") is
		// a prefix match upstream: it also covers name.tr and name-cdn.net, which a suffix exception does not remove, so the
		// blocking rules that only the wider match removes would stay and the list would block more than upstream says (S1-r2-3).
		// It is unreadable.
		anchored := strings.HasSuffix(body, "|")
		body = strings.TrimSuffix(body, "|")
		if !strings.HasSuffix(body, "^") {
			if !anchored {
				why := WhyNoCaret
				if where == anchorAny {
					why = WhyNoBar
				}
				unreadable(why)
				return
			}
			body += "^"
		}
		if rest := strings.TrimPrefix(body, "*."); rest != body && where != anchorAny && !strings.Contains(rest, "*") {
			body, exact = rest, false
		}
	}
	if !strings.HasSuffix(body, "^") {
		dropped(WhyNoCaret)
		return
	}
	name := body[:len(body)-1]
	if exception && neverBlocked(name) {
		// An IP literal or a name with a numeric last label can never be an entry of this list (canonical refuses it on the
		// blocking side too), so an allow rule for it removes nothing and failing the source for it would only hold the list
		// (S1-r2-2).
		dropped(WhyNeverBlocked)
		return
	}
	if exception && (where == anchorAny || strings.Contains(name, "*")) {
		pat, ok := newPattern(where, name)
		if !ok || p.ad.patterns >= maxPatterns {
			why := WhyRuleByte
			switch {
			case strings.ContainsRune(name, '*'):
				why = WhyWildcard
			case where == anchorAny:
				why = WhyNoBar
			}
			unreadable(why)
			return
		}
		p.ad.patterns++
		mods, _, important, badfilter := parseMods(modText)
		p.ad.rules = append(p.ad.rules, adRule{pat: pat, exception: true, important: important, badfilter: badfilter, mods: mods})
		return
	}
	if name == "" || strings.ContainsAny(name, "/*^|$:?=&%\\") {
		why := WhyRuleByte
		if strings.ContainsRune(name, '*') {
			why = WhyWildcard
		}
		unreadable(why)
		return
	}
	mods, supported, important, badfilter := parseMods(modText)
	if !supported && !exception {
		dropped(WhyModifier)
		return
	}
	// An exception only removes, so a single label is fine for it: "@@||org^" lets all of .org through, as upstream says.
	n, short, ok := canonical([]byte(name), p.spec.AnySuffixOK || exception)
	if !ok {
		if exception {
			st.UnreadExceptions++
		} else {
			st.Bad++
		}
		p.skipName([]byte(name), exception)
		return
	}
	if short {
		st.drop(DropShort)
		p.skip(WhyShort, false)
		return
	}
	if !exception && !badfilter {
		st.Names++
	}
	p.ad.rules = append(p.ad.rules, adRule{
		wire: string(n.Wire()), exact: exact, exception: exception,
		important: important, badfilter: badfilter, mods: mods,
	})
}

// neverBlocked says whether a name is one that canonical refuses for being an address: an IP literal or a name whose last
// label is a number. No entry of a list is ever such a name.
func neverBlocked(name string) bool {
	_, err := names.ParseUser(name)
	return errors.Is(err, names.ErrIPLiteral) || errors.Is(err, names.ErrNumeric)
}

// parseMods reads the modifier list after "$". supported is false when one is outside the five of 6.2.
func parseMods(text string) (key string, supported, important, badfilter bool) {
	if text == "" {
		return "", true, false, false
	}
	supported = true
	var keep []string
	for _, m := range strings.Split(text, ",") {
		switch m = strings.TrimSpace(m); m {
		case "important":
			important = true
			keep = append(keep, m)
		case "badfilter":
			badfilter = true
		case "all", "third-party", "document":
			keep = append(keep, m)
		default:
			supported = false
			keep = append(keep, m)
		}
	}
	sort.Strings(keep)
	return strings.Join(keep, ","), supported, important, badfilter
}

func ruleKey(r *adRule) string {
	var b strings.Builder
	if r.exception {
		b.WriteByte('e')
	} else {
		b.WriteByte('b')
	}
	if r.exact {
		b.WriteByte('x')
	} else {
		b.WriteByte('s')
	}
	b.WriteByte(':')
	if r.pat != nil {
		// A wire form holds no `*` and no bar, so a pattern's text cannot be taken for a name.
		b.WriteString("*" + r.pat.String())
	}
	b.WriteString(r.wire)
	b.WriteByte('$')
	b.WriteString(r.mods)
	return b.String()
}

// forEachSuffix calls f with the name and each parent of it, the root excluded, longest first. The strings are slices of
// the wire form.
func forEachSuffix(wire string, f func(s string) bool) {
	for i := 0; i < len(wire) && wire[i] != 0; i += 1 + int(wire[i]) {
		if f(wire[i:]) {
			return
		}
	}
}

// excSet holds the exceptions that one kind of blocking rule is judged against: the names of @@||E^ and of @@|E^. Its size
// is the number of exceptions, never more.
type excSet struct {
	suffix map[string]struct{} // @@||E^
	exact  map[string]struct{} // @@|E^
}

func newExcSet() *excSet {
	return &excSet{suffix: map[string]struct{}{}, exact: map[string]struct{}{}}
}

func (e *excSet) add(r *adRule) {
	if r.exact {
		e.exact[r.wire] = struct{}{}
	} else {
		e.suffix[r.wire] = struct{}{}
	}
}

// removes reports whether the exceptions take a blocking rule out because it is the excepted name or under a suffix
// exception. The other half of the rule, a suffix entry above an exception, is aboveIndex's.
func (e *excSet) removes(r *adRule) bool {
	if _, ok := e.exact[r.wire]; ok {
		return true
	}
	hit := false
	forEachSuffix(r.wire, func(s string) bool {
		if _, ok := e.suffix[s]; ok {
			hit = true
		}
		return hit
	})
	return hit
}

// Which kinds of live suffix rule a wire holds, and which of them an exception above it has taken out.
const (
	kindPlain     uint8 = 1 << iota // a suffix rule without important: every exception applies to it
	kindImportant                   // a suffix rule marked important: only an important exception applies to it
)

// aboveIndex finds the suffix entries that lie above an exception. Such an entry would block the excepted name, and the list
// cannot say "all of it but that", so the entry goes whole and the panel blocks less (6.2). It is built from the live rules
// and walks the parents of each exception, so its size is at most the number of live rules; the earlier index that held every
// parent of every exception grew with the depth of the names, about 100 times the input on a hostile list (S1-r1-1, S1-r1-7).
// The returned map holds, for each wire of a live suffix rule, the kinds that are taken out.
func aboveIndex(live []*adRule, exceptions []*adRule) map[string]uint8 {
	kinds := make(map[string]uint8, len(live))
	for _, r := range live {
		if r.exact {
			continue
		}
		if r.important {
			kinds[r.wire] |= kindImportant
		} else {
			kinds[r.wire] |= kindPlain
		}
	}
	hit := map[string]uint8{}
	for _, e := range exceptions {
		mask := kindPlain
		if e.important {
			mask |= kindImportant
		}
		first := true
		forEachSuffix(e.wire, func(s string) bool {
			if first {
				first = false // the exception's own name is not above itself
				return false
			}
			if k := kinds[s] & mask; k != 0 {
				hit[s] |= k
			}
			return false
		})
	}
	return hit
}

// resolve applies the badfilter and @@ rules and emits what is left.
func (a *adblock) resolve(st *Stats, emit EmitFunc) error {
	// An exception that could not be read leaves blocked what the list lets through, so a list with more than a few of them
	// fails and nothing is emitted from it (S1-r1-9).
	if st.ExceptionsFail() {
		return fail(CodeException, 0, "%d of %d @@ rules cannot be read exactly", st.UnreadExceptions, st.Exceptions)
	}
	bad := map[string]struct{}{}
	for i := range a.rules {
		if r := &a.rules[i]; r.badfilter {
			bad[ruleKey(r)] = struct{}{}
		}
	}
	all, imp := newExcSet(), newExcSet()
	live := make([]*adRule, 0, len(a.rules))
	var exceptions, patterns []*adRule
	for i := range a.rules {
		r := &a.rules[i]
		if r.badfilter {
			continue
		}
		if _, off := bad[ruleKey(r)]; off {
			st.drop(DropBadfilter)
			continue
		}
		if r.pat != nil {
			patterns = append(patterns, r)
			continue
		}
		if r.exception {
			all.add(r)
			if r.important {
				imp.add(r)
			}
			exceptions = append(exceptions, r)
			continue
		}
		live = append(live, r)
	}
	above := aboveIndex(live, exceptions)
	for _, r := range live {
		set, kind := all, kindPlain
		if r.important {
			// A rule marked important is overridden only by an important exception.
			set, kind = imp, kindImportant
		}
		if set.removes(r) || (!r.exact && above[r.wire]&kind != 0) {
			st.drop(DropException)
			continue
		}
		n, err := names.FromCanonicalWire([]byte(r.wire))
		if err != nil {
			st.Bad++
			continue
		}
		if len(patterns) > 0 && takenByPattern(patterns, r, n.String()) {
			st.drop(DropException)
			st.PatternRemoved++
			continue
		}
		e := Entry{Name: n, Exact: r.exact}
		st.Entries++
		if err := emit(&e); err != nil {
			return err
		}
	}
	return nil
}
