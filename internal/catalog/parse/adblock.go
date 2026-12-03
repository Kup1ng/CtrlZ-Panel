package parse

import (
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
//	rule$badfilter  switches the rule it names off
//
// Modifiers other than important, badfilter, all, third-party and document drop a blocking rule. An exception is applied
// even when its modifiers are not understood, because ignoring it would block more than the list does.

type adRule struct {
	wire      string // canonical wire form of the name
	exact     bool
	exception bool
	important bool
	badfilter bool
	mods      string // the sorted modifiers without badfilter, so a badfilter rule finds the rule it names
}

type adblock struct {
	rules []adRule
}

func (p *listParser) adblockLine(b []byte) {
	st := p.st
	line := string(b)
	exception := strings.HasPrefix(line, "@@")
	body := strings.TrimPrefix(line, "@@")
	var exact bool
	switch {
	case strings.HasPrefix(body, "||"):
		body = body[2:]
	case strings.HasPrefix(body, "|"):
		exact = true
		body = body[1:]
	default:
		st.drop(DropRule)
		return
	}
	var modText string
	if i := strings.LastIndexByte(body, '$'); i >= 0 {
		modText, body = body[i+1:], body[:i]
	}
	if !strings.HasSuffix(body, "^") {
		st.drop(DropRule)
		return
	}
	name := body[:len(body)-1]
	if name == "" || strings.ContainsAny(name, "/*^|$:?=&%\\") {
		st.drop(DropRule)
		return
	}
	mods, supported, important, badfilter := parseMods(modText)
	if !supported && !exception {
		st.drop(DropRule)
		return
	}
	n, short, ok := canonical([]byte(name), p.spec.AnySuffixOK)
	if !ok {
		st.Bad++
		return
	}
	if short {
		st.drop(DropShort)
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

// excSet holds the exceptions that one kind of blocking rule is judged against.
type excSet struct {
	suffix map[string]struct{} // @@||E^
	exact  map[string]struct{} // @@|E^
	above  map[string]struct{} // every parent of any E: a suffix entry there would block E
}

func newExcSet() *excSet {
	return &excSet{suffix: map[string]struct{}{}, exact: map[string]struct{}{}, above: map[string]struct{}{}}
}

func (e *excSet) add(r *adRule) {
	if r.exact {
		e.exact[r.wire] = struct{}{}
	} else {
		e.suffix[r.wire] = struct{}{}
	}
	first := true
	forEachSuffix(r.wire, func(s string) bool {
		if !first {
			e.above[s] = struct{}{}
		}
		first = false
		return false
	})
}

// removes reports whether the exceptions take a blocking rule out. A rule is out when it is the excepted name or under a
// suffix exception, and a suffix entry is out when it is above an exception: it would block the excepted name, and the list
// cannot say "all of it but that", so the entry goes whole and the panel blocks less.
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
	if hit {
		return true
	}
	if !r.exact {
		if _, ok := e.above[r.wire]; ok {
			return true
		}
	}
	return false
}

// resolve applies the badfilter and @@ rules and emits what is left.
func (a *adblock) resolve(st *Stats, emit EmitFunc) error {
	bad := map[string]struct{}{}
	for i := range a.rules {
		if r := &a.rules[i]; r.badfilter {
			bad[ruleKey(r)] = struct{}{}
		}
	}
	all, imp := newExcSet(), newExcSet()
	live := make([]*adRule, 0, len(a.rules))
	for i := range a.rules {
		r := &a.rules[i]
		if r.badfilter {
			continue
		}
		if _, off := bad[ruleKey(r)]; off {
			st.drop(DropBadfilter)
			continue
		}
		if r.exception {
			all.add(r)
			if r.important {
				imp.add(r)
			}
			continue
		}
		live = append(live, r)
	}
	for _, r := range live {
		set := all
		if r.important {
			// A rule marked important is overridden only by an important exception.
			set = imp
		}
		if set.removes(r) {
			st.drop(DropException)
			continue
		}
		n, err := names.FromCanonicalWire([]byte(r.wire))
		if err != nil {
			st.Bad++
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
