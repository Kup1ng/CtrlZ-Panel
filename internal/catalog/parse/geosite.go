package parse

import (
	"cmp"
	"context"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// The plain export of the geosite project (6.2 geosite-plain), read line by line in exactly its shape:
//
//	lists:
//	  - name: "category-ads"
//	    length: 2
//	    rules:
//	      - "domain:example.com:@cn"
//	      - "regexp:^ad[0-9]+\\.example\\.org$"
//
// The project's exporter writes every name and every rule with Go's %q, so both stand in double quotes, and a rule that holds a
// backslash or a quote carries it escaped. Those two escapes are read in a keyword or regexp rule and no other escape is read
// anywhere. A name or a rule without quotes is read too. A rule is kind:value, the kind one of domain, full, keyword and
// regexp; its attributes follow the value, the first as ":@attr" and the next ones as ",@attr" (" @attr" is read as well),
// without the value an attribute may have upstream.
//
// It is not a YAML parser. Anything that is not this shape fails the source, so a change of the upstream format stops the
// import and a person looks, instead of a list being read wrongly. The project's own builder has already resolved include:
// and the affiliations, so a rule of kind include is not in the shape either.

// GeoKind is the kind of a rule of the export.
type GeoKind string

const (
	GeoDomain  GeoKind = "domain"
	GeoFull    GeoKind = "full"
	GeoKeyword GeoKind = "keyword"
	GeoRegexp  GeoKind = "regexp"
)

// GeoRule is one rule of one list. For domain and full, Name is the canonical name; keyword and regexp carry their text in
// Raw (printable ASCII, at most 1,024 bytes) and no name, and so does a Bad rule, whose value is no name. Bad is true for a domain or full rule whose value is not a
// canonical name, and Short for one with a single label: the caller counts them against its own list, so an unrelated list
// of the export cannot fail a cut. The pointer is valid during the call only.
type GeoRule struct {
	Kind  GeoKind
	Name  names.Name
	Raw   string
	Attrs []string
	Bad   bool
	Short bool
}

// HasAttr reports whether the rule carries an attribute.
func (r *GeoRule) HasAttr(a string) bool {
	for _, x := range r.Attrs {
		if x == a {
			return true
		}
	}
	return false
}

// GeoFunc receives the rules of the export in file order, with the name of the list they belong to. It is called once with a
// nil rule when a list opens, so a list with no rule is still known.
type GeoFunc func(list string, r *GeoRule) error

var (
	listNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9!_-]*$`)
	attrRE     = regexp.MustCompile(`^@[a-z0-9!_-]+$`)
)

// Geosite reads the whole export, checking its shape, that every list holds exactly `length` rules and that every byte is
// printable ASCII, and calls visit for each rule. Stats.Lines counts rules, Stats.Names those that parsed to a name.
//
// It ends at the first line that is not in the shape. With spec.Note set it reads on instead, tells Note every such line and
// returns the error of the first: a report of one run then shows every form the parser does not know, and not the first alone.
func Geosite(ctx context.Context, r io.Reader, spec Spec, visit GeoFunc) (*Stats, error) {
	st := &Stats{}
	lr := newLines(r, spec.MaxBytes, nil)
	const (
		sStart = iota
		sLists
		sName
		sLength
		sRules
	)
	state := sStart
	var cur string
	// length is the current list's stated rule count, -1 where its line could not be read.
	var length, got int64
	seen := map[string]struct{}{}
	var first error
	misfit := func(why Why, no int64, text []byte, format string, a ...any) error {
		err := fail(CodeShape, no, format, a...)
		if spec.Note == nil {
			return err
		}
		if first == nil {
			first = err
		}
		spec.Note(Note{Line: no, Why: why, Text: text})
		return nil
	}
	endList := func(no int64) error {
		if (state == sRules || state == sLength) && length >= 0 && got != length {
			return misfit(WhyRuleCount, no, nil, "list %q has %d rules, length says %d", cur, got, length)
		}
		return nil
	}
	for n := int64(0); ; n++ {
		if n&1023 == 0 && ctx.Err() != nil {
			return st, fail(CodeTimeout, lr.n, "context ended")
		}
		line, over, err := lr.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			st.Bytes = lr.bytes()
			return st, err
		}
		no := lr.n
		if over || !printable(line) {
			why, what := WhyBadByte, "byte outside printable ASCII"
			if over {
				why, what = WhyOverLong, "line longer than "+strconv.Itoa(source.MaxLine)+" bytes"
			}
			if err := misfit(why, no, line, "%s", what); err != nil {
				return st, err
			}
			// Read on: where rules stand it is taken for one of them.
			if state == sRules {
				got++
			}
			continue
		}
		s := string(line)
		if state == sStart {
			if strings.HasPrefix(s, "#") {
				continue
			}
			state = sLists
			if s == "lists:" {
				continue
			}
			if err := misfit(WhyExportStart, no, line, "the export starts with lists:"); err != nil {
				return st, err
			}
			// The line is judged again as one of the export's own.
		}
		switch {
		case strings.HasPrefix(s, "  - name: "):
			if state == sName {
				if err := misfit(WhyListPlace, no, line, "a list begins out of place"); err != nil {
					return st, err
				}
			} else if err := endList(no); err != nil {
				return st, err
			}
			name, escaped, ok := unquote(strings.TrimPrefix(s, "  - name: "))
			switch _, dup := seen[name]; {
			case !ok || escaped || !listNameRE.MatchString(name):
				if err := misfit(WhyListName, no, line, "bad list name"); err != nil {
					return st, err
				}
			case dup:
				if err := misfit(WhyListTwice, no, line, "list %q appears twice", name); err != nil {
					return st, err
				}
			}
			seen[name] = struct{}{}
			cur, length, got, state = name, 0, 0, sName
			st.Lists++
			if err := visit(name, nil); err != nil {
				return st, err
			}
		case state == sName && strings.HasPrefix(s, "    length: "):
			v := strings.TrimPrefix(s, "    length: ")
			l, err := strconv.ParseInt(v, 10, 64)
			if err != nil || l < 0 || l > 1<<31 || len(v) > 10 {
				if err := misfit(WhyListLength, no, line, "bad length"); err != nil {
					return st, err
				}
				l = -1
			}
			length, state = l, sLength
		case state == sLength && (s == "    rules:" || s == "    rules: []"):
			state = sRules
		case state == sRules && strings.HasPrefix(s, "      - "):
			got++
			st.Lines++
			if spec.MaxEntries > 0 && st.Lines > spec.MaxEntries {
				return st, fail(CodeTooLarge, no, "more than %d rules", spec.MaxEntries)
			}
			rule, why, err := exportRule(strings.TrimPrefix(s, "      - "))
			if err != nil {
				if err := misfit(why, no, line, "%v", err); err != nil {
					return st, err
				}
				continue
			}
			if rule.Kind == GeoDomain || rule.Kind == GeoFull {
				if rule.Bad {
					st.Bad++
				} else {
					st.Names++
				}
			}
			if err := visit(cur, &rule); err != nil {
				return st, err
			}
		default:
			if err := misfit(WhyNotShape, no, line, "line is not in the shape of the export"); err != nil {
				return st, err
			}
			// Read on as if the line were the one its beginning says, so that one misfit does not make misfits of all after it.
			switch {
			case state == sName && strings.HasPrefix(s, "    length"):
				length, state = -1, sLength
			case state == sName && strings.HasPrefix(s, "    rules"):
				length, state = -1, sRules
			case state == sLength && strings.HasPrefix(s, "    rules"):
				state = sRules
			case state == sRules && strings.HasPrefix(s, "      "):
				got++
			}
		}
	}
	st.Bytes = lr.bytes()
	if state == sStart {
		return st, fail(CodeShape, 0, "empty export")
	}
	if state == sLists {
		return st, cmp.Or(first, fail(CodeShape, 0, "the export has no list"))
	}
	if err := endList(lr.n); err != nil {
		return st, err
	}
	if state != sRules && state != sLength {
		if err := misfit(WhyNotShape, lr.n, nil, "the export ends inside a list header"); err != nil {
			return st, err
		}
	}
	return st, first
}

func printable(line []byte) bool {
	for _, c := range line {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// unquote takes the double quotes the export puts around a name or a rule off s; a text that begins with none is returned as it
// is. ok is false for a quote that is not closed at the end, a quote inside, and any escape but `\\` and `\"`, the two that %q
// writes for printable ASCII; escaped says one of them was read.
func unquote(s string) (text string, escaped, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		return s, false, true
	}
	if len(s) < 2 || s[len(s)-1] != '"' {
		return "", false, false
	}
	var b strings.Builder
	in := s[1 : len(s)-1]
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch c {
		case '"':
			return "", false, false
		case '\\':
			if i+1 == len(in) || (in[i+1] != '\\' && in[i+1] != '"') {
				return "", false, false
			}
			i++
			c, escaped = in[i], true
		}
		b.WriteByte(c)
	}
	return b.String(), escaped, true
}

// exportRule reads the text of one rule line, with the quotes of the export or without. A name holds no byte that needs an
// escape, so an escape in a domain: or full: rule is not the shape of the export.
func exportRule(s string) (GeoRule, Why, error) {
	text, escaped, ok := unquote(s)
	if !ok {
		return GeoRule{}, WhyRuleQuote, errShape("bad quoting")
	}
	r, why, err := geoRule(text)
	if err == nil && escaped && r.Kind != GeoKeyword && r.Kind != GeoRegexp {
		return GeoRule{}, WhyRuleQuote, errShape("an escape in a name")
	}
	return r, why, err
}

// geoRule parses "kind:value" with the optional attributes after it, each as ":@attr" or ",@attr" or " @attr". Why says which
// part of a rule that is not in the shape was wrong.
func geoRule(s string) (GeoRule, Why, error) {
	kind, rest, ok := strings.Cut(s, ":")
	if !ok {
		return GeoRule{}, WhyRuleKind, errShape("rule without a kind")
	}
	var r GeoRule
	switch GeoKind(kind) {
	case GeoDomain, GeoFull, GeoKeyword, GeoRegexp:
		r.Kind = GeoKind(kind)
	default:
		return GeoRule{}, WhyRuleKind, errShape("unknown rule kind")
	}
	value := rest
	if i := indexAttr(rest); i >= 0 {
		value = rest[:i]
		for _, tok := range strings.FieldsFunc(rest[i:], func(c rune) bool { return c == ':' || c == ',' || c == ' ' }) {
			if !attrRE.MatchString(tok) {
				return GeoRule{}, WhyRuleAttr, errShape("bad attribute")
			}
			r.Attrs = append(r.Attrs, tok[1:])
		}
	}
	if value == "" {
		return GeoRule{}, WhyRuleValue, errShape("rule without a value")
	}
	switch r.Kind {
	case GeoKeyword, GeoRegexp:
		r.Raw = value
	default:
		n, err := names.ParseUser(value)
		switch {
		case err != nil:
			r.Bad, r.Raw = true, value
		case n.Labels() < 2:
			r.Name, r.Short = n, true
		default:
			r.Name = n
		}
	}
	return r, "", nil
}

type errShape string

func (e errShape) Error() string { return string(e) }

// indexAttr finds where the attributes begin: the first ":@", ",@" or " @".
func indexAttr(s string) int {
	for i := 0; i+1 < len(s); i++ {
		if s[i+1] == '@' && (s[i] == ':' || s[i] == ',' || s[i] == ' ') {
			return i
		}
	}
	return -1
}

// Cut reads the export and emits the entries of one list, as the source `geosite/<list>` of 5.2 and the services importer of
// 8.2 item 2 read it: domain: is a suffix entry and full: an exact one; a rule with the attribute ads is dropped, and so is
// keyword: and regexp: (counted by kind, so a person can read what was left out). The whole export is still checked, so a
// list cannot be cut from a file whose other lists are damaged. Stats.Lines and Stats.Bad count the rules of the cut list
// only, which is what the accept rules of 6.3 judge.
//
// Two specs, because two sources are in play (S1-r1-5): export is the Spec of the export itself (SpecFor of `geosite`), which
// bounds the bytes and rules of the whole file as it streams, and cutSpec is the Spec of the list's own source (SpecFor of
// `geosite/<list>`), which says whether a single label is allowed (AnySuffixOK) and how many entries the list may hold. Passing
// the cut's Spec for both would fail every cut once the export is larger than one list, and passing the export's for both
// would lose the cut's own flags.
func Cut(ctx context.Context, r io.Reader, export, cutSpec Spec, list string, emit EmitFunc) (*Stats, error) {
	cut := &Stats{}
	found := false
	whole, err := Geosite(ctx, r, export, func(l string, rule *GeoRule) error {
		if l != list {
			return nil
		}
		found = true
		if rule == nil {
			return nil
		}
		cut.Lines++
		// A rule of the export has no line of its own here (Note.Line is 0): the text is the rule as the export says it.
		if cutSpec.Note != nil && rule.Bad {
			cutSpec.Note(Note{Why: whyNotName([]byte(rule.Raw)), Text: []byte("      - " + string(rule.Kind) + ":" + rule.Raw)})
		}
		switch {
		case rule.Kind == GeoKeyword:
			cut.drop(DropKeyword)
			return nil
		case rule.Kind == GeoRegexp:
			cut.drop(DropRegexp)
			return nil
		case rule.Bad:
			cut.Bad++
			return nil
		}
		cut.Names++
		switch {
		case rule.HasAttr("ads"):
			cut.drop(DropAds)
			return nil
		case rule.Short && !cutSpec.AnySuffixOK:
			cut.drop(DropShort)
			return nil
		}
		e := Entry{Name: rule.Name, Exact: rule.Kind == GeoFull}
		cut.Entries++
		if cutSpec.MaxEntries > 0 && cut.Entries > cutSpec.MaxEntries {
			return fail(CodeTooLarge, 0, "list %q holds more than %d entries", list, cutSpec.MaxEntries)
		}
		return emit(&e)
	})
	cut.Bytes, cut.Lists = whole.Bytes, whole.Lists
	if err != nil {
		return cut, err
	}
	if !found {
		return cut, fail(CodeListMissing, 0, "list %q is not in the export", list)
	}
	return cut, nil
}
