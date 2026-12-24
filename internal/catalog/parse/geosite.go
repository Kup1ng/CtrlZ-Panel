package parse

import (
	"context"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

// The plain export of the geosite project (6.2 geosite-plain), read line by line in exactly its shape:
//
//	lists:
//	  - name: category-ads
//	    length: 2
//	    rules:
//	      - domain:example.com:@cn
//	      - full:www.example.org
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
	var length, got int64
	seen := map[string]struct{}{}
	endList := func(line int64) error {
		if state == sRules || state == sLength {
			if got != length {
				return fail(CodeShape, line, "list %q has %d rules, length says %d", cur, got, length)
			}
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
		if over {
			return st, fail(CodeShape, no, "line longer than %d bytes", 1024)
		}
		for _, c := range line {
			if c < 0x20 || c > 0x7e {
				return st, fail(CodeShape, no, "byte outside printable ASCII")
			}
		}
		s := string(line)
		switch {
		case state == sStart:
			if strings.HasPrefix(s, "#") {
				continue
			}
			if s != "lists:" {
				return st, fail(CodeShape, no, "the export starts with lists:")
			}
			state = sLists
		case strings.HasPrefix(s, "  - name: "):
			if state == sLists || state == sRules || state == sLength {
				if err := endList(no); err != nil {
					return st, err
				}
			} else {
				return st, fail(CodeShape, no, "a list begins out of place")
			}
			name := strings.TrimPrefix(s, "  - name: ")
			if !listNameRE.MatchString(name) {
				return st, fail(CodeShape, no, "bad list name")
			}
			if _, dup := seen[name]; dup {
				return st, fail(CodeShape, no, "list %q appears twice", name)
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
				return st, fail(CodeShape, no, "bad length")
			}
			length, state = l, sLength
		case state == sLength && s == "    rules:":
			state = sRules
		case state == sLength && s == "    rules: []":
			state = sRules
		case state == sRules && strings.HasPrefix(s, "      - "):
			got++
			st.Lines++
			if spec.MaxEntries > 0 && st.Lines > spec.MaxEntries {
				return st, fail(CodeTooLarge, no, "more than %d rules", spec.MaxEntries)
			}
			rule, err := geoRule(strings.TrimPrefix(s, "      - "))
			if err != nil {
				return st, fail(CodeShape, no, "%v", err)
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
			return st, fail(CodeShape, no, "line is not in the shape of the export")
		}
	}
	st.Bytes = lr.bytes()
	if state == sStart {
		return st, fail(CodeShape, 0, "empty export")
	}
	if state == sLists {
		return st, fail(CodeShape, 0, "the export has no list")
	}
	if err := endList(lr.n); err != nil {
		return st, err
	}
	if state != sRules && state != sLength {
		return st, fail(CodeShape, lr.n, "the export ends inside a list header")
	}
	return st, nil
}

// geoRule parses "kind:value" with the optional attributes after it, each as ":@attr" or ",@attr" or " @attr".
func geoRule(s string) (GeoRule, error) {
	kind, rest, ok := strings.Cut(s, ":")
	if !ok {
		return GeoRule{}, errShape("rule without a kind")
	}
	var r GeoRule
	switch GeoKind(kind) {
	case GeoDomain, GeoFull, GeoKeyword, GeoRegexp:
		r.Kind = GeoKind(kind)
	default:
		return GeoRule{}, errShape("unknown rule kind")
	}
	value := rest
	if i := indexAttr(rest); i >= 0 {
		value = rest[:i]
		for _, tok := range strings.FieldsFunc(rest[i:], func(c rune) bool { return c == ':' || c == ',' || c == ' ' }) {
			if !attrRE.MatchString(tok) {
				return GeoRule{}, errShape("bad attribute")
			}
			r.Attrs = append(r.Attrs, tok[1:])
		}
	}
	if value == "" {
		return GeoRule{}, errShape("rule without a value")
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
	return r, nil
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
