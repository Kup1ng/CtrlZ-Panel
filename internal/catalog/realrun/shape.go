package realrun

import (
	"bytes"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A list the run refuses cannot be shown: its names are adult, gambling or malicious names, and the log of a CI job is read by
// more people than the list was meant for. What a person needs to repair a parser is the form of the line, so the report prints
// that: every letter becomes `a` (in any script), every digit `9`, everything else stays, and only the words the formats
// themselves are made of stay readable, and only where a format puts them.

// shapeWidth is where a shape is cut: the form of a line shows in its beginning.
const shapeWidth = 160

// structural is the closed list of words that stay readable: the keys and rule kinds of the geosite export, the adblock
// modifiers the parser knows and the words of the header keys the parsers read.
func structural(w string) bool {
	switch w {
	case "lists", "name", "length", "rules", "domain", "full", "keyword", "regexp", "include", "attrs", "ads", "cn",
		"important", "badfilter", "all", "third-party", "document",
		"Number", "of", "entries", "Version", "Last", "modified", "Title":
		return true
	}
	return false
}

// tokenRune says a rune belongs to a word. The bytes that join the parts of a name belong to it, so that `all.example` or
// `cn-ads` is one word, which is on no list: a structural word inside a name stays hidden. `!` is in the names of geosite lists.
func tokenRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r) || r == '.' || r == '-' || r == '_' || r == '!'
}

// readable says whether the word at line[from:to] may be shown. A word that is on the list can still be an entry (`ads` alone on
// a line of a domain list, `||all^`, `domain:cn`), so on a content line it is shown only where a format puts a word of its own:
// a key before `:` at the start of the line, an attribute after `@`, a modifier after `$` or `,`. A comment line holds no entry.
func readable(line string, from, to int, comment bool) bool {
	if !structural(line[from:to]) {
		return false
	}
	if comment {
		return true
	}
	before := line[:from]
	// What follows the kind of a rule of the export is the rule's value: a name, or the name of another list.
	for _, kind := range []string{"domain:", "full:", "keyword:", "regexp:", "include:"} {
		if strings.HasSuffix(before, kind) {
			return false
		}
	}
	if strings.HasPrefix(line[to:], ":") && strings.Trim(before, " \t-\"'") == "" {
		return true
	}
	b := strings.TrimSuffix(before, "~")
	switch {
	case strings.HasSuffix(b, "$"):
		return true
	case strings.HasSuffix(b, "@"):
		return len(b) == 1 || strings.IndexByte(":, ", b[len(b)-2]) >= 0
	case strings.HasSuffix(b, ","):
		return strings.Contains(b, "$") || strings.Contains(b, ":@")
	}
	return false
}

// shape is the form of a line, not yet cut and not yet quoted.
func shape(raw []byte) string {
	// A byte that is not UTF-8 may be a letter of an older code page, so it becomes the replacement character and never itself.
	line := strings.ToValidUTF8(string(raw), string(utf8.RuneError))
	first := strings.TrimLeft(line, " \t\ufeff")
	comment := first != "" && (first[0] == '#' || first[0] == '!' || first[0] == '[')
	var out strings.Builder
	mask := func(s string) {
		for _, r := range s {
			switch {
			case unicode.IsLetter(r), unicode.IsMark(r):
				out.WriteByte('a')
			case unicode.IsNumber(r):
				out.WriteByte('9')
			default:
				out.WriteRune(r)
			}
		}
	}
	for i := 0; i < len(line); {
		r, n := utf8.DecodeRuneInString(line[i:])
		if !tokenRune(r) {
			out.WriteRune(r)
			i += n
			continue
		}
		j := i + n
		for j < len(line) {
			r, n := utf8.DecodeRuneInString(line[j:])
			if !tokenRune(r) {
				break
			}
			j += n
		}
		if readable(line, i, j, comment) {
			out.WriteString(line[i:j])
		} else {
			mask(line[i:j])
		}
		i = j
	}
	return out.String()
}

// fold writes each run of masked letters or digits as one, so that lines that differ only in the length of their names are one
// shape. No structural word holds two a or two 9 in a row.
func fold(s string) string {
	var out strings.Builder
	var last rune
	for _, r := range s {
		if r != last || (r != 'a' && r != '9') {
			out.WriteRune(r)
		}
		last = r
	}
	return out.String()
}

// quotedShape is the shape as it goes into a line of the report: cut, in ASCII quotes so that a control or format byte is seen
// and not obeyed, and with nothing the CI runner would act on (inert).
func quotedShape(line []byte) string { return quoted(shape(bytes.TrimSuffix(line, []byte("\n")))) }

// foldedShape is quotedShape of the folded shape.
func foldedShape(line []byte) string {
	return quoted(fold(shape(bytes.TrimSuffix(line, []byte("\n")))))
}

func quoted(s string) string {
	if r := []rune(s); len(r) > shapeWidth {
		s = string(r[:shapeWidth])
	}
	return inert(strconv.QuoteToASCII(s))
}
