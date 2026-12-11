// Package geoip reads the DB-IP Lite mmdb files of the panel host (p6-catalog.md 10): the checks a
// new file must pass before it is used (10.1), the network names file (10.2), and the lookups
// the pages make by a row's prefix (10.3).
//
// Why a package of its own. The files are data of a third party, copied by the worker, a role that
// parses hostile data; api and admin only read them. So every read here treats the file as
// untrusted: it is opened through one os.Root with no symlink, must be a regular file under a
// size cap, is opened under a recover, and a name decoded from it is bounded and cleaned before
// it can reach a page. A broken or missing file gives empty values and never an error to a
// request: the pages hide the column.
package geoip

import (
	"unicode"
	"unicode/utf8"
)

// zwnj is the half-space of Persian words, the one format character a name may hold.
const zwnj = rune(0x200c)

const (
	// maxDecodedName is the longest name the reader decodes (D31, 10.3): a longer value is not
	// copied into memory at all, because the reader decodes under maxsize:256, and is unknown.
	maxDecodedName = 256
	// maxShownName is where a name that passed is cut (10.3). The 128 is a display bound, the
	// 256 above a memory bound.
	maxShownName = 128
)

// CleanName is the form of a name from a file that may be shown (10.3, 10.2). A name that is not
// valid UTF-8, or that holds a control, format, private-use or bidi character (the zero width
// non-joiner excepted), is empty, never repaired: a repaired name would look real, and one with a
// bidi override can reorder the text around it on a page. The set is the one the API schema's
// `prose` pattern accepts (every character of Unicode class C but U+200C), so a name that passed here is never
// a value the document's own pattern refuses (G1-r1-3). A longer name is cut at 128 bytes on a
// character boundary.
func CleanName(s string) string {
	if !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if (unicode.Is(unicode.C, r) && r != zwnj) || isBidiOrSeparator(r) {
			return ""
		}
	}
	if len(s) <= maxShownName {
		return s
	}
	n := maxShownName
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// isBidiOrSeparator lists the characters that change the direction of text (the Arabic letter
// mark, the left and right marks, the embeddings and overrides, the isolates) and the two
// line and paragraph separators, which are not control characters to Unicode but break a line
// of a table or of the TSV of 10.2 just the same. The other format characters (zero width space,
// joiner, soft hyphen, byte order mark) are refused by the class C test above, as an invisible
// character in a name only serves to make two names look alike; the zero width non-joiner is part
// of a Persian word and stays.
func isBidiOrSeparator(r rune) bool {
	switch {
	case r == 0x061C, r == 0x200E, r == 0x200F, r == 0x2028, r == 0x2029:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}
