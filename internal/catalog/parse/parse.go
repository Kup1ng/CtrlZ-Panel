// Package parse reads the list formats of p6-catalog.md 6.2: plain domain lists, hosts files, AdGuard-style DNS rules and
// the plain export of the geosite project. It is pure: it takes a reader and calls back with names, so it opens no file, no
// connection and no database, and the fetch function, the bundle importer and the tests all feed it the same way.
//
// Every parser is bounded. A body is read to MaxBytes decompressed and MaxEntries entries while it streams (a decompression
// bomb or 60,000,000 short names stop at the cap, not after it), a line is at most 1,024 bytes, and the work stops when the
// context ends. Hostile input is data: a line that is not a canonical name is counted and dropped, and no input panics.
//
// A parser calls emit as it reads, so a failed run may already have emitted entries. The caller builds its result inside the
// callback and throws it away on an error.
package parse

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// Code names why a source failed to parse. The importers map it to the code of OPS 6.6.
type Code string

const (
	CodeTooLarge    Code = "too_large"        // more bytes or entries than the registry allows
	CodeHeader      Code = "header"           // a required header key is missing
	CodeCount       Code = "count_mismatch"   // Number of entries differs from the entry lines of the file
	CodeShape       Code = "shape"            // a geosite export that is not in the upstream shape
	CodeStamp       Code = "bad_date"         // a Version or Last modified that does not parse, is ahead or is older
	CodeListMissing Code = "list_missing"     // a cut of the export whose list is not in it
	CodeTimeout     Code = "timeout"          // the context ended
	CodeRead        Code = "read"             // the reader failed (a truncated gzip, for one)
	CodeUnsupported Code = "unsupported"      // a format this package does not read
	CodeText        Code = "text"             // a licence text that is not UTF-8, holds a NUL or is too long
	CodeException   Code = "exception_unread" // too many @@ rules that cannot be read exactly: leaving them out would block more than the list
)

// Error is the failure of one source.
type Error struct {
	Code   Code
	Line   int64 // 1-based, 0 when it belongs to no line
	Detail string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("parse: %s at line %d: %s", e.Code, e.Line, e.Detail)
	}
	return fmt.Sprintf("parse: %s: %s", e.Code, e.Detail)
}

// CodeOf returns the code of err, or "" when it is no *Error.
func CodeOf(err error) Code {
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func fail(c Code, line int64, format string, a ...any) error {
	return &Error{Code: c, Line: line, Detail: fmt.Sprintf(format, a...)}
}

// Drop says why a name that parsed did not become an entry.
type Drop string

const (
	DropLocal      Drop = "local"      // localhost and its like, an IP address in a hosts file
	DropShort      Drop = "short"      // one label, where the source may not have one
	DropRule       Drop = "rule"       // a rule that cannot be said exactly (6.2 adblock-dns)
	DropException  Drop = "exception"  // removed by an @@ rule
	DropBadfilter  Drop = "badfilter"  // removed by a $badfilter rule
	DropKeyword    Drop = "keyword"    // a keyword: rule of the export
	DropRegexp     Drop = "regexp"     // a regexp: rule of the export
	DropAds        Drop = "ads"        // a rule of the export with the attribute ads
	DropAttributed Drop = "attributed" // reserved: a rule the caller refused by its attribute
	// DropAddress is a bare IP address on a line of a domain list. A DNS filter judges the name that is asked for, so such a
	// line blocks nothing and is left out, as a hosts file's local names are. It is counted on its own: it is neither a bad line
	// nor part of the whole that parse_rate judges (6.3).
	DropAddress Drop = "address"
)

// Entry is one name of a list. The pointer given to emit is valid during the call only.
type Entry struct {
	Name names.Name
	// Exact is true when the entry blocks the name alone, false when it blocks the name and everything under it.
	Exact bool
}

// Key is the 8-byte table key of the entry under a table key (SC 2.3): what the build writes and what two revisions are
// compared by.
func (e *Entry) Key(key *[16]byte) uint64 {
	h := names.Hash64(*key, e.Name.Wire())
	if e.Exact {
		return names.ExactKey(h)
	}
	return names.SuffixKey(h)
}

// EmitFunc receives an entry. An error stops the parse and is returned as it is.
type EmitFunc func(e *Entry) error

// Stats is what a parse counted. The accept rules of 6.3 and the report read it.
type Stats struct {
	Bytes   int64 // decompressed bytes read
	Lines   int64 // content lines: neither blank nor comment
	Names   int64 // lines (tokens, for a hosts file) that parsed to a canonical name
	Entries int64 // entries emitted
	Bad     int64 // content lines that should have been a name and are not canonical, plus over-long lines
	Drops   map[Drop]int64
	Header  Header
	Lists   int64 // geosite: lists in the export
	// Exceptions counts the @@ rules of an adblock-dns list, and UnreadExceptions those of them that could not be read exactly.
	// Leaving one out blocks more than the list does (S1-r1-9), so ExceptionsFail bounds how many may stay unread, and the number
	// is kept with the revision for a person to see.
	Exceptions       int64
	UnreadExceptions int64
	// PatternRemoved counts the blocking rules that a pattern (allow.go) took out and no named @@ rule did. They are part of
	// Drops[DropException] too; they have a number of their own because one pattern can take many, which a person who accepts a
	// list has to see.
	PatternRemoved int64
}

func (s *Stats) drop(d Drop) {
	if s.Drops == nil {
		s.Drops = map[Drop]int64{}
	}
	s.Drops[d]++
}

// ParseFails is the rule `parse_rate` of 6.3: more than 1% and more than 5 of the lines do not parse. The address lines of a
// domain list are taken out of the whole first: counted in it, many of them would hide the bad lines beside them.
func (s *Stats) ParseFails() bool { return s.Bad > 5 && s.Bad*100 > s.Lines-s.Drops[DropAddress] }

// The bounds on the allow rules that may stay unread (6.2). Each of them leaves blocked what upstream lets through, which is the
// wrong direction, so both hold: there are few of them, and few for the size of the list. A list may carry one that no resolver can
// say (a regular expression); a list whose allow rules turned into a form this parser does not know is refused, and so is any
// short list with one.
const (
	maxUnreadExceptions = 25
	// linesPerUnread is how many lines of a list carry one unread allow rule. It is a share of the list and not of its allow
	// rules: a list may have a handful of those, of which one regular expression would be a large share and yet block next to
	// nothing more.
	linesPerUnread = 10_000
)

// ExceptionsFail is the rule of 6.2 for the unread allow rules: more than 25 of them, or more than one for every 10,000 lines.
func (s *Stats) ExceptionsFail() bool {
	return s.UnreadExceptions > maxUnreadExceptions || s.UnreadExceptions*linesPerUnread > s.Lines
}

// Spec says how to read one source. SpecFor builds it from the registry.
type Spec struct {
	Format      source.Format
	Match       source.Match
	AnySuffixOK bool
	MaxBytes    int64
	MaxEntries  int64
	Header      source.Header
	// Budget is shared by the parses of one source that has several files (New Domains), so the four files together stay within
	// the one source's limits of 14, not four times over. Nil for a source of one file.
	Budget *Budget
	// Note, when set, is told of every line that was skipped and why. The importer sets none. Geosite, which stops at the first
	// line that is not in the shape of the export, reads on to the end when it is set and tells it each such line; it returns the
	// error of the first one all the same.
	Note func(Note)
}

// SpecFor reads a registry entry of one file. A source with expect_modes holds the largest of its modes. A source of several
// files (New Domains) is read with SpecForFiles, which also bounds the files together.
func SpecFor(s source.Source) Spec {
	max := s.Expect.Max
	for _, e := range s.ExpectModes {
		if e.Max > max {
			max = e.Max
		}
	}
	return Spec{Format: s.Format, Match: s.Match, AnySuffixOK: s.AnySuffixOK, MaxBytes: s.MaxBytes, MaxEntries: max, Header: s.Header}
}

// firstFileMode is the mode that is the first file of a source alone: Last Week is nrd7.txt (p6-catalog.md 7 item 1).
const firstFileMode = "last_week"

// Budget is what the files of one source may spend together, decompressed bytes and entries. It is shared by pointer between
// the Specs of the files and charged while each body streams, so the source stops at its limit and not after the fourth file
// has been read in full. It is safe for parses that run at once.
type Budget struct {
	bytes, entries atomic.Int64
}

// NewBudget returns a Budget of that many bytes and entries.
func NewBudget(bytes, entries int64) *Budget {
	b := &Budget{}
	b.bytes.Store(bytes)
	b.entries.Store(entries)
	return b
}

// SpecForFiles returns one Spec for each file of a source, in the order of its URLs (S1-r1-4, S1-r1-8). The limits of 14 and
// of 7 item 3 are the source's, not each file's: the four files of New Domains share the entries of the largest mode and the
// bytes of max_bytes through one Budget, and the first file alone may not exceed the first mode (Last Week), which is a hard
// stop of its own. A source of one file gets the Spec of SpecFor and no Budget.
func SpecForFiles(s source.Source) []Spec {
	n := len(s.URLs)
	if n <= 1 {
		return []Spec{SpecFor(s)}
	}
	base := SpecFor(s)
	b := NewBudget(base.MaxBytes, base.MaxEntries)
	out := make([]Spec, n)
	for i := range out {
		out[i] = base
		out[i].Budget = b
	}
	if e, ok := s.ExpectModes[firstFileMode]; ok && e.Max > 0 && e.Max < out[0].MaxEntries {
		out[0].MaxEntries = e.Max
	}
	return out
}

// Gunzip opens a gzip file as the stored raw files are. The bound on its output is the reader's, not the gzip's: Parse
// counts decompressed bytes as they arrive.
func Gunzip(r io.Reader) (io.Reader, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fail(CodeRead, 0, "not a gzip file")
	}
	return zr, nil
}

// Parse reads one list in the format of the spec and calls emit for each entry. It does not read the geosite export: that
// has lists, and its entry points are Geosite and Cut.
func Parse(ctx context.Context, r io.Reader, spec Spec, emit EmitFunc) (*Stats, error) {
	switch spec.Format {
	case source.FormatDomains, source.FormatHosts, source.FormatAdblockDNS:
	default:
		return nil, fail(CodeUnsupported, 0, "format %q has no list parser here", spec.Format)
	}
	st := &Stats{}
	lr := newLines(r, spec.MaxBytes, spec.Budget)
	p := &listParser{spec: spec, st: st, emit: emit}
	hdr := newHeaderCollector()
	leading := true
	var charged int64 // entries already taken from the shared budget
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
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 && !over {
			continue
		}
		if over {
			st.Lines++
			st.Bad++
			unread := lr.overException && spec.Format == source.FormatAdblockDNS
			if unread {
				st.Exceptions++
				st.UnreadExceptions++
			}
			if spec.Note != nil {
				spec.Note(Note{Line: lr.n, Why: WhyOverLong, Unread: unread})
			}
			leading = false
			continue
		}
		if c := trimmed[0]; c == '#' || (c == '!' && spec.Format == source.FormatAdblockDNS) || (c == '[' && spec.Format == source.FormatAdblockDNS) {
			if leading {
				hdr.add(trimmed)
			}
			continue
		}
		leading = false
		st.Lines++
		if err := p.line(trimmed, lr.n); err != nil {
			st.Bytes = lr.bytes()
			return st, err
		}
		if spec.MaxEntries > 0 && p.collected() > spec.MaxEntries {
			st.Bytes = lr.bytes()
			return st, fail(CodeTooLarge, lr.n, "more than %d entries", spec.MaxEntries)
		}
		if spec.Budget != nil {
			c := p.collected()
			if d := c - charged; d > 0 {
				charged = c
				if spec.Budget.entries.Add(-d) < 0 {
					st.Bytes = lr.bytes()
					return st, fail(CodeTooLarge, lr.n, "the files of this source hold more entries together than it may")
				}
			}
		}
	}
	st.Bytes = lr.bytes()
	if err := p.finish(); err != nil {
		return st, err
	}
	st.Header = hdr.header()
	if err := st.Header.checkRequired(spec.Header.Required); err != nil {
		return st, err
	}
	// The stated number is the check against a file that was cut off or added to, so it is held against every entry line read,
	// the bad ones too: upstream counts an xn-- name that is no valid name, and what such lines say of the list is parse_rate's
	// to judge. A count that is one off still refuses the file.
	if hasRequired(spec.Header.Required, KeyEntries) {
		want, ok := st.Header.Entries()
		if !ok || want != st.Lines {
			return st, fail(CodeCount, 0, "header says %d entries, the file has %d entry lines", want, st.Lines)
		}
	}
	return st, nil
}

// lines reads lines of at most source.MaxLine bytes from a stream of at most max bytes.
type lines struct {
	br  *bufio.Reader
	lim *limited
	n   int64 // lines read
	// overException says whether the line next just read starts with "@@". Parse looks at it only for a line that was too long
	// and so discarded: counting that as an unreadable exception is needed because dropping an allow rule would leave blocked
	// what the list lets through (S1-r2-1).
	overException bool
}

type limited struct {
	r      io.Reader
	n      int64
	max    int64
	budget *Budget // bytes of the other files of the source, nil for a source of one file
}

var errTooManyBytes = errors.New("byte cap")

func (l *limited) Read(p []byte) (int, error) {
	if l.max > 0 && l.n >= l.max {
		// One more byte decides between "exactly the cap" and "past it".
		var one [1]byte
		k, err := l.r.Read(one[:])
		if k > 0 {
			return 0, errTooManyBytes
		}
		return 0, err
	}
	if l.max > 0 && int64(len(p)) > l.max-l.n {
		p = p[:l.max-l.n]
	}
	k, err := l.r.Read(p)
	l.n += int64(k)
	if l.budget != nil && l.budget.bytes.Add(-int64(k)) < 0 {
		// The source as a whole is past its max_bytes; the overshoot is at most one read.
		return 0, errTooManyBytes
	}
	return k, err
}

func newLines(r io.Reader, max int64, budget *Budget) *lines {
	lim := &limited{r: r, max: max, budget: budget}
	return &lines{br: bufio.NewReaderSize(lim, 4096), lim: lim}
}

func (l *lines) bytes() int64 { return l.lim.n }

// next returns the next line without its terminator. over is true when the line is longer than source.MaxLine; its bytes
// are then discarded and line is nil, so a hostile line costs no memory.
func (l *lines) next() (line []byte, over bool, err error) {
	var buf []byte
	l.overException = false
	// decided turns true at the first byte that is not a blank; pending holds the few bytes of an unfinished decision (a lone
	// "@" or half a multi-byte blank) at the end of a chunk. The decision uses the blank set of Parse (unicode.IsSpace) and
	// reads across chunks, so neither a form feed nor 5,000 leading spaces hides an allow rule (S1-r3-1).
	decided := false
	var pending []byte
	for {
		chunk, rerr := l.br.ReadSlice('\n')
		if !decided {
			data := chunk
			if len(pending) > 0 {
				data = append(pending, chunk...)
			}
			data = bytes.TrimLeftFunc(data, unicode.IsSpace)
			switch {
			case len(data) == 0:
				pending = pending[:0]
			case (rerr != nil && rerr != bufio.ErrBufferFull) || (len(data) >= 2 && utf8.FullRune(data)):
				// The line ends in this chunk, or two whole bytes are there to compare.
				decided = true
				l.overException = bytes.HasPrefix(data, []byte("@@"))
			default:
				pending = append(pending[:0], data...)
			}
		}
		switch {
		case rerr == nil:
			l.n++
			if over || len(buf)+len(chunk)-1 > source.MaxLine {
				return nil, true, nil
			}
			return append(buf, chunk[:len(chunk)-1]...), false, nil
		case rerr == bufio.ErrBufferFull:
			if !over && len(buf)+len(chunk) <= source.MaxLine {
				buf = append(buf, chunk...)
			} else {
				over, buf = true, nil
			}
		case rerr == io.EOF:
			if len(chunk) == 0 && !over && len(buf) == 0 {
				return nil, false, io.EOF
			}
			l.n++
			if over || len(buf)+len(chunk) > source.MaxLine {
				return nil, true, nil
			}
			return append(buf, chunk...), false, nil
		case errors.Is(rerr, errTooManyBytes):
			return nil, false, fail(CodeTooLarge, l.n+1, "more than %d bytes (this file, or the files of the source together)", l.lim.max)
		default:
			return nil, false, fail(CodeRead, l.n+1, "read failed")
		}
	}
}

// canonical turns text into a name by the rule of 6.2: names.ParseUser, no IP address, and two labels at least unless the
// source may hold a suffix. ok is false for a name that is not canonical; short is true for a valid name that is too short.
func canonical(b []byte, anySuffix bool) (n names.Name, short, ok bool) {
	if len(b) == 0 || len(b) > names.MaxUserInput {
		return names.Name{}, false, false
	}
	n, err := names.ParseUser(string(b))
	if err != nil {
		return names.Name{}, false, false
	}
	if n.Labels() < 2 && !anySuffix {
		return n, true, true
	}
	return n, false, true
}

func isIP(b []byte) bool {
	_, err := netip.ParseAddr(string(b))
	return err == nil
}

// PrintableASCII returns s when it is printable ASCII of at most max bytes, else "" and false. Header values and ETags go to
// text columns only in this form (6.2); anything else is stored as NULL.
func PrintableASCII(s string, max int) (string, bool) {
	if len(s) > max {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "", false
		}
	}
	return s, true
}

// MaxLicenceText is the size of the licence_text column (3.2 item 2).
const MaxLicenceText = 64 << 10

// CheckLicenceText fails a licence text that is not UTF-8, holds a NUL or is too long (6.2).
func CheckLicenceText(b []byte) error {
	if len(b) > MaxLicenceText {
		return fail(CodeText, 0, "licence text is longer than %d bytes", MaxLicenceText)
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return fail(CodeText, 0, "licence text holds a NUL")
	}
	if !validUTF8(b) {
		return fail(CodeText, 0, "licence text is not UTF-8")
	}
	return nil
}
