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

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// Code names why a source failed to parse. The importers map it to the code of OPS 6.6.
type Code string

const (
	CodeTooLarge    Code = "too_large"      // more bytes or entries than the registry allows
	CodeHeader      Code = "header"         // a required header key is missing
	CodeCount       Code = "count_mismatch" // Number of entries differs from the lines that parsed
	CodeShape       Code = "shape"          // a geosite export that is not in the upstream shape
	CodeStamp       Code = "bad_date"       // a Version or Last modified that does not parse, is ahead or is older
	CodeListMissing Code = "list_missing"   // a cut of the export whose list is not in it
	CodeTimeout     Code = "timeout"        // the context ended
	CodeRead        Code = "read"           // the reader failed (a truncated gzip, for one)
	CodeUnsupported Code = "unsupported"    // a format this package does not read
	CodeText        Code = "text"           // a licence text that is not UTF-8, holds a NUL or is too long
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
)

// Entry is one name of a list. The pointer given to emit is valid during the call only.
type Entry struct {
	Name names.Name
	// Exact is true when the entry blocks the name alone, false when it blocks the name and everything under it.
	Exact bool
}

// Key is the 8-byte table key of the entry under a table key (SC 2.3): what the build writes and what two revisions are
// compared by.
func (e *Entry) Key(key [16]byte) uint64 {
	h := names.Hash64(key, e.Name.Wire())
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
}

func (s *Stats) drop(d Drop) {
	if s.Drops == nil {
		s.Drops = map[Drop]int64{}
	}
	s.Drops[d]++
}

// ParseFails is the rule `parse_rate` of 6.3: more than 1% and more than 5 of the lines do not parse.
func (s *Stats) ParseFails() bool { return s.Bad > 5 && s.Bad*100 > s.Lines }

// Spec says how to read one source. SpecFor builds it from the registry.
type Spec struct {
	Format      source.Format
	Match       source.Match
	AnySuffixOK bool
	MaxBytes    int64
	MaxEntries  int64
	Header      source.Header
}

// SpecFor reads a registry entry. A source with expect_modes (New Domains) may hold the largest of its modes.
func SpecFor(s source.Source) Spec {
	max := s.Expect.Max
	for _, e := range s.ExpectModes {
		if e.Max > max {
			max = e.Max
		}
	}
	return Spec{Format: s.Format, Match: s.Match, AnySuffixOK: s.AnySuffixOK, MaxBytes: s.MaxBytes, MaxEntries: max, Header: s.Header}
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
	lr := newLines(r, spec.MaxBytes)
	p := &listParser{spec: spec, st: st, emit: emit}
	hdr := newHeaderCollector()
	leading := true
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
	}
	st.Bytes = lr.bytes()
	if err := p.finish(); err != nil {
		return st, err
	}
	st.Header = hdr.header()
	if err := st.Header.checkRequired(spec.Header.Required); err != nil {
		return st, err
	}
	if hasRequired(spec.Header.Required, KeyEntries) {
		want, ok := st.Header.Entries()
		if !ok || want != st.Names {
			return st, fail(CodeCount, 0, "header says %d entries, %d lines parsed", want, st.Names)
		}
	}
	return st, nil
}

// lines reads lines of at most source.MaxLine bytes from a stream of at most max bytes.
type lines struct {
	br  *bufio.Reader
	lim *limited
	n   int64 // lines read
}

type limited struct {
	r   io.Reader
	n   int64
	max int64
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
	return k, err
}

func newLines(r io.Reader, max int64) *lines {
	lim := &limited{r: r, max: max}
	return &lines{br: bufio.NewReaderSize(lim, 4096), lim: lim}
}

func (l *lines) bytes() int64 { return l.lim.n }

// next returns the next line without its terminator. over is true when the line is longer than source.MaxLine; its bytes
// are then discarded and line is nil, so a hostile line costs no memory.
func (l *lines) next() (line []byte, over bool, err error) {
	var buf []byte
	for {
		chunk, rerr := l.br.ReadSlice('\n')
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
			return nil, false, fail(CodeTooLarge, l.n+1, "more than %d bytes", l.lim.max)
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
