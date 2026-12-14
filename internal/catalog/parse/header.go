package parse

import (
	"bytes"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The keys of the header block of the lists that have one.
const (
	KeyEntries      = "Number of entries"
	KeyVersion      = "Version"
	KeyLastModified = "Last modified"
	KeyTitle        = "Title"
)

const (
	maxHeaderFields = 64
	maxHeaderKey    = 64
	maxHeaderValue  = 256
)

func validUTF8(b []byte) bool { return utf8.Valid(b) }

// Header is the "# Key: value" block at the top of a list. Only printable ASCII values of at most 256 bytes are kept, as 6.2
// asks for header text that reaches a column; a value that is not is stored as the empty string, and Get says it is absent.
type Header struct {
	fields map[string]string
}

// Get returns the value of a key.
func (h Header) Get(key string) (string, bool) {
	v, ok := h.fields[key]
	return v, ok && v != ""
}

// Entries reads "Number of entries".
func (h Header) Entries() (int64, bool) {
	v, ok := h.Get(KeyEntries)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

type headerCollector struct{ fields map[string]string }

func newHeaderCollector() *headerCollector { return &headerCollector{fields: map[string]string{}} }

// add reads one comment line of the leading block. Lines that are not "Key: value" are comments and are ignored. The block
// stops counting at 64 fields, so a hostile file cannot grow it.
func (c *headerCollector) add(line []byte) {
	if len(c.fields) >= maxHeaderFields {
		return
	}
	s := string(bytes.TrimLeft(line, "#! \t"))
	k, v, ok := strings.Cut(s, ":")
	if !ok {
		return
	}
	k, v = strings.TrimSpace(k), strings.TrimSpace(v)
	if k == "" || len(k) > maxHeaderKey {
		return
	}
	if _, kok := PrintableASCII(k, maxHeaderKey); !kok {
		return
	}
	if _, dup := c.fields[k]; dup {
		return
	}
	val, _ := PrintableASCII(v, maxHeaderValue)
	c.fields[k] = val
}

func (c *headerCollector) header() Header { return Header{fields: c.fields} }

func hasRequired(req []string, key string) bool {
	for _, k := range req {
		if k == key {
			return true
		}
	}
	return false
}

func (h Header) checkRequired(req []string) error {
	for _, k := range req {
		if _, ok := h.Get(k); !ok {
			return fail(CodeHeader, 0, "required header %q is missing", k)
		}
	}
	return nil
}

// Stamps are the two dates a header can carry.
type Stamps struct {
	Version  time.Time
	Modified time.Time
}

var versionRE = regexp.MustCompile(`^(\d{4})\.(\d{2})(\d{2})\.(\d{2})(\d{2})\.\d{1,4}$`)

// Stamps reads Version and Last modified in the one fixed form of their upstream (6.2): "hagezi" is `Version:
// 2026.1125.0734.25` and `Last modified: 25 Nov 2026 07:34 UTC`, "rfc3339" a time with a zone. A key the file does not
// carry, or that keys does not name (the registry's required list), stays zero; one that does and does not parse is an error, so a source whose upstream changes its form fails at once
// and a person looks.
func (h Header) Stamps(form string, keys []string) (Stamps, error) {
	var out Stamps
	if v, ok := h.Get(KeyVersion); ok && hasRequired(keys, KeyVersion) {
		t, err := parseVersion(v, form)
		if err != nil {
			return Stamps{}, fail(CodeStamp, 0, "Version does not have the form %q", form)
		}
		out.Version = t
	}
	if v, ok := h.Get(KeyLastModified); ok && hasRequired(keys, KeyLastModified) {
		t, err := parseModified(v, form)
		if err != nil {
			return Stamps{}, fail(CodeStamp, 0, "Last modified does not have the form %q", form)
		}
		out.Modified = t
	}
	return out, nil
}

func parseVersion(v, form string) (time.Time, error) {
	if form == "hagezi" {
		m := versionRE.FindStringSubmatch(v)
		if m == nil {
			return time.Time{}, errBadStamp
		}
		return civil(m[1], m[2], m[3], m[4], m[5])
	}
	return parseModified(v, form)
}

func parseModified(v, form string) (time.Time, error) {
	switch form {
	case "hagezi":
		t, err := time.Parse("2 Jan 2006 15:04 UTC", v)
		return t.UTC(), err
	case "rfc3339":
		t, err := time.Parse(time.RFC3339Nano, v)
		return t.UTC(), err
	}
	return time.Time{}, errBadStamp
}

var errBadStamp = errors.New("bad stamp")

// civil builds a UTC time from digit strings and refuses a date that normalises into another one (31 February).
func civil(y, mo, d, h, mi string) (time.Time, error) {
	n := func(s string) int { v, _ := strconv.Atoi(s); return v }
	t := time.Date(n(y), time.Month(n(mo)), n(d), n(h), n(mi), 0, 0, time.UTC)
	if t.Year() != n(y) || int(t.Month()) != n(mo) || t.Day() != n(d) || t.Hour() != n(h) || t.Minute() != n(mi) {
		return time.Time{}, errBadStamp
	}
	return t, nil
}

// StampSlack is how far ahead of the database clock a date may lie (6.2).
const StampSlack = 24 * time.Hour

// CheckStamps applies the date rule of 6.2 to the stamps of a new body: one more than 24 h ahead of now fails the source,
// and so does one older than the accepted revision's, so a wrong date holds a source for a day at most. A zero stamp in got
// or accepted is not compared. now is the database clock; this package never reads a clock of its own.
func CheckStamps(now time.Time, got, accepted Stamps) error {
	for _, c := range []struct {
		name          string
		got, accepted time.Time
	}{{KeyVersion, got.Version, accepted.Version}, {KeyLastModified, got.Modified, accepted.Modified}} {
		if c.got.IsZero() {
			continue
		}
		if c.got.After(now.Add(StampSlack)) {
			return fail(CodeStamp, 0, "%s is more than 24 h ahead of the clock", c.name)
		}
		if !c.accepted.IsZero() && c.got.Before(c.accepted) {
			return fail(CodeStamp, 0, "%s is older than the accepted revision's", c.name)
		}
	}
	return nil
}

// Checksum reads a published SHA-256 file: "<64 hex> [*]<name>" on its first line, or the hash alone. When name is not empty and the
// file names one, the two must be the same file name (6.2: a file with a published SHA-256 must match it). The 32 bytes come
// back as a slice, because a fixed array in a signature is judged by the by-value lint and a hash is compared with bytes.Equal
// anyway.
func Checksum(b []byte, name string) ([]byte, error) {
	if len(b) == 0 || len(b) > 4096 {
		return nil, fail(CodeText, 0, "checksum file has a bad size")
	}
	line, _, _ := bytes.Cut(b, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) == 0 || len(f) > 2 {
		return nil, fail(CodeText, 0, "checksum file has a bad line")
	}
	raw, err := hex.DecodeString(strings.ToLower(f[0]))
	if err != nil || len(raw) != 32 || len(f[0]) != 64 {
		return nil, fail(CodeText, 0, "checksum is not 64 hex digits")
	}
	if len(f) == 2 && name != "" {
		if path.Base(strings.TrimPrefix(f[1], "*")) != path.Base(name) {
			return nil, fail(CodeText, 0, "checksum names another file")
		}
	}
	return raw, nil
}
