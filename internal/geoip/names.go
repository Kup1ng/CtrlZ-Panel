package geoip

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Limits of the network names file (10.2, D31). The importer refuses to write more, and the
// loader refuses to read more, so neither side trusts the other to have stopped.
const (
	MaxNameLines = 200_000
	MaxNameBytes = 16 << 20
)

// ErrNamesRefused is every refusal of a names file: too many lines, too large, or a line that is
// not "<number>TAB<name>" in the form the importer writes. The loader says no more than that,
// because the file is data from a third party.
var ErrNamesRefused = errors.New("geoip: the network names file is refused")

// NameRow is one line of the file.
type NameRow struct {
	ASN  uint32
	Name string
}

// Names maps an AS number to the name of its organisation, for the pages that show networks (P5).
type Names struct{ m map[uint32]string }

// Name is the organisation of an AS number, or the number itself written in decimal when the file
// has none (10.2). A nil Names knows no number, so a page works with no file.
func (n *Names) Name(asn uint32) string {
	if n != nil {
		if s, ok := n.m[asn]; ok {
			return s
		}
	}
	return strconv.FormatUint(uint64(asn), 10)
}

// Lookup is Name that also says whether the file named the number. A statistics list uses it to
// leave the label empty for an unknown number, so the page words "Network 13335" in the user's
// language instead of showing the bare digits as if they were a name.
func (n *Names) Lookup(asn uint32) (string, bool) {
	if n == nil {
		return "", false
	}
	s, ok := n.m[asn]
	return s, ok
}

// Len is the number of names held.
func (n *Names) Len() int {
	if n == nil {
		return 0
	}
	return len(n.m)
}

// LoadNames reads the file the importer wrote. It reads at most 16 MiB and 200,000 lines, and
// refuses the whole file for a line it cannot read, a name that CleanName would change, or a number
// that appears twice: the importer writes none of these, so a file that has one was damaged or made
// by someone else, and the pages show numbers until the next import.
func LoadNames(r io.Reader) (*Names, error) {
	sc := bufio.NewScanner(io.LimitReader(r, MaxNameBytes+1))
	// A line is a number, a tab and at most 128 bytes; 1 KiB is far above it, and a longer line
	// is refused by the scanner as it is by the checks below.
	sc.Buffer(make([]byte, 0, 4<<10), 1<<10)
	// Lines end at LF only: ScanLines would drop a CR, and a CR is a control character the file must not hold.
	sc.Split(splitLF)
	out := &Names{m: map[uint32]string{}}
	var size, lines int
	for sc.Scan() {
		line := sc.Text()
		size += len(line) + 1
		lines++
		if lines > MaxNameLines || size > MaxNameBytes {
			return nil, ErrNamesRefused
		}
		num, name, ok := strings.Cut(line, "\t")
		if !ok {
			return nil, ErrNamesRefused
		}
		n, err := strconv.ParseUint(num, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != num || CleanName(name) != name || name == "" {
			return nil, ErrNamesRefused
		}
		if _, dup := out.m[uint32(n)]; dup {
			return nil, ErrNamesRefused
		}
		out.m[uint32(n)] = name
	}
	if sc.Err() != nil {
		return nil, ErrNamesRefused
	}
	return out, nil
}

// WriteNames writes rows in the form LoadNames reads, sorted by number so the same ASN file
// gives the same bytes. A row whose name is empty after CleanName is left out (the page shows the
// number, as it does for an unknown one); a number given twice, or more rows or bytes than the limit, is an
// error that wraps ErrNamesRefused (so a caller can tell a file to refuse from a writer that failed) and nothing is written.
func WriteNames(w io.Writer, rows []NameRow) error {
	sorted := make([]NameRow, 0, len(rows))
	for _, r := range rows {
		if name := CleanName(r.Name); name != "" {
			sorted = append(sorted, NameRow{ASN: r.ASN, Name: name})
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ASN < sorted[j].ASN })
	if len(sorted) > MaxNameLines {
		return fmt.Errorf("%w: %d names, above the limit of %d", ErrNamesRefused, len(sorted), MaxNameLines)
	}
	var b strings.Builder
	for i, r := range sorted {
		if i > 0 && sorted[i-1].ASN == r.ASN {
			return fmt.Errorf("%w: an AS number is named twice", ErrNamesRefused)
		}
		b.WriteString(strconv.FormatUint(uint64(r.ASN), 10))
		b.WriteByte('\t')
		b.WriteString(r.Name)
		b.WriteByte('\n')
		if b.Len() > MaxNameBytes {
			return fmt.Errorf("%w: the file would be above its size limit", ErrNamesRefused)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// splitLF is bufio.ScanLines without its removal of a trailing CR.
func splitLF(data []byte, atEOF bool) (int, []byte, error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if i := bytes.IndexByte(data, 0x0a); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// ASNNames reads the numbers and organisations of an ASN file for the names file of 10.2: one row for each AS number, the first record
// that names it winning (the walk is in address order, so the same file gives the same rows). It runs under the guard that every read of a
// mapped file has, decodes each field under its maxsize, and stops with ErrNamesRefused at one more row than the file may hold, so a hostile
// file with millions of numbers costs a bounded map. A record without a number or without an organisation gives no row.
func ASNNames(r *maxminddb.Reader) (rows []NameRow, err error) {
	if r == nil {
		return nil, refuse(KindASN, ReasonOpen)
	}
	if runKept(func() { rows, err = asnNames(r) }) {
		return nil, refuse(KindASN, ReasonVerify)
	}
	return rows, err
}

func asnNames(r *maxminddb.Reader) ([]NameRow, error) {
	seenOffset := map[uintptr]bool{}
	seenASN := map[uint32]bool{}
	var rows []NameRow
	limit := 4 * (uint64(r.Metadata.NodeCount) + 1)
	var leaves uint64
	for res := range r.Networks() {
		if res.Err() != nil {
			return nil, refuse(KindASN, ReasonRecord)
		}
		leaves++
		if leaves > limit {
			return nil, refuse(KindASN, ReasonRecord)
		}
		off := res.Offset()
		if seenOffset[off] {
			continue
		}
		seenOffset[off] = true
		var num asnNumberRecord
		var org asnOrgRecord
		if res.Decode(&num) != nil || res.Decode(&org) != nil || num.Number == 0 || org.Org == "" || seenASN[num.Number] {
			continue
		}
		seenASN[num.Number] = true
		rows = append(rows, NameRow{ASN: num.Number, Name: org.Org})
		if len(rows) > MaxNameLines {
			return nil, ErrNamesRefused
		}
	}
	return rows, nil
}
