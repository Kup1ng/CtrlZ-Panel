package parse

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

func countBody(stated string, lines ...string) string {
	return "# Last modified: 25 Nov 2026 07:34 UTC\n# Version: 2026.1125.0734.25\n# Number of entries: " + stated + "\n" +
		strings.Join(lines, "\n") + "\n"
}

// The stated number is held against the entry lines read, so a line that is no name does not break it, and a file with a line
// missing or added still does. Catches: the number compared with the names alone (hagezi's xn-- lines refused the whole list),
// or not compared at all.
func TestStatedCountIsOfEntryLines(t *testing.T) {
	bad := "xn--0.example"
	for _, c := range []struct {
		name string
		text string
		ok   bool
	}{
		{"every line a name", countBody("3", "a.example", "b.example", "c.example"), true},
		{"one line no name", countBody("3", "a.example", "b.example", bad), true},
		{"one line an address", countBody("3", "a.example", "b.example", "192.0.2.1"), true},
		{"a line missing", countBody("3", "a.example", "b.example"), false},
		{"a line added", countBody("3", "a.example", "b.example", "c.example", "d.example"), false},
		{"a bad line added", countBody("3", "a.example", "b.example", "c.example", bad), false},
		{"a name missing beside a bad line", countBody("3", "a.example", bad), false},
	} {
		_, st, err := run(t, c.text, hageziSpec())
		if (err == nil) != c.ok || (!c.ok && CodeOf(err) != CodeCount) {
			t.Errorf("%s: %v %+v", c.name, err, st)
		}
	}
	// The bad line is still counted for parse_rate, which is what judges it.
	_, st, err := run(t, countBody("3", "a.example", "b.example", bad), hageziSpec())
	if err != nil || st.Bad != 1 || st.Lines != 3 || st.Names != 2 {
		t.Fatalf("%v %+v", err, st)
	}
}

// Addresses in a domain list are dropped and counted, and taken out of the whole that parse_rate judges. Catches: an address
// counted as a bad line (ut1's list of 167 addresses held every month), and addresses left in the denominator, where many of them
// hide the bad lines.
func TestDomainAddressLinesAreDroppedNotBad(t *testing.T) {
	spec := Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 1 << 20}
	got, st, err := run(t, "a.example\n192.0.2.1\n2001:db8::1\n198.51.100.7.\n203.0.113.9 # a comment\n", spec)
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"a.example"})
	if st.Bad != 0 || st.Lines != 5 || st.Drops[DropAddress] != 4 || st.ParseFails() {
		t.Fatalf("%+v", st)
	}
	// Of addresses alone the list has no entry; the importer refuses such a revision as empty.
	got, st, err = run(t, "192.0.2.1\n192.0.2.2\n", spec)
	if err != nil || len(got) != 0 || st.Drops[DropAddress] != 2 {
		t.Fatalf("%v %v %+v", got, err, st)
	}
	for _, c := range []struct {
		bad, lines, addresses int64
		fails                 bool
	}{{6, 700, 0, false}, {6, 700, 100, false}, {6, 700, 101, true}, {5, 5000, 4995, false}} {
		s := &Stats{Bad: c.bad, Lines: c.lines, Drops: map[Drop]int64{DropAddress: c.addresses}}
		if got := s.ParseFails(); got != c.fails {
			t.Errorf("%d bad of %d lines with %d addresses: %v", c.bad, c.lines, c.addresses, got)
		}
	}
}
