package geoip

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestNamesRoundTripAndUnknownNumbersShowAsThemselves(t *testing.T) {
	var buf bytes.Buffer
	rows := []NameRow{{15169, "Google LLC"}, {13335, "Cloudflare, Inc."}, {64500, "bad\x00name"}, {64501, ""}}
	if err := WriteNames(&buf, rows); err != nil {
		t.Fatal(err)
	}
	// Sorted by number, and a name that cleans to nothing is left out.
	if got, want := buf.String(), "13335\tCloudflare, Inc.\n15169\tGoogle LLC\n"; got != want {
		t.Fatalf("wrote %q", got)
	}
	n, err := LoadNames(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if n.Name(15169) != "Google LLC" || n.Name(64500) != "64500" || n.Len() != 2 {
		t.Fatal("lookup wrong")
	}
	var none *Names
	if none.Name(7) != "7" || none.Len() != 0 {
		t.Fatal("a nil Names must know no number")
	}
}

func TestLoadNamesRefusesWhatTheImporterNeverWrites(t *testing.T) {
	for name, body := range map[string]string{
		"no tab":          "15169 Google\n",
		"not a number":    "abc\tX\n",
		"leading zero":    "015169\tX\n",
		"plus sign":       "+5\tX\n",
		"over 32 bits":    "4294967296\tX\n",
		"empty name":      "5\t\n",
		"control in name": "5\tA\x01B\n",
		"carriage return": "5\tX\r\n",
		"bidi in name":    "5\tX\u202Ey\n",
		"bad UTF-8":       "5\tX\xff\n",
		"name over 128":   "5\t" + strings.Repeat("a", 129) + "\n",
		"duplicate":       "5\tA\n5\tB\n",
		"line over 1 KiB": "5\t" + strings.Repeat("a", 2000) + "\n",
	} {
		if _, err := LoadNames(strings.NewReader(body)); !errors.Is(err, ErrNamesRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadNames(strings.NewReader("")); err != nil {
		t.Errorf("an empty file is a file with no names: %v", err)
	}
}

func TestNamesLimits(t *testing.T) {
	line := func(i int) string { return fmt.Sprintf("%d\tN\n", i) }
	var atLimit strings.Builder
	for i := 0; i < MaxNameLines; i++ {
		atLimit.WriteString(line(i))
	}
	n, err := LoadNames(strings.NewReader(atLimit.String()))
	if err != nil || n.Len() != MaxNameLines {
		t.Fatalf("200,000 lines must load: %v", err)
	}
	if _, err := LoadNames(strings.NewReader(atLimit.String() + line(MaxNameLines))); !errors.Is(err, ErrNamesRefused) {
		t.Fatalf("200,001 lines: %v", err)
	}
	// 16 MiB: short lines would hit the line limit first, so the size is made of long names on few lines.
	name := strings.Repeat("a", 128)
	var big strings.Builder
	for i := 0; big.Len() <= MaxNameBytes; i++ {
		big.WriteString(fmt.Sprintf("%d\t%s\n", i, name))
	}
	if _, err := LoadNames(strings.NewReader(big.String())); !errors.Is(err, ErrNamesRefused) {
		t.Fatalf("above 16 MiB: %v", err)
	}
	rows := make([]NameRow, MaxNameLines+1)
	for i := range rows {
		rows[i] = NameRow{ASN: uint32(i), Name: "N"}
	}
	if err := WriteNames(&bytes.Buffer{}, rows); !errors.Is(err, ErrNamesRefused) {
		t.Fatalf("the writer did not refuse more than 200,000 lines with ErrNamesRefused: %v", err)
	}
	if err := WriteNames(&bytes.Buffer{}, []NameRow{{1, "A"}, {1, "B"}}); !errors.Is(err, ErrNamesRefused) {
		t.Fatalf("the writer did not refuse a number twice with ErrNamesRefused: %v", err)
	}
}

func TestNamesLookupSaysWhetherTheFileNamedTheNumber(t *testing.T) {
	n, err := LoadNames(strings.NewReader("15169\tGoogle LLC\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := n.Lookup(15169); !ok || s != "Google LLC" {
		t.Errorf("named: %q %v", s, ok)
	}
	// Name answers the number for an unknown AS; Lookup must not, or a list would show digits as if they were an organisation.
	if s, ok := n.Lookup(7); ok || s != "" || n.Name(7) != "7" {
		t.Errorf("unnamed: %q %v, Name %q", s, ok, n.Name(7))
	}
	var none *Names
	if s, ok := none.Lookup(15169); ok || s != "" {
		t.Errorf("a nil Names named a number: %q %v", s, ok)
	}
}

// A name is shown only if the API schema's own pattern accepts it: every character of class C but the half-space is refused, so a
// response never holds a value its document forbids (G1-r1-3).
func TestCleanNameRefusesEveryFormatCharacterButTheHalfSpace(t *testing.T) {
	for _, c := range []struct {
		name string
		in   string
		want string
	}{
		{"zero width space", "a\u200bb", ""},
		{"zero width joiner", "a\u200db", ""},
		{"soft hyphen", "a\u00adb", ""},
		{"byte order mark", "\ufeffab", ""},
		{"word joiner", "a\u2060b", ""},
		{"private use", "a\ue000b", ""},
		{"half-space", "a\u200cb", "a\u200cb"},
	} {
		if got := CleanName(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
