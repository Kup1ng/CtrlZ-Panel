package geoip

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// 10.2: one row for each AS number, in the order of the file, whatever many networks name it; a record with no organisation or no number
// gives none, and the rows go through WriteNames to the bytes the loader reads.
func TestASNNamesOneRowForEachNumber(t *testing.T) {
	b := dbSpec{typ: "DBIP-ASN-Lite", nets: []netRec{
		{"8.8.8.0/24", asnRec(15169, "Google LLC")},
		{"8.8.9.0/24", asnRec(15169, "Google LLC")},
		{"1.1.1.0/24", asnRec(13335, "Cloudflare, Inc.")},
		{"2.2.2.0/24", asnRec(0, "Zero")},
		{"3.3.3.0/24", mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(64500)}},
		{"4.4.4.0/24", asnRec(64501, "")},
		{"5.5.5.0/24", asnRec(64502, "Bad\x00Name")},
	}}.bytes(t)
	rows, err := ASNNames(openBytes(t, b))
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint32]string{}
	for _, r := range rows {
		if _, dup := got[r.ASN]; dup {
			t.Errorf("AS%d twice", r.ASN)
		}
		got[r.ASN] = r.Name
	}
	if got[15169] != "Google LLC" || got[13335] != "Cloudflare, Inc." || got[0] != "" || got[64500] != "" || got[64501] != "" {
		t.Errorf("rows = %v", got)
	}
	var out bytes.Buffer
	if err := WriteNames(&out, rows); err != nil {
		t.Fatal(err)
	}
	names, err := LoadNames(&out)
	if err != nil {
		t.Fatalf("the loader refuses what the writer wrote: %v", err)
	}
	if names.Name(15169) != "Google LLC" || names.Name(64502) != "64502" {
		t.Errorf("names: %q %q", names.Name(15169), names.Name(64502))
	}
	if _, err := ASNNames(nil); err == nil {
		t.Error("a nil reader was accepted")
	}
}

// The same file gives the same bytes, so the names file's hash follows the ASN file's alone.
func TestASNNamesAreDeterministic(t *testing.T) {
	b := dbSpec{typ: "DBIP-ASN-Lite", nets: []netRec{{"8.8.8.0/24", asnRec(15169, "G")}, {"1.1.1.0/24", asnRec(13335, "C")}, {"9.9.9.0/24", asnRec(19281, "Q")}}}.bytes(t)
	var first string
	for i := 0; i < 3; i++ {
		rows, err := ASNNames(openBytes(t, b))
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		if err := WriteNames(&out, rows); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = out.String()
		} else if out.String() != first {
			t.Fatal("two reads of one file gave different bytes")
		}
	}
}

func TestOpenActiveOpensAJudgedFileAndRefusesTheWrongKind(t *testing.T) {
	dir := t.TempDir()
	a := goodSet(t, dir)
	m, err := OpenActive(dir, FileName(KindCountry, a.Country), KindCountry)
	if err != nil {
		t.Fatal(err)
	}
	if m.Reader.Metadata.DatabaseType != "DBIP-Country-Lite" {
		t.Errorf("type %q", m.Reader.Metadata.DatabaseType)
	}
	_ = m.Close()
	// A City file named as the Country file is refused, as a reader refuses it.
	if err := os.Rename(filepath.Join(dir, FileName(KindCity, a.City)), filepath.Join(dir, "country-x.mmdb")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenActive(dir, "country-x.mmdb", KindCountry); err == nil {
		t.Error("a City file passed for a Country file")
	}
	if _, err := OpenActive(dir, "absent.mmdb", KindCountry); err == nil {
		t.Error("a missing file was opened")
	}
	if _, err := OpenActive(dir, FileName(KindASN, a.ASN), Kind("Nope")); err == nil {
		t.Error("an unknown kind was opened")
	}
}
