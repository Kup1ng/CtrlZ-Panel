package geoip

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/oschwald/maxminddb-golang/v2"
)

func checkBytes(t *testing.T, b []byte, k Kind, p CheckParams) error {
	t.Helper()
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		return refuse(k, ReasonOpen)
	}
	return Check(r, k, p)
}

func wantReason(t *testing.T, err error, want Reason) {
	t.Helper()
	var ce *CheckError
	if !errors.As(err, &ce) || ce.Reason != want {
		t.Fatalf("want reason %q, got %v", want, err)
	}
}

func okNets(k Kind) []netRec {
	switch k {
	case KindCity:
		return []netRec{{"8.8.8.0/24", cityRec("Mountain View", "US")}}
	case KindCountry:
		return []netRec{{"8.8.8.0/24", countryRec("US")}}
	}
	return []netRec{{"8.8.8.0/24", asnRec(15169, "Google LLC")}}
}

func TestCheckAcceptsAGoodFileOfEachKind(t *testing.T) {
	for _, k := range []Kind{KindCity, KindCountry, KindASN} {
		b := dbSpec{typ: "DBIP-" + string(k) + "-Lite", nets: okNets(k)}.bytes(t)
		if err := checkBytes(t, b, k, CheckParams{}); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
}

func TestCheckRefusesTheWrongTypeVersionAndDates(t *testing.T) {
	now := time.Now()
	good := func() dbSpec { return dbSpec{typ: "DBIP-Country-Lite", nets: okNets(KindCountry)} }

	s := good()
	s.typ = "GeoLite2-Country"
	wantReason(t, checkBytes(t, s.bytes(t), KindCountry, CheckParams{}), ReasonType)

	s = good() // a City file offered as the Country file
	s.typ = "DBIP-City-Lite"
	wantReason(t, checkBytes(t, s.bytes(t), KindCountry, CheckParams{}), ReasonType)

	s = good()
	s.ipVersion = 4
	s.nets = []netRec{{"8.8.8.0/24", countryRec("US")}}
	wantReason(t, checkBytes(t, s.bytes(t), KindCountry, CheckParams{}), ReasonIPVersion)

	s = good()
	s.epoch = now.Add(-72 * time.Hour).Unix()
	wantReason(t, checkBytes(t, s.bytes(t), KindCountry, CheckParams{ActiveEpoch: uint(now.Add(-24 * time.Hour).Unix())}), ReasonEpoch)
	// The same epoch is not newer either.
	wantReason(t, checkBytes(t, s.bytes(t), KindCountry, CheckParams{ActiveEpoch: uint(s.epoch)}), ReasonEpoch)
	if err := checkBytes(t, s.bytes(t), KindCountry, CheckParams{ActiveEpoch: uint(now.Add(-96 * time.Hour).Unix())}); err != nil {
		t.Errorf("a newer file was refused: %v", err)
	}

	s = good()
	s.epoch = now.Add(2 * time.Hour).Unix()
	wantReason(t, checkBytes(t, s.bytes(t), KindCountry, CheckParams{Now: now}), ReasonFuture)
}

func TestCheckRefusesHostileRecords(t *testing.T) {
	long := strings.Repeat("a", 257)
	many := mmdbtype.Map{}
	for i := 0; i < 70; i++ {
		many[mmdbtype.String(string(rune('a'+i%26))+string(rune('a'+i/26)))] = mmdbtype.Uint32(uint32(i))
	}
	cases := []struct {
		name string
		kind Kind
		rec  mmdbtype.DataType
	}{
		{"bad UTF-8 name", KindCity, cityRec("Pa\xffris", "FR")},
		{"name over 256 bytes", KindCity, cityRec(long, "FR")},
		{"lower case country", KindCountry, countryRec("fr")},
		{"three letter country", KindCountry, countryRec("FRA")},
		{"digit in country", KindCountry, countryRec("F1")},
		{"country that is not text", KindCountry, mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.Uint32(7)}}},
		{"more than 64 values", KindCity, many},
		{"AS number out of range", KindASN, mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint64(1 << 40)}},
		{"bad UTF-8 organisation", KindASN, asnRec(1, "Org\xc3")},
		{"record that is not a map", KindCity, mmdbtype.String("x")},
		{"nesting too deep", KindCity, deep(12)},
		{"bytes over 256", KindCity, mmdbtype.Map{"blob": mmdbtype.Bytes(make([]byte, 300))}},
		{"AS number that is text", KindASN, mmdbtype.Map{"autonomous_system_number": mmdbtype.String("15169")}},
	}
	for _, c := range cases {
		b := dbSpec{typ: "DBIP-" + string(c.kind) + "-Lite", nets: []netRec{{"8.8.8.0/24", c.rec}}}.bytes(t)
		err := checkBytes(t, b, c.kind, CheckParams{})
		t.Logf("%s: %v", c.name, err)
		// Verify of the library already refuses a string that is not UTF-8; both are refusals.
		var ce *CheckError
		if !errors.As(err, &ce) || (ce.Reason != ReasonRecord && ce.Reason != ReasonVerify) {
			t.Errorf("%s: not refused: %v", c.name, err)
		}
	}
}

func deep(n int) mmdbtype.DataType {
	var v mmdbtype.DataType = mmdbtype.String("x")
	for i := 0; i < n; i++ {
		v = mmdbtype.Map{"k": v}
	}
	return v
}

func TestCheckStopsAtOneBadRecordAmongGoodOnes(t *testing.T) {
	b := dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{
		{"8.8.8.0/24", countryRec("US")},
		{"1.1.1.0/24", countryRec("AU")},
		{"91.99.0.0/16", countryRec("ir")},
	}}.bytes(t)
	wantReason(t, checkBytes(t, b, KindCountry, CheckParams{}), ReasonRecord)
}

func TestCheckRefusesATruncatedAndAnEmptyAndAGarbageFile(t *testing.T) {
	dir := t.TempDir()
	good := dbSpec{typ: "DBIP-Country-Lite", nets: okNets(KindCountry)}.bytes(t)
	for name, b := range map[string][]byte{
		"truncated": good[:len(good)/2],
		"no marker": good[:20],
		"garbage":   []byte(strings.Repeat("\x00\x01garbage", 100)),
		"empty":     {},
	} {
		p := filepath.Join(dir, name+".mmdb")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		rd, err := OpenChecked(dir, name+".mmdb", KindCountry, CheckParams{})
		if err == nil {
			_ = rd.Close()
			t.Errorf("%s: accepted", name)
		}
		var ce *CheckError
		if !errors.As(err, &ce) {
			t.Errorf("%s: error %v is not a CheckError", name, err)
		}
	}
}

func TestOpenCheckedAcceptsAndReturnsAReader(t *testing.T) {
	dir := t.TempDir()
	h := put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: okNets(KindCountry)}.bytes(t))
	rd, err := OpenChecked(dir, FileName(KindCountry, h), KindCountry, CheckParams{})
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	if rd.Reader.Metadata.DatabaseType != "DBIP-Country-Lite" {
		t.Fatal("wrong reader")
	}
}

func TestOpenCheckedRefusesASymlinkAndAMissingFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenChecked(dir, "nope.mmdb", KindCountry, CheckParams{}); err == nil {
		t.Fatal("a missing file was accepted")
	}
	target := filepath.Join(t.TempDir(), "real.mmdb")
	if err := os.WriteFile(target, dbSpec{typ: "DBIP-Country-Lite", nets: okNets(KindCountry)}.bytes(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "link.mmdb")); err != nil {
		t.Skip("no symlinks here: " + err.Error())
	}
	if rd, err := OpenChecked(dir, "link.mmdb", KindCountry, CheckParams{}); err == nil {
		_ = rd.Close()
		t.Fatal("a link out of the directory was followed")
	}
}

func TestCheckNodeCountWithinThirtyPercent(t *testing.T) {
	for _, c := range []struct {
		active, next uint
		ok           bool
	}{
		{0, 5, true}, {1000, 700, true}, {1000, 1300, true}, {1000, 699, false}, {1000, 1301, false}, {1000, 0, false},
	} {
		err := CheckNodeCount(KindASN, c.active, c.next)
		if (err == nil) != c.ok {
			t.Errorf("active %d next %d: %v", c.active, c.next, err)
		}
		if err != nil {
			wantReason(t, err, ReasonSize)
		}
	}
}

func TestCheckErrorSaysNothingOfTheFile(t *testing.T) {
	err := refuse(KindCity, ReasonRecord)
	if got := err.Error(); got != "geoip: City file refused: record" {
		t.Fatalf("got %q", got)
	}
}

func TestCleanName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"Google LLC", "Google LLC"},
		{"Zürich", "Zürich"},
		{"نام‌ها", "نام‌ها"}, // a zero width non-joiner is a Persian letter join, not a bidi mark
		{"a\x00b", ""},
		{"line\nbreak", ""},
		{"tab\there", ""},
		{"x‮y", ""},
		{"x⁦y", ""},
		{"x‏y", ""},
		{"x؜y", ""},
		{"x y", ""},
		{"bad\xffutf8", ""},
		{"", ""},
	} {
		if got := CleanName(c.in); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
	long := strings.Repeat("a", 200)
	if got := CleanName(long); len(got) != 128 {
		t.Errorf("cut at %d bytes", len(got))
	}
	// A cut inside a two byte letter backs up to the boundary instead of leaving half of it.
	two := strings.Repeat("a", 127) + "é" + "tail"
	if got := CleanName(two); got != strings.Repeat("a", 127) {
		t.Errorf("cut inside a letter gave %q", got)
	}
}

// A real file has its IPv4 subtree reached by the iterator once more for every IPv4 alias, so the
// walk's bound must be well above the node count. A dense IPv4 file (alternating records, so no
// two neighbours merge) is the heaviest shape and must be accepted.
func TestCheckAcceptsADenseIPv4FileWithItsAliases(t *testing.T) {
	var nets []netRec
	for i := 0; i < 4000; i++ {
		rec := countryRec("US")
		if i%2 == 1 {
			rec = countryRec("CA")
		}
		nets = append(nets, netRec{fmt.Sprintf("%d.%d.%d.0/24", 20+i/256, i%256, i%7), rec})
	}
	b := dbSpec{typ: "DBIP-Country-Lite", nets: nets}.bytes(t)
	if err := checkBytes(t, b, KindCountry, CheckParams{}); err != nil {
		t.Fatalf("a dense file with aliases was refused: %v", err)
	}
}
