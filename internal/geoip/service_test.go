package geoip

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// laterFake records the closes the service schedules, so a test fires them by hand.
type laterFake struct {
	delays []time.Duration
	fns    []io.Closer
}

func (l *laterFake) retire(d time.Duration, c io.Closer) {
	l.delays = append(l.delays, d)
	l.fns = append(l.fns, c)
}

func (l *laterFake) fire() {
	for _, c := range l.fns {
		_ = c.Close()
	}
	l.fns = nil
}

func newSvc(t *testing.T, dir string) (*Service, *laterFake) {
	t.Helper()
	l := &laterFake{}
	s := New(Options{Dir: dir, Retire: l.retire})
	t.Cleanup(func() { s.Close(); l.fire() })
	return s, l
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestLookupGivesEachFieldOnlyWhenOneRecordCoversThePrefix(t *testing.T) {
	dir := t.TempDir()
	goodSet(t, dir)
	s, _ := newSvc(t, dir)

	got := s.Lookup(pfx("8.8.8.0/24"))
	want := Info{Country: "US", City: "Mountain View", ASN: 15169, Org: "Google LLC"}
	if got != want {
		t.Fatalf("got %+v", got)
	}
	if got := s.Lookup(pfx("8.8.8.77/32")); got != want {
		t.Fatalf("a host inside the record: %+v", got)
	}
	if got := s.Lookup(pfx("8.8.8.128/25")); got != want {
		t.Fatalf("a narrower prefix: %+v", got)
	}
	// A wider prefix is not covered by one record, so every field is empty.
	for _, p := range []string{"8.8.8.0/23", "8.8.0.0/16", "0.0.0.0/0", "::/0"} {
		if got := s.Lookup(pfx(p)); got != (Info{}) {
			t.Errorf("%s: %+v", p, got)
		}
	}
	// An address with no record, in either family.
	for _, p := range []string{"9.9.9.0/24", "2001:db8::/32"} {
		if got := s.Lookup(pfx(p)); got != (Info{}) {
			t.Errorf("%s: %+v", p, got)
		}
	}
	// IPv6, and a country with its own file that is wider than the city's record.
	if got := s.Lookup(pfx("2a00:1450:4001::/48")); got.City != "Dublin" || got.Country != "" {
		t.Errorf("v6: %+v", got)
	}
	if got := s.Lookup(pfx("91.99.5.0/24")); got.Country != "IR" || got.City != "" || got.ASN != 0 {
		t.Errorf("a country alone: %+v", got)
	}
	// An IPv4-mapped IPv6 prefix is looked up as the IPv4 one; one wider than the mapping is unknown.
	if got := s.Lookup(pfx("::ffff:8.8.8.0/120")); got != want {
		t.Errorf("mapped: %+v", got)
	}
	if got := s.Lookup(pfx("::ffff:0:0/80")); got != (Info{}) {
		t.Errorf("wide mapped: %+v", got)
	}
	if got := s.Lookup(netip.Prefix{}); got != (Info{}) {
		t.Errorf("zero prefix: %+v", got)
	}
}

func TestLookupSplitRecordsDoNotCoverTheWholePrefix(t *testing.T) {
	dir := t.TempDir()
	a := Active{
		City: put(t, dir, KindCity, dbSpec{typ: "DBIP-City-Lite", nets: []netRec{
			{"8.8.8.0/25", cityRec("North", "US")}, {"8.8.8.128/25", cityRec("South", "US")},
		}}.bytes(t)),
		Country: put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: okNets(KindCountry)}.bytes(t)),
		ASN:     put(t, dir, KindASN, dbSpec{typ: "DBIP-ASN-Lite", nets: okNets(KindASN)}.bytes(t)),
	}
	writeActive(t, dir, a)
	s, _ := newSvc(t, dir)
	// The /24 is two city records, so there is no one city for it; the country and the ASN are one record.
	got := s.Lookup(pfx("8.8.8.0/24"))
	if got.City != "" || got.Country != "US" || got.ASN != 15169 {
		t.Fatalf("%+v", got)
	}
	if got := s.Lookup(pfx("8.8.8.0/25")); got.City != "North" {
		t.Fatalf("%+v", got)
	}
}

func TestLookupNamesAreBoundedAndCleaned(t *testing.T) {
	dir := t.TempDir()
	a := Active{
		City: put(t, dir, KindCity, dbSpec{typ: "DBIP-City-Lite", nets: []netRec{
			{"1.0.0.0/24", cityRec(strings.Repeat("c", 300), "US")}, // over maxsize 256
			{"2.0.0.0/24", cityRec("Evil‮name", "US")},              // bidi
			{"3.0.0.0/24", cityRec(strings.Repeat("d", 200), "US")}, // cut at 128
			{"4.0.0.0/24", cityRec("Bad\xffUTF", "US")},             // not UTF-8
			{"5.0.0.0/24", cityRec("Ok", "US")},
		}}.bytes(t)),
		Country: put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{
			{"1.0.0.0/24", countryRec("USA")}, // longer than maxsize 2
			{"5.0.0.0/24", countryRec("us")},  // not capitals
			{"6.0.0.0/24", countryRec("DE")},
		}}.bytes(t)),
		ASN: put(t, dir, KindASN, dbSpec{typ: "DBIP-ASN-Lite", nets: []netRec{
			{"1.0.0.0/24", asnRec(64500, strings.Repeat("o", 300))}, // the number survives, the name does not
			{"2.0.0.0/24", asnRec(64501, "Org⁧x")},
			{"3.0.0.0/24", asnRec(64502, strings.Repeat("é", 100))}, // 200 bytes, cut on a letter
		}}.bytes(t)),
	}
	writeActive(t, dir, a)
	s, _ := newSvc(t, dir)
	checks := []struct {
		p    string
		want Info
	}{
		{"1.0.0.0/24", Info{ASN: 64500}},
		{"2.0.0.0/24", Info{ASN: 64501}},
		{"3.0.0.0/24", Info{City: strings.Repeat("d", 128), ASN: 64502, Org: strings.Repeat("é", 64)}},
		{"4.0.0.0/24", Info{}},
		{"5.0.0.0/24", Info{City: "Ok"}},
		{"6.0.0.0/24", Info{Country: "DE"}},
	}
	for _, c := range checks {
		if got := s.Lookup(pfx(c.p)); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.p, got, c.want)
		}
	}
}

func TestMissingFilesGiveEmptyValues(t *testing.T) {
	// No directory, an empty one, and active.json that names nothing present.
	s, _ := newSvc(t, filepath.Join(t.TempDir(), "absent"))
	if got := s.Lookup(pfx("8.8.8.0/24")); got != (Info{}) {
		t.Fatalf("%+v", got)
	}
	if s.NetworkName(15169) != "15169" {
		t.Fatal("an unknown number must show as itself")
	}
	dir := t.TempDir()
	s2, _ := newSvc(t, dir)
	if got := s2.Lookup(pfx("8.8.8.0/24")); got != (Info{}) {
		t.Fatalf("%+v", got)
	}
	h := strings.Repeat("a", 64)
	writeActive(t, dir, Active{City: h, Country: h, ASN: h})
	if s2.Reload() {
		// Nothing opened, so the pass has nothing to store beyond the empty first snapshot.
		t.Log("snapshot replaced by an equal empty one")
	}
	if got := s2.Lookup(pfx("8.8.8.0/24")); got != (Info{}) {
		t.Fatalf("%+v", got)
	}
	// One of the three missing: the three become active together (10.1), so nothing is served
	// from the two that are there.
	goodDir := t.TempDir()
	a := goodSet(t, goodDir)
	if err := os.Remove(filepath.Join(goodDir, FileName(KindCity, a.City))); err != nil {
		t.Fatal(err)
	}
	s3, _ := newSvc(t, goodDir)
	if got := s3.Lookup(pfx("8.8.8.0/24")); got != (Info{}) {
		t.Fatalf("a partial set was served: %+v", got)
	}
}

func TestAPassThatOpensOnlySomeOfTheThreeChangesNothing(t *testing.T) {
	dir := t.TempDir()
	goodSet(t, dir)
	s, l := newSvc(t, dir)
	// A new Country file that is good and an ASN file that is missing: the old set stays whole,
	// the old Country answers and the new one is not kept open.
	a := Active{
		City:    oldHash(t, dir, KindCity),
		Country: put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{{"8.8.8.0/24", countryRec("CA")}}}.bytes(t)),
		ASN:     strings.Repeat("b", 64),
	}
	writeActive(t, dir, a)
	if s.Reload() {
		t.Fatal("a partial set replaced the one in use")
	}
	if got := s.Lookup(pfx("8.8.8.0/24")); got.Country != "US" || got.ASN != 15169 || got.City != "Mountain View" {
		t.Fatalf("%+v", got)
	}
	if len(l.fns) != 0 {
		t.Fatal("a close was scheduled for a reader that was not replaced")
	}
	// Once the missing file is there the next pass takes all three.
	a.ASN = put(t, dir, KindASN, dbSpec{typ: "DBIP-ASN-Lite", nets: []netRec{{"8.8.8.0/24", asnRec(64500, "Example")}}}.bytes(t))
	writeActive(t, dir, a)
	if !s.Reload() {
		t.Fatal("the complete set was not taken")
	}
	if got := s.Lookup(pfx("8.8.8.0/24")); got.Country != "CA" || got.ASN != 64500 {
		t.Fatalf("%+v", got)
	}
}

func TestSwapAndTheDelayedClose(t *testing.T) {
	dir := t.TempDir()
	goodSet(t, dir)
	s, l := newSvc(t, dir)
	oldSnap := s.cur.Load()
	if s.Lookup(pfx("8.8.8.0/24")).Country != "US" {
		t.Fatal("first set not read")
	}
	if s.Reload() {
		t.Fatal("an unchanged active.json must change nothing")
	}
	if len(l.fns) != 0 {
		t.Fatal("nothing should be scheduled yet")
	}

	// A new month: the country of 8.8.8.0/24 is now CA.
	next := Active{
		City:    oldHash(t, dir, KindCity),
		Country: put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{{"8.8.8.0/24", countryRec("CA")}}}.bytes(t)),
		ASN:     oldHash(t, dir, KindASN),
	}
	writeActive(t, dir, next)
	if !s.Reload() {
		t.Fatal("a new file must replace the set")
	}
	if got := s.Lookup(pfx("8.8.8.0/24")); got.Country != "CA" || got.City != "Mountain View" {
		t.Fatalf("after the swap: %+v", got)
	}
	// The readers that did not change are the same ones; only the replaced one is retired.
	if len(l.fns) != 1 || l.delays[0] != DefaultCloseDelay {
		t.Fatalf("scheduled %d closes with delays %v", len(l.fns), l.delays)
	}
	// Until the close fires the old reader still answers, so a lookup that began on it finishes.
	var rec countryRecord
	res := oldSnap.country.r.Reader.Lookup(netip.MustParseAddr("8.8.8.0"))
	if err := res.Decode(&rec); err != nil || rec.Country.Code != "US" {
		t.Fatalf("old reader closed early: %v %q", err, rec.Country.Code)
	}
	l.fire()
	if err := oldSnap.country.r.Reader.Lookup(netip.MustParseAddr("8.8.8.0")).Decode(&rec); err == nil {
		t.Fatal("the old reader was not closed")
	}
	if got := s.Lookup(pfx("8.8.8.0/24")); got.Country != "CA" {
		t.Fatalf("closing the old reader hurt the new one: %+v", got)
	}
}

func oldHash(t *testing.T, dir string, k Kind) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, ActiveFile))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseActive(b)
	if err != nil {
		t.Fatal(err)
	}
	return a.Hash(k)
}

func TestABrokenNewFileLeavesTheSetInUse(t *testing.T) {
	dir := t.TempDir()
	goodSet(t, dir)
	s, l := newSvc(t, dir)

	cases := map[string][]byte{
		"garbage":    []byte(strings.Repeat("not an mmdb ", 50)),
		"wrong type": dbSpec{typ: "DBIP-City-Lite", nets: okNets(KindCity)}.bytes(t),
		"ip v4 only": dbSpec{typ: "DBIP-Country-Lite", ipVersion: 4, nets: []netRec{{"8.8.8.0/24", countryRec("DE")}}}.bytes(t),
		"cut in half": func() []byte {
			b := dbSpec{typ: "DBIP-Country-Lite", nets: okNets(KindCountry)}.bytes(t)
			return b[:len(b)/2]
		}(),
	}
	for name, b := range cases {
		a := Active{City: oldHash(t, dir, KindCity), Country: put(t, dir, KindCountry, b), ASN: oldHash(t, dir, KindASN)}
		writeActive(t, dir, a)
		s.Reload()
		if got := s.Lookup(pfx("8.8.8.0/24")); got.Country != "US" || got.City != "Mountain View" {
			t.Errorf("%s: the set in use was lost: %+v", name, got)
		}
		if len(l.fns) != 0 {
			t.Errorf("%s: a close was scheduled for a reader that was not replaced", name)
		}
	}
	// A hostile active.json is the same: nothing changes.
	for _, body := range []string{`{}`, `not json`, `{"city":"x","country":"y","asn":"z"}`, strings.Repeat(" ", 2000)} {
		if err := os.WriteFile(filepath.Join(dir, ActiveFile), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		s.Reload()
		if got := s.Lookup(pfx("8.8.8.0/24")); got.Country != "US" {
			t.Errorf("active.json %q lost the set: %+v", body, got)
		}
	}
	if err := os.Remove(filepath.Join(dir, ActiveFile)); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	if got := s.Lookup(pfx("8.8.8.0/24")); got.Country != "US" {
		t.Errorf("a missing active.json lost the set: %+v", got)
	}
}

func TestNetworkNamesFollowTheASNFile(t *testing.T) {
	dir := t.TempDir()
	a := goodSet(t, dir)
	s, _ := newSvc(t, dir)
	if s.NetworkName(15169) != "15169" {
		t.Fatal("no names file yet: the number is the name")
	}
	var buf bytes.Buffer
	if err := WriteNames(&buf, []NameRow{{15169, "Google LLC"}, {13335, "Cloudflare, Inc."}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, NamesFileName(a.ASN)), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	// The importer writes the names after the ASN file, so a pass finds them later.
	if !s.Reload() {
		t.Fatal("the names file should be picked up")
	}
	if s.NetworkName(15169) != "Google LLC" || s.NetworkName(13335) != "Cloudflare, Inc." || s.NetworkName(1) != "1" {
		t.Fatal("names wrong")
	}
	// NetworkLookup tells a name from the number that stands in for one: the statistics list leaves the label empty for the second.
	if n, ok := s.NetworkLookup(15169); !ok || n != "Google LLC" {
		t.Fatalf("a named number: %q %v", n, ok)
	}
	if n, ok := s.NetworkLookup(1); ok || n != "" {
		t.Fatalf("an unnamed number came back as %q %v", n, ok)
	}
	// A damaged names file is refused and the pages show numbers.
	dir2 := t.TempDir()
	a2 := goodSet(t, dir2)
	if err := os.WriteFile(filepath.Join(dir2, NamesFileName(a2.ASN)), []byte("15169\tGoogle\n15169\tAgain\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s2, _ := newSvc(t, dir2)
	if s2.NetworkName(15169) != "15169" {
		t.Fatal("a refused names file was used")
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	s, _ := newSvc(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Run(ctx) // returns at once; a hang would fail the test by its timeout
}

func TestCloseMakesLookupsEmpty(t *testing.T) {
	dir := t.TempDir()
	goodSet(t, dir)
	s, l := newSvc(t, dir)
	snap := s.cur.Load()
	s.Close()
	if got := s.Lookup(pfx("8.8.8.0/24")); got != (Info{}) {
		t.Fatalf("%+v", got)
	}
	if s.Reload() {
		t.Fatal("a closed service reloaded")
	}
	// A request that was inside Lookup when the service closed still reads its mapping: the
	// readers close after the delay, like a replaced one, and not at once.
	if len(l.fns) != 3 || l.delays[0] != DefaultCloseDelay {
		t.Fatalf("scheduled %d closes with delays %v", len(l.fns), l.delays)
	}
	var rec countryRecord
	if err := snap.country.r.Reader.Lookup(netip.MustParseAddr("8.8.8.0")).Decode(&rec); err != nil || rec.Country.Code != "US" {
		t.Fatalf("a reader closed with the service, not after the delay: %v", err)
	}
}

func TestParseActiveRefusesAnythingButThreeHashes(t *testing.T) {
	h := strings.Repeat("0", 64)
	ok := `{"city":"` + h + `","country":"` + h + `","asn":"` + h + `"}`
	if _, err := ParseActive([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"extra key":     `{"city":"` + h + `","country":"` + h + `","asn":"` + h + `","x":"1"}`,
		"trailing":      ok + ` {}`,
		"upper case":    `{"city":"` + strings.ToUpper(strings.Repeat("a", 64)) + `","country":"` + h + `","asn":"` + h + `"}`,
		"short":         `{"city":"abc","country":"` + h + `","asn":"` + h + `"}`,
		"path":          `{"city":"../` + h[:61] + `","country":"` + h + `","asn":"` + h + `"}`,
		"missing":       `{"city":"` + h + `","country":"` + h + `"}`,
		"over a KiB":    ok + strings.Repeat(" ", 1100),
		"not an object": `[]`,
	} {
		if _, err := ParseActive([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if FileName(KindCity, "../x") != "" || FileName(Kind("Other"), h) != "" || NamesFileName("x") != "" {
		t.Fatal("a name was built from something that is not a hash")
	}
}

// Size is the length of the file the reader has open, for the file table of the admin page, and 0 for a kind that is not open.
func TestSizeIsTheLengthOfTheOpenFile(t *testing.T) {
	dir := t.TempDir()
	a := goodSet(t, dir)
	s, _ := newSvc(t, dir)
	for _, k := range []Kind{KindCity, KindCountry, KindASN} {
		st, err := os.Stat(filepath.Join(dir, FileName(k, a.Hash(k))))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Size(k); got != st.Size() || got == 0 {
			t.Errorf("%s: size %d, file %d", k, got, st.Size())
		}
	}
	if got := s.Size(Kind("Other")); got != 0 {
		t.Errorf("an unknown kind has size %d", got)
	}
	empty, _ := newSvc(t, filepath.Join(t.TempDir(), "absent"))
	if got := empty.Size(KindCity); got != 0 {
		t.Errorf("a service with no files has size %d", got)
	}
}
