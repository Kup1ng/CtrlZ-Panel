package parse

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// run parses text and returns the entries as "name" (suffix) or "=name" (exact), sorted.
func run(t *testing.T, text string, spec Spec) ([]string, *Stats, error) {
	t.Helper()
	var got []string
	st, err := Parse(context.Background(), strings.NewReader(text), spec, func(e *Entry) error {
		s := e.Name.String()
		if e.Exact {
			s = "=" + s
		}
		got = append(got, s)
		return nil
	})
	sort.Strings(got)
	return got, st, err
}

func same(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("entries\n got  %v\n want %v", got, want)
	}
}

func hageziSpec() Spec {
	return Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 1 << 20, MaxEntries: 100,
		Header: source.Header{Required: []string{KeyLastModified, KeyVersion, KeyEntries}, DateForm: "hagezi"}}
}

func TestDomainsFormat(t *testing.T) {
	got, st, err := run(t, fixture(t, "hagezi.txt"), hageziSpec())
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"ads.example.com", "cdn.example.org", "tracker.example.net", "xn--bcher-kva.example", "xn--mgba3a4f16a.example"})
	if st.Lines != 5 || st.Names != 5 || st.Entries != 5 || st.Bad != 0 || st.ParseFails() {
		t.Fatalf("stats %+v", st)
	}
	stamps, err := st.Header.Stamps("hagezi", hageziSpec().Header.Required)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 11, 25, 7, 34, 0, 0, time.UTC); !stamps.Modified.Equal(want) || !stamps.Version.Equal(want) {
		t.Fatalf("stamps %+v", stamps)
	}
}

func TestDomainsExactAndShortNames(t *testing.T) {
	spec := Spec{Format: source.FormatDomains, Match: source.MatchExact, MaxBytes: 1 << 20}
	got, st, err := run(t, "# c\nfoo.example\ncom\n\nBAR.example.\n", spec)
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"=bar.example", "=foo.example"})
	if st.Drops[DropShort] != 1 {
		t.Fatalf("drops %v", st.Drops)
	}
	spec.AnySuffixOK = true
	got, _, _ = run(t, "gov\nfoo.example\n", spec)
	same(t, got, []string{"=foo.example", "=gov"})
}

func TestDomainsMalformedLinesAreCountedNotFatal(t *testing.T) {
	text := "good.example\n" +
		"bad name.example\n" + // a space
		"1.2.3.4\n" + // an IP address
		"[::1]\n" +
		"under_score.example\n" + // legal
		"a..b.example\n" + // empty label
		"exa$mple.com\n" +
		"123.456\n" + // a number is no TLD
		"\x00nul.example\n"
	got, st, err := run(t, text, Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"good.example", "under_score.example"})
	if st.Bad != 7 || st.Lines != 9 {
		t.Fatalf("stats %+v", st)
	}
	if !st.ParseFails() {
		t.Fatal("7 of 9 lines is a parse failure under 6.3")
	}
}

func TestParseRateRule(t *testing.T) {
	for _, c := range []struct {
		bad, lines int64
		fails      bool
	}{{5, 100, false}, {6, 100, true}, {6, 600, false}, {7, 600, true}, {0, 0, false}} {
		if got := (&Stats{Bad: c.bad, Lines: c.lines}).ParseFails(); got != c.fails {
			t.Errorf("%d of %d: %v", c.bad, c.lines, got)
		}
	}
}

func TestHostsFormat(t *testing.T) {
	spec := Spec{Format: source.FormatHosts, Match: source.MatchExact, MaxBytes: 1 << 20}
	got, st, err := run(t, fixture(t, "hosts.txt"), spec)
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"=ads.example.com", "=metrics.example.org", "=tracker.example.net"})
	if st.Drops[DropLocal] != 4 || st.Drops[DropRule] != 2 || st.Bad != 2 || st.Lines != 10 {
		t.Fatalf("stats %+v", st)
	}
}

func TestAdblockFormat(t *testing.T) {
	spec := Spec{Format: source.FormatAdblockDNS, Match: source.MatchSuffix, MaxBytes: 1 << 20, MaxEntries: 100,
		Header: source.Header{Required: []string{KeyTitle, KeyLastModified}, DateForm: "rfc3339"}}
	got, st, err := run(t, fixture(t, "adguard.txt"), spec)
	if err != nil {
		t.Fatal(err)
	}
	// unblocked, its child and the parent of an excepted name are out; strong stays because only an important exception
	// overrides an important rule; off is switched off by its badfilter.
	same(t, got, []string{"=exact.example.org", "ads.example.com", "cdn.example.com", "strong.example.net", "third.example.net", "tracker.example.net"})
	if st.Drops[DropException] != 3 || st.Drops[DropBadfilter] != 1 || st.Drops[DropRule] != 6 || st.Bad != 1 {
		t.Fatalf("stats %+v", st)
	}
	if st.Names != 10 || st.Entries != 6 || st.Lines != 21 {
		t.Fatalf("stats %+v", st)
	}
	stamps, err := st.Header.Stamps("rfc3339", spec.Header.Required)
	if err != nil || stamps.Modified.Year() != 2026 {
		t.Fatalf("stamps %+v %v", stamps, err)
	}
}

func TestAdblockExceptionRules(t *testing.T) {
	spec := Spec{Format: source.FormatAdblockDNS, MaxBytes: 1 << 20}
	cases := map[string]struct {
		in   string
		want []string
	}{
		"suffix exception removes suffix and exact entries under it": {"||a.example.com^\n|www.a.example.com^\n||b.example.com^\n@@||a.example.com^\n", []string{"b.example.com"}},
		"exact exception keeps what is under it":                     {"||a.example.com^\n||x.a.example.com^\n@@|a.example.com^\n", []string{"x.a.example.com"}},
		"exact exception removes a suffix entry that blocks it":      {"||example.com^\n@@|a.example.com^\n", nil},
		"an exact entry above an exception stays":                    {"|example.com^\n@@||a.example.com^\n", []string{"=example.com"}},
		"an exception with modifiers nobody reads still applies":     {"||a.example.com^\n@@||a.example.com^$client=1.2.3.4\n", nil},
		"an important exception overrides an important rule":         {"||a.example.com^$important\n@@||a.example.com^$important\n", nil},
		"a plain exception does not override an important rule":      {"||a.example.com^$important\n@@||a.example.com^\n", []string{"a.example.com"}},
		"badfilter names the exact rule":                             {"||a.example.com^$important\n||a.example.com^$badfilter\n", []string{"a.example.com"}},
		"badfilter of an exception brings the entry back":            {"||a.example.com^\n@@||a.example.com^\n@@||a.example.com^$badfilter\n", []string{"a.example.com"}},
		"a rule with a path is dropped":                              {"||a.example.com^$important,dnstype=A\n", nil},
	}
	for name, c := range cases {
		got, _, err := run(t, c.in, spec)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("%s: got %v want %v", name, got, c.want)
		}
	}
}

func TestRequiredHeaderAndCount(t *testing.T) {
	spec := hageziSpec()
	_, _, err := run(t, "# Version: 2026.1125.0734.25\na.example\n", spec)
	if CodeOf(err) != CodeHeader {
		t.Fatalf("missing header: %v", err)
	}
	text := strings.Replace(fixture(t, "hagezi.txt"), "Number of entries: 5", "Number of entries: 6", 1)
	if _, _, err := run(t, text, spec); CodeOf(err) != CodeCount {
		t.Fatalf("count: %v", err)
	}
	text = strings.Replace(fixture(t, "hagezi.txt"), "Number of entries: 5", "Number of entries: five", 1)
	if _, _, err := run(t, text, spec); CodeOf(err) != CodeCount {
		t.Fatalf("count word: %v", err)
	}
	// A header value that is not printable ASCII is stored as absent, so a required key with one is missing.
	text = strings.Replace(fixture(t, "hagezi.txt"), "Version: 2026.1125.0734.25", "Version: 2026é", 1)
	if _, _, err := run(t, text, spec); CodeOf(err) != CodeHeader {
		t.Fatalf("non-ASCII value: %v", err)
	}
	// Only the leading comment block is a header: a key in the middle of the file does not count.
	late := "a.example\n# Number of entries: 1\n# Version: 2026.1125.0734.25\n# Last modified: 25 Nov 2026 07:34 UTC\n"
	if _, _, err := run(t, late, spec); CodeOf(err) != CodeHeader {
		t.Fatalf("late header: %v", err)
	}
}

func TestStampRules(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	hdr := func(version, modified string) Header {
		c := newHeaderCollector()
		c.add([]byte("# Version: " + version))
		c.add([]byte("# Last modified: " + modified))
		return c.header()
	}
	keys := []string{KeyVersion, KeyLastModified}
	good, err := hdr("2026.1125.0734.25", "25 Nov 2026 07:34 UTC").Stamps("hagezi", keys)
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]Header{
		"version with another form":  hdr("v2.0", "25 Nov 2026 07:34 UTC"),
		"version of 31 February":     hdr("2026.0231.0734.25", "25 Nov 2026 07:34 UTC"),
		"version with minute 61":     hdr("2026.1125.0761.25", "25 Nov 2026 07:34 UTC"),
		"modified with another form": hdr("2026.1125.0734.25", "2026-11-25"),
		"modified without a zone":    hdr("2026.1125.0734.25", "25 Nov 2026 07:34"),
		"modified in another zone":   hdr("2026.1125.0734.25", "25 Nov 2026 07:34 CET"),
	} {
		if _, err := h.Stamps("hagezi", keys); CodeOf(err) != CodeStamp {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := CheckStamps(now, good, Stamps{}); err != nil {
		t.Fatal(err)
	}
	if err := CheckStamps(now, good, good); err != nil {
		t.Fatalf("an unchanged stamp is fine: %v", err)
	}
	ahead := Stamps{Version: now.Add(25 * time.Hour)}
	if CodeOf(CheckStamps(now, ahead, Stamps{})) != CodeStamp {
		t.Fatal("25 h ahead must fail")
	}
	if err := CheckStamps(now, Stamps{Version: now.Add(23 * time.Hour)}, Stamps{}); err != nil {
		t.Fatalf("23 h ahead is allowed: %v", err)
	}
	older := Stamps{Version: good.Version.Add(-time.Minute), Modified: good.Modified}
	if CodeOf(CheckStamps(now, older, good)) != CodeStamp {
		t.Fatal("older than the accepted must fail")
	}
	// A key the registry does not require is not read, so an upstream Version of another form cannot fail it.
	rf, err := hdr("2.0.0", "2026-11-25T09:31:06.000Z").Stamps("rfc3339", []string{KeyLastModified})
	if err != nil || rf.Modified.IsZero() || !rf.Version.IsZero() {
		t.Fatalf("%+v %v", rf, err)
	}
}

func TestLimits(t *testing.T) {
	spec := Spec{Format: source.FormatDomains, Match: source.MatchSuffix}
	// Bytes: the cap is on decompressed bytes while streaming.
	text := strings.Repeat("a.example\n", 100)
	spec.MaxBytes = int64(len(text))
	if _, _, err := run(t, text, spec); err != nil {
		t.Fatalf("exactly at the cap: %v", err)
	}
	spec.MaxBytes--
	if _, _, err := run(t, text, spec); CodeOf(err) != CodeTooLarge {
		t.Fatalf("one byte over: %v", err)
	}
	// Entries.
	spec.MaxBytes, spec.MaxEntries = 1<<20, 99
	if _, _, err := run(t, text, spec); CodeOf(err) != CodeTooLarge {
		t.Fatalf("entries: %v", err)
	}
	spec.MaxEntries = 100
	if _, _, err := run(t, text, spec); err != nil {
		t.Fatalf("exactly at max entries: %v", err)
	}
	// A line of 1,024 bytes is read, one of 1,025 is a bad line and costs nothing else.
	pad := func(n int) string { return "ok.example" + strings.Repeat(" ", n-len("ok.example")) }
	spec.MaxEntries = 0
	_, st, err := run(t, pad(1024)+"\n"+pad(1025)+"\n"+strings.Repeat("x", 100000)+"\nfine.example\n", spec)
	if err != nil {
		t.Fatal(err)
	}
	if st.Bad != 2 || st.Entries != 2 {
		t.Fatalf("stats %+v", st)
	}
	// The last line without a newline is read.
	got, _, _ := run(t, "a.example\nb.example", spec)
	same(t, got, []string{"a.example", "b.example"})
}

func TestGzipBombStopsAtTheCap(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	chunk := []byte(strings.Repeat("a.example\n", 1000))
	for i := 0; i < 500; i++ { // 5 MB of text from a few KB of gzip
		if _, err := zw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	zw.Close()
	if gz.Len() > 200<<10 {
		t.Fatalf("test input is not a bomb: %d bytes", gz.Len())
	}
	r, err := Gunzip(bytes.NewReader(gz.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	_, err = Parse(context.Background(), r, Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 1 << 20}, func(*Entry) error { n++; return nil })
	if CodeOf(err) != CodeTooLarge {
		t.Fatalf("got %v", err)
	}
	if n > 1<<20/10+1 {
		t.Fatalf("read past the cap: %d entries", n)
	}
	if _, err := Gunzip(strings.NewReader("not gzip at all")); CodeOf(err) != CodeRead {
		t.Fatalf("not gzip: %v", err)
	}
	// A truncated stream fails the source and does not hang.
	r, _ = Gunzip(bytes.NewReader(gz.Bytes()[:gz.Len()/2]))
	if _, err := Parse(context.Background(), r, Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 1 << 30}, func(*Entry) error { return nil }); CodeOf(err) != CodeRead {
		t.Fatalf("truncated: %v", err)
	}
}

func TestContextAndEmitErrorsStopTheParse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Parse(ctx, strings.NewReader("a.example\n"), Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 100}, func(*Entry) error { return nil })
	if CodeOf(err) != CodeTimeout {
		t.Fatalf("got %v", err)
	}
	boom := errors.New("boom")
	_, err = Parse(context.Background(), strings.NewReader("a.example\nb.example\n"), Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 100}, func(*Entry) error { return boom })
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	if _, err := Parse(context.Background(), strings.NewReader(""), Spec{Format: source.FormatMMDB}, nil); CodeOf(err) != CodeUnsupported {
		t.Fatalf("mmdb: %v", err)
	}
}

func TestKeyMatchesTheTableKey(t *testing.T) {
	var key [16]byte
	copy(key[:], "0123456789abcdef")
	var suffix, exact uint64
	_, err := Parse(context.Background(), strings.NewReader("a.example\n"), Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 100}, func(e *Entry) error {
		suffix = e.Key(key)
		e.Exact = true
		exact = e.Key(key)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if suffix&1 != 1 || exact&1 != 0 || suffix&^1 != exact {
		t.Fatalf("suffix %x exact %x: one hash, the low bit says the kind (SC 2.3)", suffix, exact)
	}
}

func TestChecksumFile(t *testing.T) {
	h := strings.Repeat("ab", 32)
	for name, c := range map[string]struct {
		in, file string
		ok       bool
	}{
		"hash and name":          {h + "  dlc.dat_plain.yml\n", "dlc.dat_plain.yml", true},
		"binary marker":          {h + " *domains.txt\n", "domains.txt", true},
		"hash alone":             {h + "\n", "domains.txt", true},
		"upper case":             {strings.ToUpper(h) + "  x\n", "x", true},
		"another file":           {h + "  other.txt\n", "domains.txt", false},
		"short":                  {h[:62] + "\n", "x", false},
		"not hex":                {strings.Repeat("zz", 32) + "\n", "x", false},
		"empty":                  {"", "x", false},
		"three fields":           {h + " a b\n", "a", false},
		"huge":                   {strings.Repeat("a", 5000), "x", false},
		"path in the name field": {h + "  dist/domains.txt\n", "domains.txt", true},
	} {
		_, err := Checksum([]byte(c.in), c.file)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLicenceTextAndPrintable(t *testing.T) {
	if err := CheckLicenceText([]byte("MIT License\n\nCopyright © 2026")); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"nul": []byte("a\x00b"), "latin1": {0xe9, 0x20}, "long": bytes.Repeat([]byte("a"), MaxLicenceText+1)} {
		if CodeOf(CheckLicenceText(b)) != CodeText {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := PrintableASCII("W/\"abc\"", 16); !ok {
		t.Error("an ETag is printable")
	}
	for _, s := range []string{"a\xffb", "tab\there", strings.Repeat("a", 17)} {
		if v, ok := PrintableASCII(s, 16); ok || v != "" {
			t.Errorf("%q kept", s)
		}
	}
}

// A seed corpus of hostile inputs for each format. go test runs the seeds; the fuzz run is on GitHub.
func FuzzParse(f *testing.F) {
	for _, n := range []string{"hagezi.txt", "hosts.txt", "adguard.txt"} {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b, uint8(0))
		f.Add(b, uint8(1))
		f.Add(b, uint8(2))
	}
	f.Add([]byte("||\n||^\n@@||^\n|^$\n$badfilter\n@@\n||a.b^$\n"), uint8(2))
	f.Add([]byte("0.0.0.0\n0.0.0.0 \n::\n\x00\x00\xff\n"), uint8(1))
	f.Add(bytes.Repeat([]byte("a"), 5000), uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, which uint8) {
		spec := Spec{Match: source.MatchSuffix, MaxBytes: 1 << 20, MaxEntries: 1000}
		spec.Format = []source.Format{source.FormatDomains, source.FormatHosts, source.FormatAdblockDNS}[int(which)%3]
		st, err := Parse(context.Background(), bytes.NewReader(data), spec, func(e *Entry) error {
			if e.Name.Labels() < 2 {
				t.Fatalf("a one-label entry got through")
			}
			return nil
		})
		if err == nil && (st.Entries > spec.MaxEntries || st.Bytes > spec.MaxBytes) {
			t.Fatalf("limits not held: %+v", st)
		}
	})
}
