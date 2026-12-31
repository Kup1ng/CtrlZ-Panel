package parse

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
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
	// The bare address is no bad line: it is dropped and counted on its own. The bracketed one is no address line.
	if st.Bad != 6 || st.Lines != 9 || st.Drops[DropAddress] != 1 {
		t.Fatalf("stats %+v", st)
	}
	if !st.ParseFails() {
		t.Fatal("6 of the 8 lines that are no address is a parse failure under 6.3")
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
		suffix = e.Key(&key)
		e.Exact = true
		exact = e.Key(&key)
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

// The readable spellings of an exception remove what upstream removes (S1-r1-9): an allow rule that the parser dropped would
// leave blocked what the list lets through, which is the one direction 6.2 forbids.
func TestAdblockExceptionSpellings(t *testing.T) {
	spec := Spec{Format: source.FormatAdblockDNS, MaxBytes: 1 << 20}
	for name, exc := range map[string]string{
		"a trailing end anchor":    "@@||api.tracker.example.com^|",
		"an end anchor, no caret":  "@@||api.tracker.example.com|",
		"a leading wildcard label": "@@||*.api.tracker.example.com^",
	} {
		got, st, err := run(t, "||tracker.example.com^\n||api.tracker.example.com^\n||x.api.tracker.example.com^\n||keep.example.net^\n"+exc+"\n", spec)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The suffix entry above the excepted name goes whole, as for any exception (6.2).
		if strings.Join(got, " ") != "keep.example.net" || st.UnreadExceptions != 0 {
			t.Errorf("%s: got %v, unread %d", name, got, st.UnreadExceptions)
		}
	}
	// An exception on a single label is applied: it only removes.
	got, _, err := run(t, "||a.example.org^\n||b.example.com^\n@@||org^\n", spec)
	if err != nil || strings.Join(got, " ") != "b.example.com" {
		t.Fatalf("single label exception: %v %v", got, err)
	}
}

// An exception that cannot be read fails the source and emits nothing: dropping it would block more than the list does.
func TestAdblockUnreadableExceptionFailsTheSource(t *testing.T) {
	spec := Spec{Format: source.FormatAdblockDNS, MaxBytes: 1 << 20}
	for name, exc := range map[string]string{
		"a wildcard over a top-level domain":     "@@||ads*.com^",
		"a wildcard at the end of the name":      "@@||ads.example.*^",
		"a wildcard and no end":                  "@@||ads*.example.com",
		"a wildcard beside a byte no name holds": "@@||ads*.example.com/path^",
		"a regular expression":                   "@@/ads[0-9]+/",
		"no bar and no end":                      "@@example.com",
		"no bar over a top-level domain":         "@@.com^",
		"a name that is not valid":               "@@||bad name.example.com^",
		"a port":                                 "@@||a.example.com:8080^",
		"no separator (a prefix match upstream)": "@@||a.example.com",
		"a single bar and no separator":          "@@|a.example.com",
	} {
		emitted := 0
		st, err := Parse(context.Background(), strings.NewReader("||a.example.com^\n"+exc+"\n"), spec, func(*Entry) error { emitted++; return nil })
		if CodeOf(err) != CodeException || emitted != 0 || st.UnreadExceptions != 1 {
			t.Errorf("%s: code %q, emitted %d, unread %d", name, CodeOf(err), emitted, st.UnreadExceptions)
		}
	}
	// A blocking rule that cannot be read is only dropped, as before.
	if _, st, err := run(t, "||a.example.com^\n||ads*.example.com^\n/re/\n", spec); err != nil || st.Drops[DropRule] != 2 {
		t.Fatalf("blocking rules: %v %+v", err, st)
	}
}

// The exception index is bounded by the rules, not by the depth of their names (S1-r1-1, S1-r1-7): 20,000 exceptions of 100
// labels each used to put about two million parents into two maps, hundreds of megabytes for 4 MB of input.
func TestAdblockExceptionIndexIsBoundedByTheRules(t *testing.T) {
	const n = 20000
	deep := strings.Repeat("a.", 100)
	var sb strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "@@||%st%06d.example^$important\n", deep, i)
	}
	sb.WriteString("||t000007.example^\n||example^\n||" + deep + "t000007.example^$important\n||keep.example.net^\n")
	text := sb.String()
	spec := Spec{Format: source.FormatAdblockDNS, MaxBytes: int64(len(text)) + 1}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, _, err := run(t, text, spec)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	// "||t000007.example^" is above a deep name and goes; "||example^" is a single label and is dropped as short; the important
	// rule is under an important exception and goes. Only keep.example.net stays.
	if strings.Join(got, " ") != "keep.example.net" {
		t.Fatalf("got %v", got)
	}
	// Reading a 200-byte name costs about 4 KB in the name package; the old index added two maps of 100 parents each, about
	// 16 KB more a line. 8 KB a line tells the two apart with room on both sides.
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 8000*n {
		t.Fatalf("the parse allocated %d bytes for %d exceptions", spent, n)
	}
}

// The four files of New Domains share the limits of 14 as one source (S1-r1-4, S1-r1-8): 384 MiB and the entries of the
// largest mode together, and the first file alone is held to Last Week's maximum.
func TestSpecForFilesGivesTheFilesOneBudget(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, ok := reg.Get("hagezi-nrd")
	if !ok {
		t.Fatal("no hagezi-nrd")
	}
	specs := SpecForFiles(s)
	if len(specs) != 4 {
		t.Fatalf("%d specs", len(specs))
	}
	if specs[0].MaxEntries != s.ExpectModes["last_week"].Max || specs[1].MaxEntries != s.ExpectModes["last_month"].Max {
		t.Fatalf("per-file entry limits: %d %d", specs[0].MaxEntries, specs[1].MaxEntries)
	}
	for i := range specs {
		if specs[i].Budget == nil || specs[i].Budget != specs[0].Budget {
			t.Fatalf("file %d does not share the budget", i)
		}
	}
	if got := specs[0].Budget.bytes.Load(); got != s.MaxBytes {
		t.Fatalf("byte budget %d, max_bytes %d", got, s.MaxBytes)
	}
	if got := specs[0].Budget.entries.Load(); got != s.ExpectModes["last_month"].Max {
		t.Fatalf("entry budget %d", got)
	}
	// A source of one file has no budget.
	one, _ := reg.Get("hagezi/pro")
	if sp := SpecForFiles(one); len(sp) != 1 || sp[0].Budget != nil {
		t.Fatalf("one file: %+v", sp)
	}
}

func TestBudgetStopsTheFilesTogether(t *testing.T) {
	file := "a1.example\na2.example\na3.example\n"
	mk := func(b *Budget) Spec {
		return Spec{Format: source.FormatDomains, Match: source.MatchSuffix, MaxBytes: 1 << 20, MaxEntries: 100, Budget: b}
	}
	// Each file is within its own limits; the second goes over the entries of the source.
	b := NewBudget(1<<20, 5)
	if _, _, err := run(t, file, mk(b)); err != nil {
		t.Fatalf("first file: %v", err)
	}
	if _, _, err := run(t, file, mk(b)); CodeOf(err) != CodeTooLarge {
		t.Fatalf("second file over the entries: %v", err)
	}
	// The same for bytes.
	b = NewBudget(int64(len(file))+4, 100)
	if _, _, err := run(t, file, mk(b)); err != nil {
		t.Fatalf("first file: %v", err)
	}
	if _, _, err := run(t, file, mk(b)); CodeOf(err) != CodeTooLarge {
		t.Fatalf("second file over the bytes: %v", err)
	}
}

// An allow rule with no separator is a prefix match upstream: it lets example.com.tr through too. A suffix exception would
// leave that name blocked, so the rule fails the source instead of being read short (S1-r2-3).
func TestAdblockPrefixExceptionIsNotReadAsSuffix(t *testing.T) {
	spec := Spec{Format: source.FormatAdblockDNS, MaxBytes: 1 << 20}
	for _, exc := range []string{"@@||example.com", "@@|example.com", "@@||example"} {
		emitted := 0
		st, err := Parse(context.Background(), strings.NewReader("||example.com.tr^\n||example.community^\n"+exc+"\n"), spec, func(*Entry) error { emitted++; return nil })
		if CodeOf(err) != CodeException || emitted != 0 || st.UnreadExceptions != 1 {
			t.Errorf("%s: code %q, emitted %d, unread %d", exc, CodeOf(err), emitted, st.UnreadExceptions)
		}
	}
}

// An allow rule that is too long to read is still an allow rule: dropping it as a bad line would leave blocked what upstream
// lets through (S1-r2-1). A long blocking rule stays an ordinary bad line.
func TestAdblockOverLongExceptionFailsTheSource(t *testing.T) {
	spec := Spec{Format: source.FormatAdblockDNS, MaxBytes: 1 << 20}
	long := "@@||cdn.example.com^$domain=" + strings.Repeat("a.com|", 200)
	if len(long) < 1100 {
		t.Fatalf("test line is %d bytes", len(long))
	}
	emitted := 0
	st, err := Parse(context.Background(), strings.NewReader("||cdn.example.com^\n"+long+"\n"), spec, func(*Entry) error { emitted++; return nil })
	if CodeOf(err) != CodeException || emitted != 0 || st.UnreadExceptions != 1 || st.Bad != 1 {
		t.Fatalf("code %q, emitted %d, %+v", CodeOf(err), emitted, st)
	}
	// Leading blanks do not hide it, and a long line that is no exception is only Bad.
	if _, err := Parse(context.Background(), strings.NewReader("  "+long+"\n"), spec, func(*Entry) error { return nil }); CodeOf(err) != CodeException {
		t.Fatalf("indented: %v", err)
	}
	got, st, err := run(t, "||keep.example.net^\n||x.example.com^$domain="+strings.Repeat("a.com|", 200)+"\n", spec)
	if err != nil || st.UnreadExceptions != 0 || st.Bad != 1 || strings.Join(got, " ") != "keep.example.net" {
		t.Fatalf("long blocking rule: %v %v %+v", got, err, st)
	}
}

// An allow rule for an address can remove nothing, because no entry is an address; it is counted as a dropped rule and the
// source is not held for it (S1-r2-2).
func TestAdblockExceptionOnAnAddressIsDropped(t *testing.T) {
	spec := Spec{Format: source.FormatAdblockDNS, MaxBytes: 1 << 20}
	got, st, err := run(t, "||a.example.com^\n@@||1.1.1.1^\n@@||192.168.0.1^$important\n@@||::1^\n@@||example.123^\n", spec)
	if err != nil || st.UnreadExceptions != 0 || st.Drops[DropRule] != 4 || strings.Join(got, " ") != "a.example.com" {
		t.Fatalf("%v %v %+v", got, err, st)
	}
}

// The over-long check uses the blank set of the short-line path and reads across read chunks, so a form feed, a no-break
// space or thousands of leading blanks do not turn an unreadable allow rule into a plain bad line (S1-r3-1).
func TestAdblockOverLongExceptionBlankPrefixes(t *testing.T) {
	spec := Spec{Format: source.FormatAdblockDNS, MaxBytes: 1 << 20}
	rule := "@@||cdn.example.com^$domain=" + strings.Repeat("a.com|", 200)
	prefixes := map[string]string{
		"form feed":          "\f",
		"vertical tab":       "\v",
		"no-break space":     "\u00a0",
		"next line":          "\u0085",
		"5000 spaces":        strings.Repeat(" ", 5000),
		"4095 spaces + nbsp": strings.Repeat(" ", 4095) + "\u00a0", // the two-byte blank straddles the chunk edge
		"4095 spaces + @":    strings.Repeat(" ", 4095),            // the first "@" ends one chunk, the second starts the next
	}
	for name, pre := range prefixes {
		_, err := Parse(context.Background(), strings.NewReader(pre+rule+"\n"), spec, func(*Entry) error { return nil })
		if CodeOf(err) != CodeException {
			t.Errorf("%s: code %q", name, CodeOf(err))
		}
	}
	// A long blocking rule behind the same blanks is still only a bad line, and so is a lone "@" line.
	for _, line := range []string{
		strings.Repeat(" ", 5000) + "||x.example.com^$domain=" + strings.Repeat("a.com|", 200),
		"\f@" + strings.Repeat("x", 1200),
	} {
		_, st, err := run(t, line+"\n", spec)
		if err != nil || st.UnreadExceptions != 0 || st.Bad != 1 {
			t.Errorf("blocking line: %v %+v", err, st)
		}
	}
}
