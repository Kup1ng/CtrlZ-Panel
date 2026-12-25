package base

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
)

var now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

const servicesJSON = `[
 {"slug":"google","wire_id":1,"category":"tools","name_en":"Google","name_fa":"گوگل","name_fa_reviewed":true,"source":"v2fly","license":"MIT",
  "geosite":["google"],"aliases":["google"],"single_reviewed":true,
  "domains":[{"pattern":"google.com","kind":"domain","source":"v2fly","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]},
 {"slug":"gmail","wire_id":2,"category":"tools","name_en":"Gmail","name_fa":"جیمیل","source":"v2fly","license":"MIT","geosite":["gmail"],"single_reviewed":true,
  "domains":[{"pattern":"gmail.com","kind":"domain","source":"v2fly","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]},
 {"slug":"digikala","wire_id":4,"category":"shop","name_en":"Digikala","name_fa":"دیجی‌کالا","source":"own","license":"MIT","iranian":true,"single_reviewed":true,
  "domains":[{"pattern":"digikala.com","kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}},
             {"pattern":"digikala.ir","kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]}
]`

func fixture() Files {
	return Files{
		FileServices:       []byte(servicesJSON),
		FileLosses:         []byte("# slug reason\nold-service closed in 2026\n"),
		FileNoRedirect:     []byte("domain example-bank.com filtered-in-iran\nhost api.example-pay.com\n"),
		FileNoRedirectDeny: []byte("sanctions.example\n"),
		FileProtected:      []byte("shaparak.ir\nbank.example\n"),
		FileSentinels:      []byte("sentinels:\n  - host: google.com\n    services: [google]\n"),
		FileDenylist:       []byte("cdn.example\n"),
		FileParents:        []byte("google.com\n"),
		FileRewrites: []byte(`[{"kind":"safe_search","name":"www.google.com","target":"forcesafesearch.google.com"},
		                       {"kind":"youtube","name":"www.youtube.com","target":"restrict.youtube.com"}]`),
		FileCommon:     []byte("apple.com\n"),
		FileGovernment: []byte("gov.example\n"),
		FileClickbait:  []byte("clickbait.example\n"),
		FileDrugs:      []byte("drugs.example\n"),
	}
}

func parsed(t *testing.T, f Files) *Base {
	t.Helper()
	b, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func judge(t *testing.T, f Files, lab bool) Judgement {
	t.Helper()
	return Judge(JudgeInput{Base: parsed(t, f), Now: now, Lab: lab})
}

func failed(j Judgement) map[string]bool {
	out := map[string]bool{}
	for _, l := range j.Lines {
		if l.Failed() {
			out[l.ID] = true
		}
	}
	return out
}

func TestTarRoundTripIsDeterministic(t *testing.T) {
	a, err := WriteTar(fixture())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := WriteTar(fixture())
	if !bytes.Equal(a, b) {
		t.Fatal("two packs of one base differ: the revision's SHA-256 would not be stable")
	}
	got, err := ReadTar(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range fixture() {
		if !bytes.Equal(got[n], want) {
			t.Fatalf("%s changed in the round trip", n)
		}
	}
}

func rawTar(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, h := range entries {
		h := h
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(make([]byte, h.Size)); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func TestReadTarRefusals(t *testing.T) {
	cases := map[string][]byte{
		"unknown name":    rawTar(t, tar.Header{Name: "evil.sh", Typeflag: tar.TypeReg}),
		"a path":          rawTar(t, tar.Header{Name: "../services.json", Typeflag: tar.TypeReg}),
		"a symbolic link": rawTar(t, tar.Header{Name: FileServices, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}),
		"a directory":     rawTar(t, tar.Header{Name: "base/", Typeflag: tar.TypeDir}),
		"twice":           rawTar(t, tar.Header{Name: FileDrugs, Typeflag: tar.TypeReg}, tar.Header{Name: FileDrugs, Typeflag: tar.TypeReg}),
		"not gzip":        []byte("plain text"),
	}
	for name, raw := range cases {
		if _, err := ReadTar(bytes.NewReader(raw)); !errors.Is(err, ErrBase) {
			t.Errorf("%s: err = %v, want ErrBase", name, err)
		}
	}
}

func TestReadTarStopsABombWhileItStreams(t *testing.T) {
	// 65 MiB of zeros packs to a few dozen KiB: the packed bound cannot stop it, the unpacked one must.
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	tw := tar.NewWriter(zw)
	size := int64(limitUnpacked + 1<<20)
	_ = tw.WriteHeader(&tar.Header{Name: FileDrugs, Typeflag: tar.TypeReg, Size: size})
	chunk := make([]byte, 1<<20)
	for n := int64(0); n < size; n += int64(len(chunk)) {
		_, _ = tw.Write(chunk)
	}
	_ = tw.Close()
	_ = zw.Close()
	if _, err := ReadTar(&buf); !errors.Is(err, ErrBase) {
		t.Fatalf("err = %v, want ErrBase", err)
	}
}

func TestReadFSIsClosed(t *testing.T) {
	ok := fstest.MapFS{FileServices: {Data: []byte("[]")}, FileDrugs: {Data: []byte("x.example\n")}}
	if _, err := ReadFS(ok); err != nil {
		t.Fatal(err)
	}
	for name, fsys := range map[string]fstest.MapFS{
		"unknown file": {"notes.txt": {Data: []byte("x")}},
		"a directory":  {"sub/services.json": {Data: []byte("[]")}},
	} {
		if _, err := ReadFS(fsys); !errors.Is(err, ErrBase) {
			t.Errorf("%s: err = %v, want ErrBase", name, err)
		}
	}
}

func TestParseRefusesWhatIsNotTheShape(t *testing.T) {
	for name, mutate := range map[string]func(Files){
		"no services":        func(f Files) { delete(f, FileServices) },
		"unknown json field": func(f Files) { f[FileServices] = []byte(`[{"slug":"x","surprise":1}]`) },
		"trailing json":      func(f Files) { f[FileServices] = []byte(`[] []`) },
		"a bad scope":        func(f Files) { f[FileNoRedirect] = []byte("suffix example.com\n") },
		"a row of one field": func(f Files) { f[FileNoRedirect] = []byte("example.com\n") },
		"a loss twice":       func(f Files) { f[FileLosses] = []byte("a r\na r\n") },
		"unknown yaml field": func(f Files) { f[FileSentinels] = []byte("sentinels:\n  - host: a.com\n    sneaky: 1\n") },
		"a very long line":   func(f Files) { f[FileProtected] = []byte(strings.Repeat("a", 5000) + "\n") },
		"unknown rewrite flag": func(f Files) {
			f[FileRewrites] = []byte(`[{"kind":"youtube","name":"a.com","target":"b.com","extra":1}]`)
		},
	} {
		f := fixture()
		mutate(f)
		if _, err := Parse(f); !errors.Is(err, ErrBase) {
			t.Errorf("%s: err = %v, want ErrBase", name, err)
		}
	}
}

func TestACleanBaseIsAccepted(t *testing.T) {
	j := judge(t, fixture(), true)
	if f := failed(j); len(f) != 0 {
		t.Fatalf("a clean base fails %v: %+v", f, j.Lines)
	}
	if j.Refused() {
		t.Fatal("a clean base is refused")
	}
	// The Iranian service's domain outside the TLDs joins the list (9.1 item 1); digikala.ir is under .ir already.
	has := map[string]bool{}
	for _, r := range j.Rows {
		has[r.Key()] = true
	}
	for _, want := range []string{"domain:digikala.com", "domain:example-bank.com", "host:api.example-pay.com"} {
		if !has[want] {
			t.Errorf("the built rows lack %s: %v", want, j.Rows)
		}
	}
	if has["domain:digikala.ir"] {
		t.Error("a name under .ir is in the list, which the TLD rule covers")
	}
}

// TestEachLineFailsAlone is the test of 17.4: a fixture base with one violation per line of 8.7 fails exactly that line.
func TestEachLineFailsAlone(t *testing.T) {
	cases := []struct {
		line   string
		lab    bool
		mutate func(Files)
	}{
		{"S1", true, func(f Files) {
			f[FileServices] = bytes.ReplaceAll(f[FileServices], []byte(`"wire_id":2`), []byte(`"wire_id":1`))
		}},
		{"S3", true, func(f Files) {
			f[FileServices] = bytes.ReplaceAll(f[FileServices], []byte(`"pattern":"gmail.com"`), []byte(`"pattern":"cdn.example"`))
		}},
		{"S4", true, func(f Files) {
			// A foreign service takes a name the list covers.
			f[FileServices] = bytes.ReplaceAll(f[FileServices], []byte(`"pattern":"gmail.com"`), []byte(`"pattern":"example-bank.com"`))
		}},
		{"S2", true, func(f Files) {
			f[FileServices] = bytes.ReplaceAll(f[FileServices], []byte(`"name_fa":"جیمیل"`), []byte(`"name_fa":"gmail"`))
		}},
		{"S7", true, func(f Files) {
			f[FileServices] = bytes.ReplaceAll(f[FileServices], []byte(`"geosite":["gmail"],"single_reviewed":true`), []byte(`"geosite":["gmail"]`))
		}},
		// 8.2 item 2 (T-170): a list named category- is a group of lists, never a service's.
		{"base", true, func(f Files) {
			f[FileServices] = bytes.ReplaceAll(f[FileServices], []byte(`"geosite":["gmail"]`), []byte(`"geosite":["category-gmail"]`))
		}},
		{"S11", false, func(Files) {}}, // the floors: the fixture has three rows, not 100,000
		{"base", true, func(f Files) { f[FileNoRedirectDeny] = []byte("Not_A_Name\n") }},
		{"base", true, func(f Files) {
			f[FileRewrites] = []byte(`[{"kind":"youtube","name":"www.youtube.com","target":"forcesafesearch.google.com"}]`)
		}},
		{"base", true, func(f Files) { f[FileSentinels] = []byte("sentinels:\n  - host: google.com\n    services: [nobody]\n") }},
		{"base", true, func(f Files) {
			f[FileServices] = bytes.ReplaceAll(f[FileServices], []byte(`"date":"2026-11-20"`), []byte(`"date":"2026-01-01"`))
		}},
		// An answer with no date has no age, so the 90-day rule of 8.1 cannot hold for it (S2-r1-7).
		{"base", true, func(f Files) {
			f[FileServices] = bytes.ReplaceAll(f[FileServices], []byte(`"state":"alive","date":"2026-11-20"`), []byte(`"state":"alive"`))
		}},
	}
	for _, c := range cases {
		f := fixture()
		c.mutate(f)
		got := failed(judge(t, f, c.lab))
		if !got[c.line] {
			t.Errorf("a base broken for %s does not fail it: %v", c.line, got)
		}
		for l := range got {
			// S4 and S5 read the same covered domain from two sides (9.1 item 3); every other line stands alone.
			if l != c.line && !(c.line == "S4" && l == "S5") {
				t.Errorf("a base broken for %s also fails %s", c.line, l)
			}
		}
	}
}

func TestLimitsRefuseABase(t *testing.T) {
	f := fixture()
	b := parsed(t, f)
	j := Judge(JudgeInput{Base: b, Now: now, Lab: true, ExtraNoRedirect: 200_000})
	if !j.Refused() {
		t.Fatal("a base that takes the limit with the admin's rows is accepted")
	}
	got := failed(j)
	if !got["limits"] {
		t.Fatalf("the limits line did not fail: %v", got)
	}
}

func TestS11KeepsThe95PercentOutOfABase(t *testing.T) {
	// A base is judged without the 95% rule: a person sees the rows that leave (8.1).
	b := parsed(t, fixture())
	prev := []string{"domain:gone-1.example", "domain:gone-2.example"}
	rows := b.BuiltRows()
	keys := make([]string, 0, len(rows))
	for _, r := range rows {
		keys = append(keys, r.Key())
	}
	r := check.S11(check.S11Input{NeverProxied: len(rows), Protected: 2, Denylist: 1, Previous: prev, Current: keys, Lab: true, Base: true})
	if r.Failed() {
		t.Fatalf("S11 applies the 95%% rule to a base: %+v", r)
	}
}

func TestBuiltRowsMergeAndSkipNonCanonical(t *testing.T) {
	f := fixture()
	f[FileNoRedirect] = []byte("domain digikala.com\nhost digikala.com\ndomain Not_Canonical\n")
	rows := parsed(t, f).BuiltRows()
	var n int
	for _, r := range rows {
		if r.Pattern == "digikala.com" {
			n++
			if r.Scope != check.ScopeDomain {
				t.Errorf("rows of one pattern keep scope %s, want domain", r.Scope)
			}
		}
		if r.Pattern == "Not_Canonical" {
			t.Error("a name that is not canonical reached the list")
		}
	}
	if n != 1 {
		t.Fatalf("pattern appears %d times, want one row", n)
	}
}
