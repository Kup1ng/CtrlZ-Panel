package realrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/preview"
)

var testNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

var licText = []byte("Permission is hereby granted, free of charge, to any person. NO OTHER DEALINGS IN THE SOFTWARE.\n")

func hexSum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// web is the fetch client of a test: bodies by URL, 404 for the rest, and every URL it was asked for.
type web struct {
	mu     sync.Mutex
	bodies map[string][]byte
	asked  []string
}

func (w *web) Get(_ context.Context, r fetch.Request, dst io.Writer) (fetch.Response, error) {
	w.mu.Lock()
	w.asked = append(w.asked, r.URL)
	w.mu.Unlock()
	b, ok := w.bodies[r.URL]
	if !ok {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeRefused, Status: 404}
	}
	_, err := dst.Write(b)
	return fetch.Response{Status: 200, Headers: map[string]string{}}, err
}

// entry is one source of a test registry. pin is the licence hash it announces; empty leaves it unannounced.
func entry(id, class, host, pin string) string {
	s := fmt.Sprintf("  - id: %s\n    class: %s\n    urls: [https://%s/list.txt]\n    format: domains\n    licence: MIT\n    licence_url: https://%s/LICENSE\n"+
		"    notice: \"n\"\n    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    match: suffix\n", id, class, host, host)
	if pin != "" {
		s += "    licence_sha256: " + pin + "\n    announced: \"2026-12-23\"\n"
	}
	return s
}

func parseRegistry(t *testing.T, text string) *source.Registry {
	t.Helper()
	reg, err := source.Parse([]byte("version: 1\ndefs: {}\nsources:\n" + text))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// Catches: a source added to sources.yaml that the run would not fetch or pin, and an id of the approved list that no longer
// exists. A new source needs the owner's yes before it is added to Approved().
func TestApprovedIsEveryOnlineSourceOfTheRegistry(t *testing.T) {
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	var online []string
	for _, s := range reg.Sources() {
		if s.Online() {
			online = append(online, s.ID)
		}
	}
	if !slices.Equal(online, Approved()) {
		t.Fatalf("online sources of the registry %v\napproved %v", online, Approved())
	}
}

// Catches: a change of the preview's memory bound that the report of T-154 does not follow.
func TestPreviewBoundIsThePreviews(t *testing.T) {
	if previewBound != preview.MaxCatalogBytes {
		t.Fatalf("previewBound %d, preview.MaxCatalogBytes %d", previewBound, preview.MaxCatalogBytes)
	}
}

// Catches: the first mode fetching a list, stopping at the first source that fails, or printing a hash that is not the text's.
func TestLicencesAsksForTheTextsOnly(t *testing.T) {
	reg := parseRegistry(t, entry("one/a", "filters", "a.example.org", "")+entry("two/b", "filters", "b.example.org", "")+
		entry("three/c", "filters", "c.example.org", "")+"modes: {}\n")
	w := &web{bodies: map[string][]byte{"https://b.example.org/LICENSE": licText}}
	var out bytes.Buffer
	failed, err := Licences(context.Background(), Config{Registry: reg, Approved: []string{"one/a", "two/b"}, Getter: w, Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	if failed != 1 {
		t.Errorf("failed = %d", failed)
	}
	for _, u := range w.asked {
		if !strings.HasSuffix(u, "/LICENSE") || strings.Contains(u, "c.example.org") {
			t.Errorf("asked for %s", u)
		}
	}
	for _, want := range []string{
		"r1 licence id=one/a result=refused status=404",
		"looks=MIT as_declared=true",
		"r1-pin id=two/b licence_sha256=" + hexSum(licText),
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
	log, err := ReadLog(strings.NewReader(out.String()))
	if err != nil || len(log.Pins) != 1 || log.Pins["two/b"] != hexSum(licText) || len(log.Unpinnable) != 0 {
		t.Errorf("log = %+v, %v", log, err)
	}
}

// Catches: a pin that announces a source with no licence hash, announces more than the pins name, pins a source outside the
// owner's table, or takes another hash than the one held; and a pins file that does not read back what was written. It runs on the
// shipped registry.
func TestPinsAnnounceOnlyTheirSources(t *testing.T) {
	hash := hexSum(licText)
	log := "2026-12-23T10:00:00.1234567Z r1 licence id=oisd/big result=ok\n" +
		"2026-12-23T10:00:00.1234567Z r1-pin id=oisd/big licence_sha256=" + hash + "\n" +
		"r1-pin id=geosite licence_sha256=" + hash + "\r\n" +
		"r1-pin id=dbip licence_sha256=" + hash + "\n" +
		"r1-unpinnable id=nocoin licence_sha256=" + hash + "\n"
	got, err := ReadLog(strings.NewReader(log))
	if err != nil || len(got.Pins) != 3 || len(got.Unpinnable) != 1 || got.Unpinnable["nocoin"] != hash {
		t.Fatalf("log = %+v, %v", got, err)
	}
	pins, err := ReadPinFile(PinFile(got.Pins))
	if err != nil || !maps.Equal(pins, got.Pins) {
		t.Fatalf("the file reads back %v, %v", pins, err)
	}
	for name, text := range map[string]string{"empty": "", "comments": "# nothing yet\n", "no pin": string(PinFile(nil))} {
		if got, err := ReadPinFile([]byte(text)); err != nil || len(got) != 0 {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	for name, text := range map[string]string{"a key": "pinz: {}\n", "a short hash": "pins:\n  dbip: abc\n", "twice": "pins:\n  dbip: " + hash + "\n  dbip: " + hash + "\n", "a log line": "r1-pin id=dbip licence_sha256=" + hash + "\n"} {
		if _, err := ReadPinFile([]byte(text)); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	shipped, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := Apply(shipped.Unannounced(), Approved(), pins)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range reg.Sources() {
		_, pinned := pins[s.ID]
		if s.Fetchable() != pinned {
			t.Errorf("%s: fetchable %v, pinned %v", s.ID, s.Fetchable(), pinned)
		}
		if pinned && (s.Announced != ApprovedOn || s.LicenceSHA256 != hash) {
			t.Errorf("%s: announced %q, hash %q", s.ID, s.Announced, s.LicenceSHA256)
		}
	}
	// A cut reads the hash of its parent.
	if s, _ := reg.Get("geosite/category-ir"); s.LicenceSHA256 != hash {
		t.Errorf("the cut of the export: hash %q", s.LicenceSHA256)
	}
	if _, err := Apply(reg, Approved(), map[string]string{"oisd/big": hexSum([]byte("new"))}); err == nil {
		t.Error("another hash replaced the pinned one")
	}
	for _, id := range []string{"geosite/category-ir", "base", "nobody"} {
		if _, err := Apply(shipped.Unannounced(), Approved(), map[string]string{id: hash}); err == nil {
			t.Errorf("%s was pinned", id)
		}
	}
	if _, err := Apply(shipped.Unannounced(), []string{"dbip"}, map[string]string{"oisd/big": hash}); err == nil {
		t.Error("a source outside the approved list was pinned")
	}
	for name, more := range map[string]string{
		"two hashes":     "r1-pin id=dbip licence_sha256=" + hexSum([]byte("x")) + "\n",
		"and unpinnable": "r1-unpinnable id=dbip licence_sha256=" + hexSum([]byte("x")) + "\n",
	} {
		if _, err := ReadLog(strings.NewReader(log + more)); err == nil {
			t.Errorf("%s for one source were read", name)
		}
	}
}

// The openings and the last sentences of the licences the registry declares, with the paragraph of MPL-2.0 that names two others
// with their versions, and the words of the GPL and of CC0 about commercial use, which restrict nothing.
const (
	mplText = "Mozilla Public License Version 2.0\n==================================\n\n1. Definitions\n--------------\n\n" +
		"1.12. \"Secondary License\"\n    means either the GNU General Public License, Version 2.0, the GNU\n" +
		"    Lesser General Public License, Version 2.1, the GNU Affero General\n    Public License, Version 3.0, or any later versions of those\n    licenses.\n" +
		"\n  This Source Code Form is \"Incompatible With Secondary Licenses\", as\n  defined by the Mozilla Public License, v. 2.0.\n"
	gplOpening = "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n\n Copyright (C) 2007 Free Software Foundation, Inc.\n"
	gplEnd     = "Public License instead of this License.  But first, please read\n<https://www.gnu.org/licenses/why-not-lgpl.html>.\n"
	gplText    = gplOpening + "    This alternative is allowed only occasionally and noncommercially.\n" + gplEnd
	lgplText   = "                   GNU LESSER GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n\n  This version of the GNU Lesser General Public License incorporates\n" +
		"the terms and conditions of version 3 of the GNU General Public\nLicense.\n"
	ccEnd      = "\nCreative Commons may be contacted at creativecommons.org.\n"
	ccByText   = "Attribution 4.0 International\n\n=====\n\nCreative Commons Corporation (\"Creative Commons\") is not a law firm\n" + ccEnd
	ccBySaText = "Attribution-ShareAlike 4.0 International\n\n=====\n\nCreative Commons Corporation is not a law firm\n" + ccEnd
	cc0Text    = "Creative Commons Legal Code\n\nCC0 1.0 Universal\n\nfor any purposes, including without limitation commercial purposes.\n\n" +
		"  d. Affirmer understands and acknowledges that Creative Commons is not a\n     party to this document and has no duty or obligation with respect to\n     this CC0 or use of the Work.\n"
	mitOpening = "MIT License\n\nCopyright (c) 2026 Somebody\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\n"
	mitEnd     = "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n"
	mitText    = mitOpening + mitEnd

	unlicenseOpening = "This is free and unencumbered software released into the public domain.\n\nAnyone is free to copy, modify, publish, use, compile, sell, or\n" +
		"distribute this software, either in source code form or as a compiled\nbinary, for any purpose, commercial or non-commercial, and by any\nmeans.\n"
	unlicenseText = unlicenseOpening + "\nFor more information, please refer to <https://unlicense.org>\n"
)

// Catches: a licence named by a word anywhere in it (every MPL-2.0 text names the GPL and the AGPL with their versions, so it read
// as GPL-3.0), another licence of the GNU family taken for the GPL, a commercial restriction added to a short licence or to a long
// one (above or below its text, or split by an invisible character), a rider in words the match does not know under any licence,
// and a licence's own words about commercial use taken for a restriction.
func TestLicenceFamilyIsReadFromTheTitle(t *testing.T) {
	filler := strings.Repeat("This paragraph says nothing about which licence this is. ", 20)
	const clause = "\n\"Commons Clause\" License Condition v1.0\n\nThe License does not grant to you the right to Sell the Software.\n"
	want := map[string][]string{
		"MPL-2.0":      {mplText, strings.Replace(mplText, "License Version", "License, version", 1)},
		"GPL-3.0":      {gplText, gplOpening + "  END OF TERMS AND CONDITIONS\n", gplOpening + "<http://www.gnu.org/philosophy/why-not-lgpl.html>.\n"},
		"CC-BY-4.0":    {ccByText},
		"CC-BY-SA-4.0": {ccBySaText},
		"CC0-1.0":      {cc0Text},
		"MIT":          {mitText},
		"Unlicense":    {unlicenseText, unlicenseOpening + "For more information, please refer to <http://unlicense.org/>\n"},
		"noncommercial": {
			"Attribution-NonCommercial 4.0 International\n",
			mitText + "The Software may not be used for commercial purposes.\n",
			mitText + "Non-commercial use only.\n",
			mitText + "Free for noncommercial projects.\n",
			mitText + clause,
			gplText + clause,
			clause + gplText,
			gplText + "These lists are not for commercial use.\n",
			mplText + "The data may not be used for commercial purposes.\n",
			gplText + "Com\u200bmons Cla\u00aduse.\n",
		},
		"html_page": {"<!DOCTYPE html><html><head><title>GNU General Public License Version 3, 29 June 2007</title></head></html>"},
		"unknown":   {lgplText, "All rights reserved.\n", filler + gplOpening + gplEnd, filler + mplText, gplOpening},
	}
	// A rider the match has no wording for, under each licence that would be pinned without it.
	for _, text := range []string{mplText, gplText, ccByText, ccBySaText, cc0Text, mitText, unlicenseText} {
		want["unknown"] = append(want["unknown"], text+"\nAdditionally, you may not sell these lists.\n")
	}
	for family, texts := range want {
		for _, text := range texts {
			if got := licenceFamily([]byte(text)); got != family {
				end := text[max(0, len(text)-160):]
				t.Errorf("looks %q, want %q: %.80q ... %q", got, family, text, end)
			}
		}
	}
}

// Catches: a web page or a non-commercial text becoming a pin, so that one `r1-pin` command makes it the trusted text; a text that
// is not printed for the reader; a line of an upstream text that reaches the log as a CI command or as a pin; and a printed line
// that shows the reader another order or other words than the bytes that are hashed.
func TestOnlyTheDeclaredLicenceIsPinned(t *testing.T) {
	forged := hexSum([]byte("forged"))
	hostile := mitOpening + "::error::broken\n  ::set-output name=x::y\n::::stop-commands::t\nsee ##[group]here ###[x]\n" +
		"r1-pin id=two/page licence_sha256=" + forged + "\nr1 summary mode=licences\rcarriage\x1b[2Jescape\u2028separator\n" +
		"not for \u202eredro\u202c \u2066isolated\u2069 wi\u200bdth\n" + mitEnd
	reg := parseRegistry(t, entry("one/good", "filters", "a.example.org", "")+entry("two/page", "filters", "b.example.org", "")+
		entry("three/nc", "filters", "c.example.org", "")+entry("four/same", "filters", "a.example.org", "")+"modes: {}\n")
	page, nc := []byte("<html><body>Licence</body></html>"), []byte(mitText+"For non-commercial use.\n")
	w := &web{bodies: map[string][]byte{"https://a.example.org/LICENSE": []byte(hostile), "https://b.example.org/LICENSE": page, "https://c.example.org/LICENSE": nc}}
	var out bytes.Buffer
	failed, err := Licences(context.Background(), Config{Registry: reg, Approved: []string{"one/good", "two/page", "three/nc", "four/same"}, Getter: w, Out: &out})
	if err != nil || failed != 2 {
		t.Fatalf("failed %d, %v\n%s", failed, err, out.String())
	}
	got, err := ReadLog(strings.NewReader(out.String()))
	if err != nil {
		t.Fatal(err)
	}
	want := Log{Pins: map[string]string{"one/good": hexSum([]byte(hostile)), "four/same": hexSum([]byte(hostile))},
		Unpinnable: map[string]string{"two/page": hexSum(page), "three/nc": hexSum(nc)}}
	if !maps.Equal(got.Pins, want.Pins) || !maps.Equal(got.Unpinnable, want.Unpinnable) {
		t.Fatalf("log %+v\n%s", got, out.String())
	}
	for _, s := range []string{
		"r1 text| Permission is hereby granted, free of charge, to any person obtaining a copy",
		"r1 text| <html><body>Licence</body></html>",
		"url=https://b.example.org/LICENSE",
		"looks=html_page as_declared=false",
		"r1 licence-text sha256=" + hexSum(page),
	} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("no %q in:\n%s", s, out.String())
		}
	}
	if n := strings.Count(out.String(), "r1 licence-text sha256="+hexSum([]byte(hostile))); n != 1 {
		t.Errorf("a shared text was printed %d times", n)
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "::") || strings.Contains(l, "##[") || strings.ContainsAny(l, "\r\x1b\u2028") || strings.Contains(l, forged) && strings.Contains(l, "r1-pin") {
			t.Errorf("an upstream line reached the log as it came: %q", l)
		}
		if strings.Contains(l, "::") {
			t.Errorf("a command pair is left in %q", l)
		}
		if strings.ContainsFunc(l, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) {
			t.Errorf("a format character reached the log: %q", l)
		}
	}
}

// Catches: a reason to refuse the release that is not counted or not named, so that the job passes although a panel would not
// release these sources: here a New Domains mode whose one source gives only .ir names, which the rules drop.
func TestRunCountsAReleaseRefusal(t *testing.T) {
	reg := parseRegistry(t, entry("one/a", "filters", "a.example.org", hexSum(licText))+"modes:\n  new-domains/standard: [\"one/a\"]\n")
	w := &web{bodies: map[string][]byte{"https://a.example.org/LICENSE": licText, "https://a.example.org/list.txt": []byte("secretname-one.ir\n")}}
	var out bytes.Buffer
	sum, err := Run(context.Background(), Config{Registry: reg, Approved: []string{"one/a"}, Getter: w, Out: &out, WorkDir: t.TempDir(),
		Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	if sum != (Summary{Sources: 1, Problems: 1}) || !strings.Contains(out.String(), "r1 refused mode=new-domains/standard\n") {
		t.Errorf("summary %+v\n%s", sum, out.String())
	}
	if strings.Contains(out.String(), "secretname") {
		t.Errorf("a name is in the report:\n%s", out.String())
	}
}

// Catches: the two-mode case measured with every mode of a filter (a preview of one profile opens the two it compares), a profile
// with every filter on measured without the second compared mode, the most a preview can open measured without a mode or with a
// file two modes share counted twice, and a measure with no list tables that does not say so (T-154).
func TestPreviewMeasuresWhatAPreviewOpens(t *testing.T) {
	var out bytes.Buffer
	r := &run{Config: Config{Out: &out}}
	// b/on is made of the same list as a/relaxed, so the two are one file.
	tables := []build.ModeTable{{Key: "a/relaxed", Size: 10, Hash: []byte("r")}, {Key: "a/strict", Size: 30, Hash: []byte("s")},
		{Key: "a/balanced", Size: 20, Hash: []byte("m")}, {Key: "b/on", Size: 45, Hash: []byte("b")}, {Key: "c/on", Size: 10, Hash: []byte("r")}, {Key: "a/loose", Size: 7, Hash: []byte("l")}}
	r.preview(tables, 5, true)
	r.preview(tables, 0, false)
	for _, want := range []string{
		"lists=counted largest_filter=a largest_filter_bytes=55 largest_filter_fits=yes filters=3 every_filter_bytes=110 every_filter_fits=yes all_modes_bytes=117 all_modes_fit=yes",
		"lists=not_counted largest_filter=a largest_filter_bytes=50 largest_filter_fits=yes filters=3 every_filter_bytes=105 every_filter_fits=yes all_modes_bytes=112 ",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
}

// Catches: a filter or New Domains left out of the lines, New Domains' room for the other filters taken from the wrong table,
// and a table with no accepted list behind it counted as a measured one.
func TestPreviewSaysWhatEachFilterAndNewDomainsTake(t *testing.T) {
	var out bytes.Buffer
	r := &run{Config: Config{Out: &out}}
	// Sizes at which New Domains in both its modes is over the bound.
	const mib = 4 << 20
	r.preview([]build.ModeTable{
		{Key: "new-domains/last_week", Size: 30 * mib, Entries: 1, Hash: []byte("w")}, {Key: "new-domains/last_month", Size: 120 * mib, Entries: 1, Hash: []byte("m")},
		{Key: "a/on", Size: 6 * mib, Entries: 1, Hash: []byte("a")}, {Key: "b/on", Size: 4 * mib, Hash: []byte("b")},
	}, 2*mib, true)
	for _, want := range []string{
		fmt.Sprintf("all_modes_bytes=%d all_modes_fit=no tables=4 empty_tables=1\n", 162*mib),
		fmt.Sprintf("r1 preview-filter filter=new-domains broadest_bytes=%d second_bytes=%d two_modes_bytes=%d two_modes_fit=no empty_tables=0\n", 120*mib, 30*mib, 152*mib),
		fmt.Sprintf("r1 preview-filter filter=b broadest_bytes=%d second_bytes=0 two_modes_bytes=%d two_modes_fit=yes empty_tables=1\n", 4*mib, 6*mib),
		fmt.Sprintf("r1 preview-new-domains broadest_bytes=%d room_for_others_bytes=%d other_filters_bytes=%d with_other_filters_fits=no empty_tables=0\n",
			120*mib, 6*mib, 10*mib),
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
}

func runRegistry(t *testing.T) *source.Registry {
	good := hexSum(licText)
	return parseRegistry(t, entry("one/a", "filters", "a.example.org", good)+
		entry("two/changed", "filters", "b.example.org", hexSum([]byte("the old text")))+
		entry("three/down", "filters", "c.example.org", good)+
		entry("four/other", "filters", "d.example.org", good)+
		entry("five/new", "filters", "e.example.org", "")+
		entry("bootmortis", "services", "f.example.org", good)+
		"  - id: geosite\n    class: filters\n    urls: [https://g.example.org/dlc.yml]\n    format: geosite-plain\n    licence: MIT\n    licence_url: https://g.example.org/LICENSE\n"+
		"    notice: \"n\"\n    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    licence_sha256: "+good+"\n    announced: \"2026-12-23\"\n"+
		"  - id: geosite/category-ir\n    class: filters\n    format: geosite-plain\n    cut: {from: \"geosite\", list: \"category-ir\"}\n"+
		"    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    match: suffix\n"+
		"modes:\n  f/standard: [\"one/a\"]\n  f/strict: [\"one/a\", \"three/down\"]\n  g/standard: [\"three/down\"]\n  h/standard: [\"geosite/category-ir\"]\n")
}

func runWeb() *web {
	w := &web{bodies: map[string][]byte{}}
	for _, h := range []string{"a", "b", "d", "e", "f"} {
		w.bodies["https://"+h+".example.org/LICENSE"] = licText
	}
	w.bodies["https://c.example.org/LICENSE"] = licText
	w.bodies["https://g.example.org/LICENSE"] = licText
	w.bodies["https://g.example.org/dlc.yml"] = []byte("lists:\n  - name: category-ir\n    length: 2\n    rules:\n      - domain:secretname-geo.com\n      - full:secretname-four.com\n")
	w.bodies["https://a.example.org/list.txt"] = []byte("secretname-one.com\nsecretname-two.com\n")
	w.bodies["https://b.example.org/list.txt"] = []byte("secretname-three.com\n")
	w.bodies["https://f.example.org/list.txt"] = []byte("secretname-four.com\nshop.secretname-five.com\nsecretname-six.ir\n")
	return w
}

// Catches: a source that fails and hides the others, a source outside the approved list being fetched, a changed licence that
// passes, a name of a list in the report, a file left behind, and tables or import counts that are not printed.
func TestRunReportsEverySourceAndKeepsNoFile(t *testing.T) {
	w := runWeb()
	var out bytes.Buffer
	dir := t.TempDir()
	sum, err := Run(context.Background(), Config{Registry: runRegistry(t), Getter: w, Out: &out, WorkDir: dir,
		Approved: []string{"one/a", "two/changed", "three/down", "five/new", "bootmortis", "geosite"}, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if sum != (Summary{Sources: 6, Problems: 2, NotPinned: 1}) {
		t.Errorf("summary = %+v\n%s", sum, text)
	}
	for _, want := range []string{
		"r1 source id=one/a result=ok licence=pinned entries=2",
		"r1 source id=two/changed result=held licence=changed",
		"holds=licence",
		"r1 source id=three/down result=refused",
		"r1 source id=five/new result=not_pinned",
		"r1-pin id=five/new licence_sha256=" + hexSum(licText),
		"r1 source id=bootmortis result=ok",
		"r1 source id=geosite result=ok licence=pinned",
		"r1 source id=geosite/category-ir result=ok licence=pinned entries=2",
		"r1 mode key=h/standard entries=2",
		"r1 mode key=f/standard entries=2",
		"r1 mode key=g/standard entries=0",
		"r1 preview bound_bytes=536870912 lists=not_counted largest_filter=f",
		"r1 import id=bootmortis names=3 rows=2 domain=1 host=1 drop_tld=1",
		"r1 import id=geosite/category-ir names=2 rows=2 domain=2 host=0",
		"r1 import-total rows=3 domain=2 host=1 in_both=1 base_lists=no",
		// Judging each source alone cannot hold the two together to the limit of the list, so the report shows the room left.
		"r1 import-range bootmortis=3 geosite/category-ir=2 limit=200000 room=199995",
		"r1 s8 modes=4 with_source=3 needs_base=0 missing=1",
		"r1 s8-missing mode=g/standard",
		"limit_seconds=900 within=yes",
		"r1 summary mode=run sources=6 problems=2 not_pinned=1",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "secretname") {
		t.Errorf("a name of a list is in the report:\n%s", text)
	}
	for _, u := range w.asked {
		if strings.Contains(u, "d.example.org") || u == "https://e.example.org/list.txt" {
			t.Errorf("asked for %s", u)
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 0 {
		t.Errorf("left in the work directory: %v (%v)", ents, err)
	}
}

// Catches: a class with nothing pinned reported as a fetch that failed, when nothing of it was asked for.
func TestRunSaysAClassWithNothingPinnedAskedForNothing(t *testing.T) {
	reg := parseRegistry(t, entry("one/a", "filters", "a.example.org", hexSum(licText))+entry("bootmortis", "services", "f.example.org", "")+
		"modes:\n  f/standard: [\"one/a\"]\n")
	w := runWeb()
	var out bytes.Buffer
	sum, err := Run(context.Background(), Config{Registry: reg, Approved: []string{"one/a", "bootmortis"}, Getter: w, Out: &out, WorkDir: t.TempDir(),
		Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, class := range []string{"services", "geoip"} {
		if !strings.Contains(text, "r1 fetch class="+class+" seconds=0 result=no_source\n") {
			t.Errorf("class %s is not reported as asked for nothing:\n%s", class, text)
		}
	}
	if sum != (Summary{Sources: 1, NotPinned: 1}) || strings.Contains(text, "result=failed") {
		t.Errorf("summary %+v\n%s", sum, text)
	}
	if slices.Contains(w.asked, "https://f.example.org/list.txt") {
		t.Error("the list of a source that is not pinned was fetched")
	}
}

// Catches: a run with nothing announced that fetches, or that reports success.
func TestRunNeedsAPinnedSource(t *testing.T) {
	w := runWeb()
	_, err := Run(context.Background(), Config{Registry: runRegistry(t), Approved: []string{"five/new"}, Getter: w, Out: io.Discard})
	if err != ErrNothingPinned || len(w.asked) != 0 {
		t.Fatalf("err = %v, asked %v", err, w.asked)
	}
}

// Catches: a run with a base that does not print the lines of 8.7 and the held-out share, prints the report's samples (names), or does
// not count what the release would be refused for.
func TestRunWithABaseRunsTheGate(t *testing.T) {
	const services = `[{"slug":"shop","wire_id":1,"category":"tools","name_en":"Shop","name_fa":"x","source":"own","license":"MIT","iranian":true,"single_reviewed":true,
  "domains":[{"pattern":"secretshop.com","kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":"2026-12-20"}}]}]`
	b, err := base.Parse(base.Files{
		base.FileServices:   []byte(services),
		base.FileNoRedirect: []byte("domain secretname-base.com\n"),
		base.FileProtected:  []byte("secretname-bank.ir\n"),
		base.FileDenylist:   []byte("secretname-cdn.net\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	sum, err := Run(context.Background(), Config{Registry: runRegistry(t), Getter: runWeb(), Out: &out, Base: b,
		Approved: []string{"one/a", "bootmortis", "geosite"}, Sample: []string{"secretname-four.com", "secretname-absent.com"},
		Now: func() time.Time { return testNow }, WorkDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"r1 tables base=yes modes=4 refused=1",
		"r1 refused line=S11\n",
		"r1 mode key=f/standard entries=2",
		"r1 gate line=S1 result=ok",
		"r1 gate line=S9 result=fail",
		"r1 gate line=S6 result=skipped",
		"r1 held-out names=2 covered_share=0.5000",
		"r1 category name=tools services=1",
		"base_lists=yes",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "secret") {
		t.Errorf("a name is in the report:\n%s", text)
	}
	// The tiny base is under the floors of S11, so a release of it is refused and the job must fail. That is the one reason: a run
	// that gave the build no wire ids or an all-zero key would be refused for its own reference too, on every base.
	if sum.Problems != 1 || strings.Contains(text, "r1 refused other") {
		t.Errorf("problems = %d\n%s", sum.Problems, text)
	}
}

// Fixed rule 4, and 17.7: only the sources of the owner's table are ever announced, each on the day of the yes. Catches: a date set
// by hand on a source the owner was not told about, or a source announced under another day.
func TestOnlyApprovedSourcesAreAnnounced(t *testing.T) {
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range reg.Sources() {
		if s.Announced == "" {
			continue
		}
		if !slices.Contains(Approved(), s.ID) || s.Announced != ApprovedOn || s.LicenceSHA256 == "" {
			t.Errorf("%s: announced %q with hash %q", s.ID, s.Announced, s.LicenceSHA256)
		}
	}
}
