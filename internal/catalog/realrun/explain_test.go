package realrun

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// refusing is a web whose some URLs answer a failure of the client.
type refusing struct {
	*web
	errs map[string]*fetch.Error
}

func (w refusing) Get(ctx context.Context, r fetch.Request, dst io.Writer) (fetch.Response, error) {
	if err := w.errs[r.URL]; err != nil {
		return fetch.Response{}, err
	}
	return w.web.Get(ctx, r, dst)
}

func listSource(id, host, more string) string {
	return fmt.Sprintf("  - id: %s\n    class: filters\n    urls: [https://%s/list.txt]\n    licence: MIT\n    licence_url: https://%s/LICENSE\n"+
		"    notice: \"n\"\n    max_bytes: 65536\n    match: suffix\n    expect: {min: 1, max: 1000}\n"+
		"    licence_sha256: %s\n    announced: \"2026-12-23\"\n%s", id, host, host, hexSum(licText), more)
}

func runExplain(t *testing.T, registry string, approved []string, bodies map[string]string, errs map[string]*fetch.Error) string {
	t.Helper()
	w := refusing{web: &web{bodies: map[string][]byte{}}, errs: errs}
	for url, body := range bodies {
		w.bodies[url] = []byte(body)
		host, _, _ := strings.Cut(strings.TrimPrefix(url, "https://"), "/")
		w.bodies["https://"+host+"/LICENSE"] = licText
	}
	var out bytes.Buffer
	if _, err := Run(context.Background(), Config{Registry: parseRegistry(t, registry), Approved: approved, Getter: w, Out: &out,
		WorkDir: t.TempDir(), Now: func() time.Time { return testNow }}); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func wantLines(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("no %q in:\n%s", w, text)
		}
	}
	if strings.Contains(text, "secret") {
		t.Errorf("a name of a list is in the report:\n%s", text)
	}
}

// Catches: a count mismatch that does not say the two numbers, the bad lines, the duplicates and the form of what was skipped.
func TestExplainSaysWhyACountDoesNotMatch(t *testing.T) {
	text := runExplain(t, listSource("one/count", "a.example.org", "    format: domains\n    header: {required: [\"Number of entries\"]}\n")+"modes: {}\n",
		[]string{"one/count"}, map[string]string{"https://a.example.org/list.txt": "# Number of entries: 5\nsecretone.com\nsecretone.com\n10.0.0.1\nsecretld\nsecret two.com\nsecretsix.com\n"}, nil)
	wantLines(t, text,
		"r1 source id=one/count result=refused_count_mismatch\n",
		`r1 parse id=one/count file=list.txt code=count_mismatch line=0 detail="header says 5 entries, the file has 6 entry lines"`,
		"r1 count id=one/count file=list.txt stated=5 parsed=4 lines=6 bad=1 entries=3 duplicates=1 unread_exceptions=0 exceptions=0 removed_by_pattern=0 addresses=1\n",
		`r1 near id=one/count file=list.txt line=1 refused=no bytes=22 text="# Number of entries: 9"`,
		"r1 skipped id=one/count file=list.txt why=ip_address unread=no count=1\n",
		"r1 skipped id=one/count file=list.txt why=short unread=no count=1\n",
		`r1 skipped-shape id=one/count file=list.txt why=ip_address count=1 text="99.9.9.9"`,
		`r1 skipped-shape id=one/count file=list.txt why=short count=1 text="aaaaaaaa"`,
		`r1 skipped-shape id=one/count file=list.txt why=bad_byte count=1 text="aaaaaa aaa.aaa"`,
	)
}

// Catches: an unreadable @@ rule, which the parser reports at no line, shown without its line; and its shape lost among the
// dropped rules.
func TestExplainShowsTheUnreadableException(t *testing.T) {
	text := runExplain(t, listSource("one/adblock", "a.example.org", "    format: adblock-dns\n")+"modes: {}\n", []string{"one/adblock"},
		map[string]string{"https://a.example.org/list.txt": "||secretone.com^\n||secrettwo.com^\nsecretthree.com\n@@||secret*.com^\n@@||secretfour.com\n||secretfive.com^\n"}, nil)
	wantLines(t, text,
		"r1 source id=one/adblock result=refused_exception_unread\n",
		`r1 parse id=one/adblock file=list.txt code=exception_unread line=0 detail="2 of 2 @@ rules cannot be read exactly"`,
		`r1 near id=one/adblock file=list.txt line=2 refused=no bytes=16 text="||aaaaaaaaa.aaa^"`,
		`r1 near id=one/adblock file=list.txt line=4 refused=yes bytes=16 text="@@||aaaaaa*.aaa^"`,
		`r1 near id=one/adblock file=list.txt line=6 refused=no bytes=17 text="||aaaaaaaaaa.aaa^"`,
		"r1 skipped id=one/adblock file=list.txt why=wildcard unread=yes count=1\n",
		"r1 skipped id=one/adblock file=list.txt why=no_caret unread=yes count=1\n",
		"r1 skipped id=one/adblock file=list.txt why=no_bar unread=no count=1\n",
		`r1 skipped-shape id=one/adblock file=list.txt why=no_caret count=1 text="@@||aaaaaaaaaa.aaa"`,
	)
	if strings.Contains(text, "why=no_bar count=") {
		t.Errorf("a dropped rule's shape beside the unreadable ones:\n%s", text)
	}
}

// Catches: allow rules left out of a list that is accepted, with no word on their form, or their number missing from its line; and
// what the wildcard rules took, missing from that line.
func TestExplainShowsTheRulesLeftOutOfAListThatPasses(t *testing.T) {
	src := strings.Replace(listSource("one/adblock", "a.example.org", "    format: adblock-dns\n"), "max_bytes: 65536", "max_bytes: 1048576", 1)
	src = strings.Replace(src, "max: 1000}", "max: 20000}", 1) + "modes: {}\n"
	var body strings.Builder
	body.WriteString("@@/secret[0-9]+/\n@@||s0.secret.com^\n@@||s1234*.secret.com^\n")
	for i := range 10_000 {
		fmt.Fprintf(&body, "||s%d.secret.com^\n", i)
	}
	text := runExplain(t, src, []string{"one/adblock"}, map[string]string{"https://a.example.org/list.txt": body.String()}, nil)
	wantLines(t, text,
		"r1 source id=one/adblock result=ok",
		" exceptions=3 unread_exceptions=1 removed_by_pattern=1",
		"r1 skipped id=one/adblock file=list.txt why=no_bar unread=yes count=1\n",
		`r1 skipped-shape id=one/adblock file=list.txt why=no_bar count=1 text="@@/aaaaaa[9-9]+/"`,
		`r1 near id=one/adblock file=list.txt line=1 refused=yes bytes=16 text="@@/aaaaaa[9-9]+/"`,
	)
}

// Catches: address lines of a domain list counted as bad lines, or dropped with no number on the source's line.
func TestExplainCountsTheAddressesOfADomainList(t *testing.T) {
	body := "secretone.com\n"
	for i := range 6 {
		body += fmt.Sprintf("192.0.2.%d\n", i)
	}
	text := runExplain(t, listSource("one/ips", "a.example.org", "    format: domains\n")+"modes: {}\n", []string{"one/ips"},
		map[string]string{"https://a.example.org/list.txt": body}, nil)
	wantLines(t, text, "r1 source id=one/ips result=ok", " entries=1 lines=7 bad=0 ", " addresses=6")
	if strings.Contains(text, "r1 count id=one/ips") {
		t.Errorf("read again for its addresses:\n%s", text)
	}
}

// Catches: a shape error of the export without the lines around it, the upstream name of a list in its detail, thirteen
// copies of one failure, and only the first of the forms that do not fit.
func TestExplainShowsTheShapeOfTheExport(t *testing.T) {
	export := "  - id: geosite\n    class: filters\n    urls: [https://g.example.org/dlc.yml]\n    format: geosite-plain\n    licence: MIT\n    licence_url: https://g.example.org/LICENSE\n" +
		"    notice: \"n\"\n    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    licence_sha256: " + hexSum(licText) + "\n    announced: \"2026-12-23\"\n" +
		"  - id: geosite/category-ir\n    class: filters\n    format: geosite-plain\n    cut: {from: \"geosite\", list: \"category-ir\"}\n" +
		"    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    match: suffix\nmodes: {}\n"
	text := runExplain(t, export, []string{"geosite"}, map[string]string{"https://g.example.org/dlc.yml": "lists:\n" +
		"  - name: \"secretlist\"\n    length: 2\n    rules:\n      - \"include:secretother\"\n      - \"include:secretmore\"\n" +
		"  - name: {secretx}\n    length: 0\n    rules:\n"}, nil)
	wantLines(t, text,
		`r1 parse id=geosite file=dlc.yml code=shape line=5 detail="unknown rule kind"`,
		`r1 near id=geosite file=dlc.yml line=3 refused=no bytes=13 text="    length: 9"`,
		`r1 near id=geosite file=dlc.yml line=5 refused=yes bytes=29 text="      - \"include:aaaaaaaaaaa\""`,
		"r1 parse id=geosite/category-ir code=shape line=5 same_as=geosite\n",
		// Every line that does not fit is counted over the whole export, and lines of one form are one shape.
		"r1 skipped id=geosite file=dlc.yml why=rule_kind unread=no count=2\n",
		"r1 skipped id=geosite file=dlc.yml why=list_name unread=no count=1\n",
		`r1 skipped-shape id=geosite file=dlc.yml why=rule_kind count=2 text="      - \"include:a\""`,
		`r1 skipped-shape id=geosite file=dlc.yml why=list_name count=1 text="  - name: {a}"`,
	)
	// The detail that quotes a list's name hides it.
	text = runExplain(t, export, []string{"geosite"}, map[string]string{"https://g.example.org/dlc.yml": "lists:\n  - name: secretlist\n    length: 2\n    rules:\n"}, nil)
	wantLines(t, text, `detail="list ? has 0 rules, length says 2"`)
}

// Catches: a list held for its bad lines, or a cut with bad rules, with no word on their form.
func TestExplainCoversAHighBadShare(t *testing.T) {
	export := "  - id: geosite\n    class: filters\n    urls: [https://g.example.org/dlc.yml]\n    format: geosite-plain\n    licence: MIT\n    licence_url: https://g.example.org/LICENSE\n" +
		"    notice: \"n\"\n    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    licence_sha256: " + hexSum(licText) + "\n    announced: \"2026-12-23\"\n" +
		"  - id: geosite/category-ir\n    class: filters\n    format: geosite-plain\n    cut: {from: \"geosite\", list: \"category-ir\"}\n" +
		"    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    match: suffix\nmodes: {}\n"
	ips := ""
	for i := range 6 {
		ips += fmt.Sprintf("secret bad %d\n", i)
	}
	text := runExplain(t, listSource("one/ips", "a.example.org", "    format: domains\n")+export, []string{"one/ips", "geosite"}, map[string]string{
		"https://a.example.org/list.txt": "secretone.com\n" + ips,
		"https://g.example.org/dlc.yml":  "lists:\n  - name: category-ir\n    length: 2\n    rules:\n      - domain:secretgeo.com\n      - full:secret!!geo.com\n",
	}, nil)
	wantLines(t, text,
		"r1 source id=one/ips result=held",
		"holds=parse_rate",
		"r1 count id=one/ips file=list.txt stated=none parsed=1 lines=7 bad=6 entries=1 duplicates=0",
		`r1 skipped-shape id=one/ips file=list.txt why=bad_byte count=6 text="aaaaaa aaa 9"`,
		"r1 skipped id=geosite/category-ir file=dlc.yml why=bad_byte unread=no count=1",
		`text="      - full:aaaaaa!!aaa.aaa"`,
	)
}

// Catches: a list with no entry, whose reason is the form of its first lines.
func TestExplainShowsTheHeadOfAnEmptyList(t *testing.T) {
	text := runExplain(t, listSource("one/empty", "a.example.org", "    format: domains\n")+"modes: {}\n", []string{"one/empty"},
		map[string]string{"https://a.example.org/list.txt": "# secret\n\n"}, nil)
	wantLines(t, text, "r1 source id=one/empty result=refused_empty\n", `r1 near id=one/empty file=list.txt line=1 refused=no bytes=8 text="# aaaaaa"`)
}

// Catches: New Domains refused as `files` without saying whether a file is missing, the versions differ or a name is in two.
func TestExplainSaysWhatIsWrongWithTheFiles(t *testing.T) {
	src := "  - id: one/new\n    class: filters\n    urls: [https://a.example.org/nrd7.txt, https://a.example.org/nrd14-8.txt]\n    format: domains\n    licence: MIT\n" +
		"    licence_url: https://a.example.org/LICENSE\n    notice: \"n\"\n    max_bytes: 4096\n    match: suffix\n" +
		"    expect_modes:\n      last_week: {min: 1, max: 100}\n      last_month: {min: 1, max: 100}\n    header: {required: [\"Version\"], date_form: hagezi}\n" +
		"    licence_sha256: " + hexSum(licText) + "\n    announced: \"2026-12-23\"\nmodes: {}\n"
	text := runExplain(t, src, []string{"one/new"}, map[string]string{
		"https://a.example.org/nrd7.txt":    "# Version: 2026.1223.0700.1\nsecretone.com\nsecrettwo.com\n",
		"https://a.example.org/nrd14-8.txt": "# Version: 2026.1222.0700.1\nsecrettwo.com\n",
	}, nil)
	wantLines(t, text,
		"r1 source id=one/new result=refused_files\n",
		"r1 file id=one/new name=nrd7.txt entries=2 version=2026-12-23T07:00Z\n",
		"r1 file id=one/new name=nrd14-8.txt entries=1 version=2026-12-22T07:00Z\n",
		"r1 files id=one/new want=2 have=2 missing=none extra=none versions_agree=no\n",
		"r1 overlap id=one/new a=nrd7.txt b=nrd14-8.txt names=1\n",
	)
	// Files of one build, minutes apart, agree: what is left is the name in two of them.
	text = runExplain(t, src, []string{"one/new"}, map[string]string{
		"https://a.example.org/nrd7.txt":    "# Version: 2026.1223.0700.1\nsecretone.com\nsecrettwo.com\n",
		"https://a.example.org/nrd14-8.txt": "# Version: 2026.1223.0705.1\nsecrettwo.com\n",
	}, nil)
	wantLines(t, text, "r1 source id=one/new result=refused_files\n", "versions_agree=yes\n", "names=1\n")
}

// Catches: a refusal or a dead source reported without its status, type, size, cap or the host it redirected to.
func TestExplainPrintsWhatARequestCameTo(t *testing.T) {
	reg := listSource("one/gone", "a.example.org", "    format: domains\n") + listSource("two/moved", "b.example.org", "    format: domains\n") +
		listSource("three/big", "c.example.org", "    format: domains\n") + "modes: {}\n"
	text := runExplain(t, reg, []string{"one/gone", "two/moved", "three/big"}, map[string]string{"https://a.example.org/x": "", "https://b.example.org/x": "", "https://c.example.org/x": ""},
		map[string]*fetch.Error{
			"https://a.example.org/list.txt": {Code: fetch.CodeRefused, Status: 404, Cause: fetch.CauseStatus, Media: "html"},
			"https://b.example.org/list.txt": {Code: fetch.CodeRefused, Cause: fetch.CauseRedirect, Host: "files.example.net"},
			"https://c.example.org/list.txt": {Code: fetch.CodeTooLarge, Status: 200, Cause: fetch.CauseDeclaredSize, Media: "text", Size: 99999},
		})
	wantLines(t, text,
		"r1 request id=one/gone what=licence name=licence try=1 of=1 result=answered cause=none status=200 type=none",
		"r1 request id=one/gone what=data name=list.txt try=1 of=1 result=refused cause=status status=404 type=html bytes=0 limit=65536 declared=0 seconds=0 redirect_host=none\n",
		"r1 request id=two/moved what=data name=list.txt try=1 of=1 result=refused cause=redirect status=0 type=none bytes=0 limit=65536 declared=0 seconds=0 redirect_host=files.example.net\n",
		"r1 request id=three/big what=data name=list.txt try=1 of=1 result=too_large cause=declared_size status=200 type=text bytes=0 limit=65536 declared=99999 seconds=0",
	)
}

// Catches: a known-address refusal that does not say what was expected and what the file holds.
func TestKnownMismatchSaysBothCountries(t *testing.T) {
	var out bytes.Buffer
	r := &run{Config: Config{Out: &out}}
	r.knownMismatch([]geoipimport.KnownMismatch{{Addr: netip.MustParseAddr("2001:4860:4860::8888"), Want: "US", Got: "CA"}})
	if want := "r1 known-mismatch kind=Country check=known addr=2001:4860:4860::8888 expected=US found=CA\n"; out.String() != want {
		t.Errorf("%q", out.String())
	}
}

// Catches: a diagnosis that cannot read its file ending the run; and shapes past the bound dropped without a word.
func TestExplainNeverEndsTheRunAndSaysWhatItDropped(t *testing.T) {
	var out bytes.Buffer
	reg := parseRegistry(t, listSource("one/a", "a.example.org", "    format: domains\n")+"modes: {}\n")
	r := &run{Config: Config{Out: &out, Registry: reg}, explained: map[string]string{}}
	s, _ := reg.Get("one/a")
	if err := r.tryExplain(context.Background(), s, []string{t.TempDir() + "/absent.gz"}, "empty"); err != nil {
		t.Fatal(err)
	}
	sk := newSkipped()
	for i := range maxShapes + 3 {
		// A distinct shape for each number: its bits written in two bytes that a shape keeps.
		sk.note(parse.Note{Why: parse.WhyNotName, Text: []byte(strings.NewReplacer("0", "*", "1", "/").Replace(fmt.Sprintf("%b", i)))})
	}
	r.printSkipped("one/a", "list.txt", sk)
	wantLines(t, out.String(), "r1 explain id=one/a result=failed\n", "r1 skipped-shape-more id=one/a file=list.txt lines=3\n")
	if n := strings.Count(out.String(), "r1 skipped-shape id="); n != topShapes {
		t.Errorf("%d shapes printed, want %d", n, topShapes)
	}
}

// A split list that cannot be read says what was asked and, for its manifest, the masked form of each line, so that a manifest
// in a form nobody has seen can be read from one run. A throttled request says how long it was told to wait.
//
// Mutations: no line for a manifest that was refused; a name of the manifest printed; a part that was not found left out; the
// Retry-After not printed.
func TestExplainShowsTheFormOfARefusedManifest(t *testing.T) {
	src := "  - id: one/split\n    class: filters\n    urls: [https://a.example.org/big.manifest.txt]\n    max_parts: 3\n    format: domains\n    licence: MIT\n" +
		"    licence_url: https://a.example.org/LICENSE\n    notice: \"n\"\n    max_bytes: 4096\n    match: suffix\n    expect: {min: 1, max: 100}\n" +
		"    licence_sha256: " + hexSum(licText) + "\n    announced: \"2026-12-23\"\nmodes: {}\n"
	text := runExplain(t, src, []string{"one/split"}, map[string]string{
		"https://a.example.org/big.manifest.txt": "0a1b2c  secretbig1.txt\n",
	}, nil)
	wantLines(t, text,
		"r1 source id=one/split result=bad_file\n",
		"r1 request id=one/split what=data name=big.manifest.txt try=1 of=1 result=answered",
		"r1 manifest id=one/split bytes=23 lines=1\n",
		`r1 manifest-shape id=one/split line=1 bytes=22 part=none exact_name=no text="9a9a9a  aaaaaaaaa9.aaa"`,
	)
	// A line that is the list's own name with a number says the number, which is no name of the list's content.
	text = runExplain(t, src, []string{"one/split"}, map[string]string{
		"https://a.example.org/big.manifest.txt": "big0.txt\nBIG2.txt\nbigsecret.txt\n",
	}, nil)
	wantLines(t, text,
		"r1 source id=one/split result=bad_file\n",
		`line=1 bytes=8 part=0 exact_name=yes text="aaa9.aaa"`,
		`line=2 bytes=8 part=2 exact_name=no text="aaa9.aaa"`,
		`line=3 bytes=13 part=none exact_name=no text="aaaaaaaaa.aaa"`,
	)
	// The manifest is in the form, and the second part is not there.
	text = runExplain(t, src, []string{"one/split"}, map[string]string{
		"https://a.example.org/big.manifest.txt": "big1.txt\nbig2.txt\n",
		"https://a.example.org/big1.txt":         "secretone.com\n",
	}, map[string]*fetch.Error{
		"https://a.example.org/big2.txt": {Code: fetch.CodeRefused, Status: 404, Cause: fetch.CauseStatus, RetryAfter: 2 * time.Hour},
	})
	wantLines(t, text,
		"r1 source id=one/split result=refused\n",
		"r1 request id=one/split what=part name=big1.txt try=1 of=1 result=answered",
		"r1 request id=one/split what=part name=big2.txt try=1 of=1 result=refused cause=status status=404",
		"retry_after_seconds=7200\n",
		"r1 manifest id=one/split bytes=18 lines=2\n",
	)
}
