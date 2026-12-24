package offline_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

var clock = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func now() time.Time { return clock }

const (
	licenceURL = "https://lic.example.org/LICENSE"
	listURL    = "https://a.example.org/a.txt"
	list2URL   = "https://b.example.org/b.txt"
	svcURL     = "https://c.example.org/services.txt"
	geoURL     = "https://d.example.org/{yyyy-mm}/%s.mmdb.gz"
)

var (
	licenceText = []byte("Licence text, line one.\nLine two.\n")
	listBody    = []byte("# Last modified: 25 Nov 2026 07:34 UTC\nexample.com\nexample.net\n")
	list2Body   = []byte("other.example\n")
)

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

func listSrc(id string, class source.Class, url string) string {
	return fmt.Sprintf("  - id: %s\n    class: %s\n    urls: [%s]\n    format: domains\n    licence: MIT\n    licence_url: %s\n    licence_sha256: %s\n    notice: \"n\"\n    expect: {min: 1, max: 1000}\n    max_bytes: 4096\n    match: suffix\n    announced: \"2026-12-01\"\n",
		id, class, url, licenceURL, sha(licenceText))
}

func geoSrc() string {
	var urls []string
	for _, k := range []string{"city", "asn", "country"} {
		urls = append(urls, "'"+fmt.Sprintf(geoURL, k)+"'")
	}
	return fmt.Sprintf("  - id: dbip\n    class: geoip\n    urls: [%s]\n    format: mmdb\n    licence: CC-BY-4.0\n    licence_url: %s\n    licence_sha256: %s\n    notice: \"n\"\n    period: 720h\n    max_age: 120d\n    expect_modes:\n      ir_ipv4: {min: 1, max: 10}\n      ir_ipv6_64s: {min: 1, max: 10}\n    max_bytes: 4096\n    announced: \"2026-12-01\"\n",
		strings.Join(urls, ", "), licenceURL, sha(licenceText))
}

func registry(t *testing.T, extra ...string) *source.Registry {
	t.Helper()
	src := listSrc("one/a", source.ClassFilters, listURL) + listSrc("two/b", source.ClassFilters, list2URL) +
		listSrc("bootmortis", source.ClassServices, svcURL) + geoSrc() + strings.Join(extra, "")
	reg, err := source.Parse([]byte("version: 1\ndefs: {}\nsources:\n" + src + "modes: {}\n"))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	return reg
}

// fake serves bodies by URL and counts the requests, so a test can say that nothing was asked.
type fake struct {
	mu      sync.Mutex
	replies map[string][]byte
	calls   int
}

func served() *fake {
	f := &fake{replies: map[string][]byte{
		licenceURL: licenceText, listURL: listBody, list2URL: list2Body, svcURL: []byte("svc.example\n"),
	}}
	for _, k := range []string{"city", "asn", "country"} {
		for _, m := range []string{"2026-12", "2026-11"} {
			f.replies[strings.ReplaceAll(fmt.Sprintf(geoURL, k), "{yyyy-mm}", m)] = gz([]byte("mmdb " + k))
		}
	}
	return f
}

func (f *fake) Get(_ context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	f.mu.Lock()
	f.calls++
	body, ok := f.replies[req.URL]
	f.mu.Unlock()
	if !ok {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeRefused, Status: 404}
	}
	if _, err := dst.Write(body); err != nil {
		return fetch.Response{}, err
	}
	return fetch.Response{Status: 200, Headers: map[string]string{}}, nil
}

func (f *fake) requests() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

func chk(reg *source.Registry, class source.Class) offline.Check {
	return offline.Check{Class: class, Registry: reg, Now: now}
}

func run(t *testing.T, reg *source.Registry, class source.Class, g fetch.Getter, b fs.FS, allowFailed bool) (string, offline.Report, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "dir")
	c := chk(reg, class)
	c.AllowFailed = allowFailed
	rep, err := offline.Fetch{Check: c, Getter: g, Out: out, Base: b}.Run(context.Background())
	return out, rep, err
}

// goodBase is a base that passes the judgement of the panel with its floors on (S11 asks 100,000 never-proxied rows, 100 protected and 50
// infrastructure ones), so a test that wants a base refused changes one thing in it.
func goodBase(t *testing.T) fstest.MapFS {
	t.Helper()
	var nr, prot, deny strings.Builder
	for i := 0; i < 100_050; i++ {
		fmt.Fprintf(&nr, "domain nr%d.example-ir.com\n", i)
	}
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&prot, "p%d.example.ir\n", i)
	}
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&deny, "cdn%d.example.net\n", i)
	}
	const services = `[
 {"slug":"google","wire_id":1,"category":"tools","name_en":"Google","name_fa":"گوگل","name_fa_reviewed":true,"source":"v2fly","license":"MIT",
  "geosite":["google"],"aliases":["google"],"single_reviewed":true,
  "domains":[{"pattern":"google.com","kind":"domain","source":"v2fly","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]},
 {"slug":"digikala","wire_id":4,"category":"shop","name_en":"Digikala","name_fa":"دیجی‌کالا","source":"own","license":"MIT","iranian":true,"single_reviewed":true,
  "domains":[{"pattern":"digikala.com","kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]}
]`
	return fstest.MapFS{
		base.FileServices:       {Data: []byte(services)},
		base.FileLosses:         {Data: []byte("# slug reason\n")},
		base.FileNoRedirect:     {Data: []byte(nr.String())},
		base.FileNoRedirectDeny: {Data: []byte("sanctions.example\n")},
		base.FileProtected:      {Data: []byte(prot.String())},
		base.FileSentinels:      {Data: []byte("sentinels:\n  - host: google.com\n    services: [google]\n")},
		base.FileDenylist:       {Data: []byte(deny.String())},
		base.FileParents:        {Data: []byte("google.com\n")},
		base.FileRewrites: {Data: []byte(`[{"kind":"safe_search","name":"www.google.com","target":"forcesafesearch.google.com"},
		                       {"kind":"youtube","name":"www.youtube.com","target":"restrict.youtube.com"}]`)},
		base.FileCommon:     {Data: []byte("apple.com\n")},
		base.FileGovernment: {Data: []byte("gov.example\n")},
		base.FileClickbait:  {Data: []byte("clickbait.example\n")},
		base.FileDrugs:      {Data: []byte("drugs.example\n")},
	}
}

func read(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The directory is the one the importer reads: the same reader accepts it, the hash and the stored bytes agree, and a second reader (the
// check) finds nothing more to say.
func TestAFiltersRunWritesTheDirectoryTheImporterReads(t *testing.T) {
	reg := registry(t)
	dir, rep, err := run(t, reg, source.ClassFilters, served(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Sources) != 2 || rep.Sources[0].ID != "one/a" || rep.Sources[0].Result != fetcher.ResultOK || rep.Sources[0].Files != 1 {
		t.Fatalf("report %+v", rep)
	}
	if _, err := fetcher.ReadManifest(os.DirFS(dir), reg, source.ClassFilters); err != nil {
		t.Fatalf("the importer's reader refuses the directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "base")); err == nil {
		t.Fatal("a filters directory holds a base")
	}
	// Every name the manifest holds is a path a bundle may carry (shared/manifest.CheckPath), so the directory can be packed.
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, _ := filepath.Rel(dir, p)
		return manifest.CheckPath(filepath.ToSlash(rel))
	})
	if err != nil {
		t.Fatalf("a path of the directory cannot be in a bundle: %v", err)
	}
}

// A hand edit between the fetch and the signature is found by the hash. Each of the three edits fails the check, so the check really
// reads the bytes, the size and the licence.
func TestACheckFindsABytesChangeASizeChangeAndAStrayFile(t *testing.T) {
	reg := registry(t)
	for name, edit := range map[string]func(dir string){
		"a data file replaced": func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "one~a", "0.gz"), gz([]byte("evil.example\n")), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"the licence replaced": func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "one~a", "licence.gz"), gz([]byte("other licence")), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a stray file": func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "one~a", "1.gz"), gz([]byte("x")), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a stray file at the top": func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a base in a filters directory": func(dir string) {
			if err := os.Mkdir(filepath.Join(dir, "base"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "base", base.FileServices), []byte("[]"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _, err := run(t, reg, source.ClassFilters, served(), nil, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := offline.Directory(os.DirFS(dir), chk(reg, source.ClassFilters)); err != nil {
				t.Fatalf("the unedited directory fails: %v", err)
			}
			edit(dir)
			if _, err := offline.Directory(os.DirFS(dir), chk(reg, source.ClassFilters)); err == nil {
				t.Fatal("an edited directory passed the check")
			}
		})
	}
}

// A source that failed leaves a bundle without it; that is refused unless the person says so, and the failed one is named by id only.
func TestAFailedSourceRefusesTheBundleUnlessAllowed(t *testing.T) {
	reg := registry(t)
	g := served()
	delete(g.replies, list2URL)
	dir, _, err := run(t, reg, source.ClassFilters, g, nil, false)
	if err == nil || !strings.Contains(err.Error(), "two/b") {
		t.Fatalf("err %v: a failed source must refuse the bundle and name it", err)
	}
	if _, serr := os.Stat(dir); serr == nil {
		t.Fatal("a refused run left its directory")
	}
	dir, rep, err := run(t, reg, source.ClassFilters, g, nil, true)
	if err != nil {
		t.Fatalf("AllowFailed: %v", err)
	}
	if got := rep.Failed(); len(got) != 1 || got[0] != "two/b" {
		t.Fatalf("failed %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "two~b")); err == nil {
		t.Fatal("a failed source has a directory")
	}
}

// With nothing announced a run asks for nothing and writes no bundle: an empty signed bundle would only look like a release.
func TestAClassWithNothingAnnouncedWritesNoBundle(t *testing.T) {
	shipped, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	// The shipped registry as it is before anything is announced, so that the test stays true after the file announces its sources.
	reg := shipped.Unannounced()
	g := served()
	for _, class := range offline.Classes() {
		var b fs.FS
		if class == source.ClassServices {
			b = goodBase(t)
		}
		dir, _, err := run(t, reg, class, g, b, false)
		if err == nil {
			t.Fatalf("%s: a run with nothing announced made a bundle", class)
		}
		if _, serr := os.Stat(dir); serr == nil {
			t.Fatalf("%s: the refused run left a directory", class)
		}
	}
	if g.requests() != 0 {
		t.Fatalf("%d requests were made for sources the owner was not told about", g.requests())
	}
}

// A services directory holds the judged base, byte for byte, beside the sources; the files come from the bytes that were judged.
func TestAServicesRunAddsTheJudgedBase(t *testing.T) {
	reg := registry(t)
	b := goodBase(t)
	dir, rep, err := run(t, reg, source.ClassServices, served(), b, false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.BaseServices != 2 {
		t.Fatalf("base services %d, want 2", rep.BaseServices)
	}
	for name, f := range b {
		if got := read(t, filepath.Join(dir, "base", name)); !bytes.Equal(got, f.Data) {
			t.Errorf("base/%s differs from the base that was judged", name)
		}
	}
	files, err := base.ReadFS(os.DirFS(filepath.Join(dir, "base")))
	if err != nil || len(files) != len(base.Names()) {
		t.Fatalf("the importer's base reader: %d files, %v", len(files), err)
	}
}

// The base is judged before the first request and with the floors of the panel on: a base the panel would hold costs no download.
func TestABaseThatThePanelWouldRefuseIsStoppedBeforeAnyRequest(t *testing.T) {
	reg := registry(t)
	for name, mutate := range map[string]func(fstest.MapFS){
		"under the never-proxied floor": func(b fstest.MapFS) {
			b[base.FileNoRedirect] = &fstest.MapFile{Data: []byte("domain a.example-ir.com\n")}
		},
		"a file outside the closed list": func(b fstest.MapFS) { b["extra.txt"] = &fstest.MapFile{Data: []byte("x")} },
		"a service with another shape":   func(b fstest.MapFS) { b[base.FileServices] = &fstest.MapFile{Data: []byte(`[{"slug":1}]`)} },
	} {
		t.Run(name, func(t *testing.T) {
			b := goodBase(t)
			mutate(b)
			g := served()
			dir, _, err := run(t, reg, source.ClassServices, g, b, false)
			if err == nil {
				t.Fatal("a base the panel refuses was bundled")
			}
			if g.requests() != 0 {
				t.Fatalf("%d requests before the base was judged", g.requests())
			}
			if _, serr := os.Stat(dir); serr == nil {
				t.Fatal("a directory was made for a refused base")
			}
		})
	}
}

// The base belongs to the services bundle alone, and a services bundle has one.
func TestTheBaseGoesWithServicesAndOnlyWithServices(t *testing.T) {
	reg := registry(t)
	if _, _, err := run(t, reg, source.ClassServices, served(), nil, false); err == nil {
		t.Error("a services run with no base")
	}
	for _, class := range []source.Class{source.ClassFilters, source.ClassGeoIP} {
		if _, _, err := run(t, reg, class, served(), goodBase(t), false); err == nil {
			t.Errorf("a %s run took a base", class)
		}
	}
	// A directory of services whose base/ was removed by hand is refused by the check.
	dir, _, err := run(t, reg, source.ClassServices, served(), goodBase(t), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "base")); err != nil {
		t.Fatal(err)
	}
	if _, err := offline.Directory(os.DirFS(dir), chk(reg, source.ClassServices)); err == nil {
		t.Error("a services directory with no base passed")
	}
}

// The previous base is the only history offline: an id that moved to another slug is refused, as the panel would refuse it.
func TestAWireIDThatNamedAnotherSlugIsRefusedWithThePreviousBase(t *testing.T) {
	reg := registry(t)
	prev := goodBase(t)
	prev[base.FileServices] = &fstest.MapFile{Data: bytes.ReplaceAll(prev[base.FileServices].Data, []byte(`"slug":"digikala","wire_id":4`), []byte(`"slug":"old-name","wire_id":4`))}
	c := chk(reg, source.ClassServices)
	c.Previous = prev
	out := filepath.Join(t.TempDir(), "d")
	_, err := offline.Fetch{Check: c, Getter: served(), Out: out, Base: goodBase(t)}.Run(context.Background())
	if err == nil {
		t.Fatal("a wire id of another slug was bundled")
	}
	// The same base against itself as the previous one is fine.
	c.Previous = goodBase(t)
	if _, err := (offline.Fetch{Check: c, Getter: served(), Out: filepath.Join(t.TempDir(), "d"), Base: goodBase(t)}).Run(context.Background()); err != nil {
		t.Fatalf("the base against itself: %v", err)
	}
}

// GeoIP files are stored as published, so their hash is of the stored bytes; a changed byte fails the check there too.
func TestAGeoipRunKeepsThePublishedFilesAndChecksThem(t *testing.T) {
	reg := registry(t)
	dir, _, err := run(t, reg, source.ClassGeoIP, served(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dir, "dbip", "0.gz")); !bytes.Equal(got, gz([]byte("mmdb city"))) {
		t.Fatal("a GeoIP file is not stored as published")
	}
	if err := os.WriteFile(filepath.Join(dir, "dbip", "1.gz"), gz([]byte("another asn")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := offline.Directory(os.DirFS(dir), chk(reg, source.ClassGeoIP)); err == nil {
		t.Fatal("a replaced GeoIP file passed")
	}
}

// An output directory that exists is never removed: Run makes the directory, so a refusal to make it must not take another's away.
func TestAnExistingOutputDirectoryIsLeftAlone(t *testing.T) {
	out := t.TempDir()
	keep := filepath.Join(out, "keep.txt")
	if err := os.WriteFile(keep, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := registry(t)
	_, err := offline.Fetch{Check: chk(reg, source.ClassFilters), Getter: served(), Out: out}.Run(context.Background())
	if err == nil {
		t.Fatal("an existing directory was written into")
	}
	if string(read(t, keep)) != "mine" {
		t.Fatal("the existing directory was changed")
	}
}

// Every id of the embedded registry gives a path a bundle may carry, with every file name a source can have, so no source can be
// added that the builder could not pack (13). The base names are checked the same way.
func TestEveryRegistryDirectoryIsABundlePath(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, s := range reg.Sources() {
		for _, f := range []string{"0.gz", "1.gz", "2.gz", "3.gz", "licence.gz"} {
			p := s.Dir() + "/" + f
			if err := manifest.CheckPath(p); err != nil {
				t.Errorf("%s: %v", p, err)
			}
			// The manifest refuses two paths that differ only by case, which Windows would write to one file.
			if other, dup := seen[strings.ToLower(p)]; dup && other != p {
				t.Errorf("%s and %s fold to one path", p, other)
			}
			seen[strings.ToLower(p)] = p
		}
	}
	for _, n := range base.Names() {
		if err := manifest.CheckPath("base/" + n); err != nil {
			t.Errorf("base/%s: %v", n, err)
		}
	}
}
