package fetcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

const (
	aURL = "https://a.example.org/a.txt"
	bURL = "https://b.example.org/b.txt"
)

var listBody = []byte("# Last modified: 25 Nov 2026 07:34 UTC\nexample.com\nexample.net\n")

func twoSources(t *testing.T) *source.Registry {
	return registry(t,
		listSource("one/a", source.ClassFilters, "", aURL),
		listSource("two/b", source.ClassFilters, "", bURL),
	)
}

func served() *fakeGetter {
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	g.set(aURL, reply{body: listBody, etag: `"v1"`, lastMod: "Tue, 25 Nov 2026 07:34:00 GMT"})
	g.set(bURL, reply{body: []byte("other.example\n")})
	return g
}

// The directory of 6.1: the hash is of the bytes as the upstream sent them, the stored file is their gzip, the licence text is beside
// it, and the whole is a manifest the one reader accepts.
func TestAClassRunWritesTheDirectoryTheImporterReads(t *testing.T) {
	reg := twoSources(t)
	f := newFetcher(t, reg, &memState{})
	dir, m := mustRun(t, f, source.ClassFilters, served())

	if len(m.Sources) != 2 || m.Sources[0].ID != "one/a" || m.Sources[1].ID != "two/b" {
		t.Fatalf("entries are not in registry order: %+v", m.Sources)
	}
	e := entryOf(t, m, "one/a")
	if e.Result != ResultOK || len(e.Files) != 1 || e.Files[0].Name != "0.gz" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Files[0].SHA256 != hexsum(listBody) || e.Files[0].Size != int64(len(listBody)) {
		t.Errorf("hash or size of the body is wrong: %+v", e.Files[0])
	}
	if e.Files[0].LastModified != "Tue, 25 Nov 2026 07:34:00 GMT" || e.ETag != `"v1"` {
		t.Errorf("validators lost: %+v", e)
	}
	if !e.FetchedAt.Equal(clockNow) {
		t.Errorf("fetched_at = %v", e.FetchedAt)
	}
	if got := gunzipFile(t, filepath.Join(dir, "one~a", "0.gz")); !bytes.Equal(got, listBody) {
		t.Errorf("stored file holds %q", got)
	}
	if got := gunzipFile(t, filepath.Join(dir, "one~a", LicenceFile)); !bytes.Equal(got, licenceText) {
		t.Errorf("licence file holds %q", got)
	}
	if e.Licence == nil || e.Licence.SHA256 != hexsum(licenceText) {
		t.Errorf("licence blob = %+v", e.Licence)
	}
}

// 6.2: a source's licence text first, and a text two sources share is asked for once.
func TestLicenceIsAskedFirstAndOncePerURL(t *testing.T) {
	reg := registry(t, listSource("one/a", source.ClassFilters, "", aURL))
	g := served()
	f := newFetcher(t, reg, &memState{})
	mustRun(t, f, source.ClassFilters, g)
	if u := g.urls(); len(u) != 2 || u[0] != licenceURL || u[1] != aURL {
		t.Fatalf("order of requests = %v", u)
	}

	reg = twoSources(t)
	g = served()
	mustRun(t, newFetcher(t, reg, &memState{}), source.ClassFilters, g)
	if n := len(g.callsTo(licenceURL)); n != 1 {
		t.Errorf("the shared licence was asked for %d times", n)
	}
}

// runEmpty runs a class that has nothing to ask and checks that it says so and writes nothing: an empty directory would be imported and
// recorded as a good fetch (p6-ops 6.7).
func runEmpty(t *testing.T, f *Fetcher, class source.Class, g *fakeGetter, want error) {
	t.Helper()
	dir := t.TempDir()
	if err := f.Func(class)(context.Background(), g, dir); !errors.Is(err, want) {
		t.Fatalf("%s: run = %v, want %v", class, err, want)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("%s: a run that asked nothing wrote %v (%v)", class, ents, err)
	}
}

// Fixed rule 4: a source the owner was not told about is never fetched. The shipped registry with nothing announced
// names the same URLs, so a run of every class over it asks for nothing and says no source is on.
//
// Mutation: an empty run returns nil again, so the engine records a fetch of nothing as a success.
func TestAnUnannouncedSourceIsNeverFetched(t *testing.T) {
	shipped, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	reg := shipped.Unannounced()
	g := served()
	f := newFetcher(t, reg, &memState{})
	for _, c := range []source.Class{source.ClassFilters, source.ClassServices, source.ClassGeoIP} {
		runEmpty(t, f, c, g, updates.ErrNoSource)
	}
	if u := g.urls(); len(u) != 0 {
		t.Fatalf("requests were made: %v", u)
	}
}

// One announced and one not: only the announced one is asked for, and the other is refused when it is named directly.
func TestOnlyAnnouncedSourcesAreFetched(t *testing.T) {
	reg := registry(t,
		listSource("one/a", source.ClassFilters, "", aURL),
		listSource("two/b", source.ClassFilters, "unannounced", bURL),
	)
	g := served()
	f := newFetcher(t, reg, &memState{})
	_, m := mustRun(t, f, source.ClassFilters, g)
	if len(m.Sources) != 1 || m.Sources[0].ID != "one/a" {
		t.Fatalf("entries = %+v", m.Sources)
	}
	for _, u := range g.urls() {
		if u == bURL {
			t.Fatal("the unannounced source was asked for")
		}
	}

	s, _ := reg.Get("two/b")
	r := &run{f: f}
	if _, err := r.fetchOne(context.Background(), job{src: s}); !errors.Is(err, ErrNotAnnounced) {
		t.Fatalf("fetchOne of an unannounced source = %v", err)
	}
}

// The classes do not meet: a run of one fetches only its own sources.
func TestAClassRunTakesOnlyItsOwnSources(t *testing.T) {
	reg := registry(t,
		listSource("one/a", source.ClassFilters, "", aURL),
		listSource("svc", source.ClassServices, "", bURL),
	)
	g := served()
	_, m := mustRun(t, newFetcher(t, reg, &memState{}), source.ClassServices, g)
	if len(m.Sources) != 1 || m.Sources[0].ID != "svc" {
		t.Fatalf("entries = %+v", m.Sources)
	}
}

// A source that is off, or younger than its period, is not asked for; a source one second past the period less its slack is.
//
// Mutation: a run whose only source that is on is still young says no source is on (the class would turn stale although healthy).
func TestOffAndYoungSourcesAreSkipped(t *testing.T) {
	reg := twoSources(t)
	st := &memState{}
	st.put("one/a", SourceState{Off: true})
	st.put("two/b", SourceState{LastSuccess: clockNow.Add(-2 * time.Hour)})
	g := served()
	runEmpty(t, newFetcher(t, reg, st), source.ClassFilters, g, updates.ErrNothingDue)
	if len(g.urls()) != 0 {
		t.Fatalf("a skipped source was fetched: %v", g.urls())
	}

	// 24 h period with a tenth of slack: 21 h 36 min is the threshold.
	for _, tc := range []struct {
		age  time.Duration
		want bool
	}{
		{21*time.Hour + 35*time.Minute, false},
		{21*time.Hour + 37*time.Minute, true},
		{23*time.Hour + 55*time.Minute, true},
	} {
		st.put("two/b", SourceState{LastSuccess: clockNow.Add(-tc.age)})
		st.put("one/a", SourceState{Off: true})
		if !tc.want {
			runEmpty(t, newFetcher(t, reg, st), source.ClassFilters, served(), updates.ErrNothingDue)
			continue
		}
		if _, m := mustRun(t, newFetcher(t, reg, st), source.ClassFilters, served()); len(m.Sources) != 1 {
			t.Errorf("age %v: entries = %+v, want the due source", tc.age, m.Sources)
		}
	}
}

// A source that fails is recorded with its code and no file, and the others go on (6.1).
func TestAFailedSourceDoesNotStopTheRest(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    reply
		want updates.Code
	}{
		{"a 404", reply{status: 404}, updates.CodeRefused},
		{"a refusal by the client", reply{err: &fetch.Error{Code: fetch.CodeRefused}}, updates.CodeRefused},
		{"a server error", reply{err: &fetch.Error{Code: fetch.CodeUnreachable, Status: 500}}, updates.CodeUnreachable},
		{"a body above max_bytes", reply{body: bytes.Repeat([]byte("x.example\n"), 1000)}, updates.CodeTooLarge},
		{"a body that drops half way", reply{body: listBody, partial: true}, updates.CodeUnreachable},
		{"an error the client has no word for", reply{err: errors.New("odd")}, updates.CodeUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := twoSources(t)
			g := served()
			g.set(aURL, tc.r)
			dir, m := mustRun(t, newFetcher(t, reg, &memState{}), source.ClassFilters, g)
			bad := entryOf(t, m, "one/a")
			if code(bad.Result) != tc.want || len(bad.Files) != 0 || bad.Licence != nil || bad.ETag != "" {
				t.Fatalf("entry = %+v, want code %s and nothing else", bad, tc.want)
			}
			if exists(dir, "one~a") {
				t.Error("a failed source left a directory")
			}
			good := entryOf(t, m, "two/b")
			if good.Result != ResultOK || !exists(dir, "two~b/0.gz") {
				t.Errorf("the other source did not go on: %+v", good)
			}
		})
	}
}

// 6.2: a licence text that is not UTF-8, holds a NUL, is empty or is too long fails the source, and the failure is not hidden by the
// cache for the sources that share it.
func TestABadLicenceTextFailsItsSources(t *testing.T) {
	for name, text := range map[string][]byte{
		"not UTF-8": {0xff, 0xfe, 'a'},
		"a NUL":     []byte("MIT\x00License"),
		"empty":     {},
	} {
		t.Run(name, func(t *testing.T) {
			g := served()
			g.set(licenceURL, reply{body: text})
			_, m := mustRun(t, newFetcher(t, twoSources(t), &memState{}), source.ClassFilters, g)
			for _, e := range m.Sources {
				if code(e.Result) != updates.CodeBadFile {
					t.Errorf("%s: %+v", e.ID, e)
				}
			}
			if n := len(g.callsTo(licenceURL)); n != 1 {
				t.Errorf("the failed text was asked for %d times", n)
			}
		})
	}
	g := served()
	g.set(licenceURL, reply{body: bytes.Repeat([]byte("a"), 64<<10+1)})
	_, m := mustRun(t, newFetcher(t, twoSources(t), &memState{}), source.ClassFilters, g)
	if code(entryOf(t, m, "one/a").Result) != updates.CodeTooLarge {
		t.Errorf("a long licence = %+v", m.Sources)
	}
}

// 6.2: a wrong clock refuses every answer of the class alike, so the run ends with the client's own error; a caller that went away is its
// context's error; neither writes a manifest.
func TestARunThatCannotGoOnReturnsTheCause(t *testing.T) {
	reg := twoSources(t)
	g := served()
	g.set(aURL, reply{err: &fetch.Error{Code: fetch.CodeClockWrong}})
	dir, err := runClass(t, newFetcher(t, reg, &memState{}), source.ClassFilters, g)
	if c, ok := fetch.CodeOf(err); !ok || c != fetch.CodeClockWrong {
		t.Fatalf("err = %v", err)
	}
	if exists(dir, ManifestName) {
		t.Error("a manifest was written for a run that ended")
	}

	ctx, cancel := context.WithCancel(context.Background())
	g = served()
	g.hook = func(string) { cancel() }
	err = newFetcher(t, reg, &memState{}).Func(source.ClassFilters)(ctx, g, t.TempDir())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}

	if _, err := runClass(t, newFetcher(t, reg, &memState{}), source.ClassFilters, served()); err != nil {
		t.Fatal(err)
	}
	if err := newFetcher(t, reg, &memState{}).Func(source.ClassFilters)(context.Background(), served(), filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("an unwritable directory is no failure of a source: the run must end")
	}
}

// 6.2: a file with a published SHA-256 must match it.
func TestAPublishedChecksumMustMatch(t *testing.T) {
	const cs = "https://a.example.org/a.txt.sha256"
	reg := registry(t, listSource("one/a", source.ClassFilters, "    checksum_url: "+cs+"\n", aURL), listSource("two/b", source.ClassFilters, "", bURL))
	for name, tc := range map[string]struct {
		file string
		ok   bool
	}{
		"the hash alone":      {hexsum(listBody) + "\n", true},
		"hash and file name":  {hexsum(listBody) + "  a.txt\n", true},
		"a different hash":    {hexsum([]byte("other")) + "  a.txt\n", false},
		"another file's name": {hexsum(listBody) + "  zzz.txt\n", false},
		"not a hash":          {"<html>nope</html>", false},
		// Above the cap of the file the answer is a bad checksum file (5.7 item 4), not a source that is too large.
		"a file above its cap": {strings.Repeat("a", 2*checksumBytes), false},
	} {
		t.Run(name, func(t *testing.T) {
			g := served()
			g.set(cs, reply{body: []byte(tc.file)})
			dir, m := mustRun(t, newFetcher(t, reg, &memState{}), source.ClassFilters, g)
			e := entryOf(t, m, "one/a")
			if tc.ok != (e.Result == ResultOK) {
				t.Fatalf("entry = %+v", e)
			}
			if !tc.ok && (code(e.Result) != updates.CodeBadFile || exists(dir, "one~a")) {
				t.Errorf("a refused body left files or the wrong code: %+v", e)
			}
			if entryOf(t, m, "two/b").Result != ResultOK {
				t.Error("the other source stopped")
			}
		})
	}
}

// 6.2: the validator is sent on a source of one file, only while the licence text is the newest revision's, and an answer of 304 is a
// result with no file that still carries the licence text.
func TestTheValidatorIsSentOnlyWhileTheLicenceIsUnchanged(t *testing.T) {
	reg := registry(t, listSource("one/a", source.ClassFilters, "", aURL))
	st := &memState{}
	st.put("one/a", SourceState{ETag: `"v1"`, LicenceSHA256: sum(licenceText)})
	g := served()
	dir, m := mustRun(t, newFetcher(t, reg, st), source.ClassFilters, g)
	if c := g.callsTo(aURL); len(c) != 1 || c[0].etag != `"v1"` {
		t.Fatalf("calls = %+v", c)
	}
	e := entryOf(t, m, "one/a")
	if e.Result != ResultNotModified || len(e.Files) != 0 || e.ETag != `"v1"` {
		t.Fatalf("entry = %+v", e)
	}
	if exists(dir, "one~a/0.gz") {
		t.Error("a 304 left a data file")
	}
	if e.Licence == nil || !exists(dir, "one~a/"+LicenceFile) {
		t.Error("the licence text is missing from a 304 result")
	}

	// The licence text changed: no validator, so the body arrives and the importer can hold it for the licence.
	g = served()
	g.set(licenceURL, reply{body: []byte("A new licence text.\n")})
	_, m = mustRun(t, newFetcher(t, reg, st), source.ClassFilters, g)
	if c := g.callsTo(aURL); len(c) != 1 || c[0].etag != "" {
		t.Fatalf("a changed licence still sent the validator: %+v", c)
	}
	if e := entryOf(t, m, "one/a"); e.Result != ResultOK || e.Licence.SHA256 != hexsum([]byte("A new licence text.\n")) {
		t.Fatalf("entry = %+v", e)
	}

	// No licence hash known: the validator is not trusted either.
	st.put("one/a", SourceState{ETag: `"v1"`})
	g = served()
	mustRun(t, newFetcher(t, reg, st), source.ClassFilters, g)
	if c := g.callsTo(aURL); c[0].etag != "" {
		t.Errorf("sent a validator with no licence hash: %+v", c)
	}

	// An ETag that is not printable ASCII is not sent.
	st.put("one/a", SourceState{ETag: "\xff", LicenceSHA256: sum(licenceText)})
	g = served()
	mustRun(t, newFetcher(t, reg, st), source.ClassFilters, g)
	if c := g.callsTo(aURL); c[0].etag != "" {
		t.Errorf("sent an ETag with byte 0xFF: %+v", c)
	}
}

// 6.2: an ETag the server sends that is not printable ASCII, or is too long, is not kept, and does not fail the source.
func TestAnUnusableETagIsDroppedNotFailed(t *testing.T) {
	for name, tag := range map[string]string{"a high byte": "\"ab\xffc\"", "too long": strings.Repeat("e", 257)} {
		t.Run(name, func(t *testing.T) {
			g := served()
			g.set(aURL, reply{body: listBody, etag: tag})
			_, m := mustRun(t, newFetcher(t, registry(t, listSource("one/a", source.ClassFilters, "", aURL)), &memState{}), source.ClassFilters, g)
			if e := entryOf(t, m, "one/a"); e.Result != ResultOK || e.ETag != "" {
				t.Fatalf("entry = %+v", e)
			}
		})
	}
}

// A source with several files (New Domains): files in order, no validator, one byte budget for the whole, and one bad file fails the
// source with no file left.
func TestSeveralFilesShareOneBudgetAndAreAllOrNothing(t *testing.T) {
	u := []string{"https://n.example.org/1", "https://n.example.org/2", "https://n.example.org/3"}
	reg := registry(t, listSource("nrd", source.ClassFilters, "    max_bytes: 2000\n", u...))
	body := func(n int) []byte { return bytes.Repeat([]byte("a"), n) }

	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	g.set(u[0], reply{body: body(900), etag: `"x"`})
	g.set(u[1], reply{body: body(600)})
	g.set(u[2], reply{body: body(400)})
	st := &memState{}
	st.put("nrd", SourceState{ETag: `"x"`, LicenceSHA256: sum(licenceText)})
	dir, m := mustRun(t, newFetcher(t, reg, st), source.ClassFilters, g)
	e := entryOf(t, m, "nrd")
	if e.Result != ResultOK || len(e.Files) != 3 || e.ETag != "" {
		t.Fatalf("entry = %+v", e)
	}
	for i, b := range e.Files {
		if b.Name != string(rune('0'+i))+".gz" || !exists(dir, "nrd/"+b.Name) {
			t.Errorf("file %d = %+v", i, b)
		}
	}
	for _, c := range g.calls {
		if c.etag != "" {
			t.Errorf("a validator was sent on a source of several files: %+v", c)
		}
	}

	// 900 + 600 + 600 is 2,100: the third file is cut at the 500 that remain, and the source fails.
	g.set(u[2], reply{body: body(600)})
	dir, m = mustRun(t, newFetcher(t, reg, &memState{}), source.ClassFilters, g)
	if e := entryOf(t, m, "nrd"); code(e.Result) != updates.CodeTooLarge || exists(dir, "nrd") {
		t.Fatalf("entry = %+v", e)
	}

	// The second file is missing: nothing of the first stays.
	g.set(u[2], reply{body: body(100)})
	g.set(u[1], reply{status: 404})
	dir, m = mustRun(t, newFetcher(t, reg, &memState{}), source.ClassFilters, g)
	if e := entryOf(t, m, "nrd"); code(e.Result) != updates.CodeRefused || exists(dir, "nrd") {
		t.Fatalf("entry = %+v", e)
	}
}

// 14: the compressed files of a run are held to one budget, and the source that passes it fails with no_space while the others go on.
func TestTheRawBudgetFailsTheSourceThatPassesIt(t *testing.T) {
	reg := twoSources(t)
	g := served()
	// Random-looking bytes do not compress, so the stored size follows the body.
	big := make([]byte, 3000)
	x := uint32(2463534242)
	for i := range big {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		big[i] = byte(x)
	}
	g.set(aURL, reply{body: big})
	f := newFetcherRaw(t, reg, &memState{}, 2500)
	dir, m := mustRun(t, f, source.ClassFilters, g)
	e := entryOf(t, m, "one/a")
	if code(e.Result) != updates.CodeNoSpace || exists(dir, "one~a") {
		t.Fatalf("entry = %+v", e)
	}
	if entryOf(t, m, "two/b").Result != ResultOK {
		t.Error("the small source was refused")
	}
}

// 17.5: a full disk during a write is the code no_space of the source that asked, like the module's own budget; any other write error
// is the run's.
func TestADiskFullFailsTheSourceAndAnotherWriteErrorTheRun(t *testing.T) {
	full := fmt.Errorf("write: %w", errDiskFull())
	var fl failure
	if err := classify(context.Background(), nil, full); !errors.As(err, &fl) || fl.code != updates.CodeNoSpace {
		t.Errorf("a full disk = %v, want the failure no_space", err)
	}
	other := errors.New("input/output error")
	if err := classify(context.Background(), nil, other); errors.As(err, &fl) || !errors.Is(err, other) {
		t.Errorf("another write error = %v, want an error of the run", err)
	}
}

// 6.2: at most four requests at once, one to a host; and requests to different hosts do run together, so the bound is not met by
// running one at a time. The first four jobs are on four different hosts, so each of them waits in the hook until all four are in
// flight: the test passes only if four really overlap, and it cannot pass by luck of timing.
func TestRequestsAreBoundedAndOnePerHost(t *testing.T) {
	var srcs []string
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	for i := 0; i < 8; i++ {
		id := "s" + string(rune('a'+i))
		u := "https://h" + string(rune('a'+i%6)) + ".example.org/" + id
		srcs = append(srcs, listSource(id, source.ClassFilters, "", u))
		g.set(u, reply{body: []byte("x.example\n")})
	}
	var once sync.Once
	rendezvous := make(chan struct{})
	var n int
	var mu sync.Mutex
	g.hook = func(u string) {
		if u == licenceURL {
			return
		}
		mu.Lock()
		n++
		reached := n == hostsAtOnce
		mu.Unlock()
		if reached {
			once.Do(func() { close(rendezvous) })
		}
		select {
		case <-rendezvous:
		case <-time.After(5 * time.Second):
			t.Error("the requests to different hosts never overlapped")
		}
	}
	mustRun(t, newFetcher(t, registry(t, srcs...), &memState{}), source.ClassFilters, g)
	if g.peak > hostsAtOnce {
		t.Errorf("%d requests were in flight at once", g.peak)
	}
	if g.peakHost > 1 {
		t.Errorf("%d requests to one host at once", g.peakHost)
	}
	select {
	case <-rendezvous:
	default:
		t.Error("the requests to different hosts never overlapped")
	}
	if g.peak != hostsAtOnce {
		t.Errorf("peak = %d requests in flight, want exactly %d", g.peak, hostsAtOnce)
	}
}

// A run of a class whose sources the admin switched off says no source is on and writes nothing.
//
// Mutation: the switch not read before "on" is decided, so switched-off sources look merely young.
func TestAClassWithEverySourceOffIsNoSource(t *testing.T) {
	reg := twoSources(t)
	st := &memState{}
	st.put("one/a", SourceState{Off: true})
	st.put("two/b", SourceState{Off: true, LastSuccess: clockNow})
	runEmpty(t, newFetcher(t, reg, st), source.ClassFilters, served(), updates.ErrNoSource)
}

func TestNewRefusesAnIncompleteConfig(t *testing.T) {
	reg := twoSources(t)
	for name, cfg := range map[string]Config{
		"no registry": {State: &memState{}, Now: time.Now},
		"no state":    {Registry: reg, Now: time.Now},
		"no clock":    {Registry: reg, State: &memState{}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The fetch client has one catalogue class for the three update classes, so its host list is their union.
func TestHostsAreTheUnionOfTheThreeClasses(t *testing.T) {
	reg := registry(t,
		listSource("one/a", source.ClassFilters, "", aURL),
		listSource("svc", source.ClassServices, "", bURL),
		geoSource("geo", "https://g.example.org/{yyyy-mm}.mmdb.gz"),
	)
	got := strings.Join(Hosts(reg), ",")
	for _, h := range []string{"a.example.org", "b.example.org", "g.example.org", "lic.example.org"} {
		if !strings.Contains(got, h) {
			t.Errorf("%s is not in %s", h, got)
		}
	}
}

// 5.7 item 8: a panic inside a fetch ends the run and no manifest is written, even when a second source waits on the licence text the
// panicking fetch was getting.
func TestAPanicInAFetchEndsTheRun(t *testing.T) {
	reg := twoSources(t)
	g := served()
	g.hook = func(u string) {
		if u == licenceURL {
			panic("a getter that breaks")
		}
	}
	dir, err := runClass(t, newFetcher(t, reg, &memState{}), source.ClassFilters, g)
	if err == nil {
		t.Fatal("a source panicked and the run reported success")
	}
	if exists(dir, ManifestName) {
		t.Error("a manifest was written for a run that ended in a panic")
	}
}

// The waiters of a licence text must not read a panicked fetch as an empty text that was fetched: they get an error, which no source
// turns into a licence file.
func TestAPanickedLicenceFetchLeavesAnErrorForTheWaiters(t *testing.T) {
	reg := twoSources(t)
	g := served()
	g.hook = func(u string) {
		if u == licenceURL {
			panic("a getter that breaks")
		}
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r := &run{f: newFetcher(t, reg, &memState{}), root: root, pace: newPacer(g, nil, sleep), licences: map[string]*licence{}, cancel: func() {}}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic did not reach the caller")
			}
		}()
		_, _ = r.licenceOf(context.Background(), r.pace.source(), licenceURL)
	}()
	text, err := r.licenceOf(context.Background(), r.pace.source(), licenceURL)
	if !errors.Is(err, errLicenceUnfinished) || len(text) != 0 {
		t.Fatalf("a waiter got %q, %v", text, err)
	}
}
