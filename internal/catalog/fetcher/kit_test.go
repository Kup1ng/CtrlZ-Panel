package fetcher

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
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

// reply is what the fake serves for one URL.
type reply struct {
	status  int // 0 is 200
	body    []byte
	etag    string
	lastMod string
	err     error
	// retryAfter is the Retry-After of a 429 or 503.
	retryAfter time.Duration
	// partial writes half the body and then fails, as a connection that drops mid-body does.
	partial bool
}

// call is one request the fake saw.
type call struct{ url, etag string }

// fakeGetter serves bodies by URL, records the requests and measures how many were in flight at once. It stands in for the real
// client, so no test here can reach a network.
type fakeGetter struct {
	mu      sync.Mutex
	replies map[string]reply
	// first are answers a URL gives before its lasting one, in order.
	first map[string][]reply
	calls []call

	inflight, peak int
	perHost        map[string]int
	peakHost       int
	// hook runs while the request is in flight, before the answer.
	hook func(url string)
}

func newFake() *fakeGetter {
	return &fakeGetter{replies: map[string]reply{}, first: map[string][]reply{}, perHost: map[string]int{}}
}

func (g *fakeGetter) set(u string, r reply) { g.mu.Lock(); g.replies[u] = r; g.mu.Unlock() }

func (g *fakeGetter) urls() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.calls))
	for i, c := range g.calls {
		out[i] = c.url
	}
	return out
}

func (g *fakeGetter) callsTo(u string) []call {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []call
	for _, c := range g.calls {
		if c.url == u {
			out = append(out, c)
		}
	}
	return out
}

func (g *fakeGetter) Get(ctx context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	pu, _ := url.Parse(req.URL)
	host := pu.Hostname()
	g.mu.Lock()
	g.calls = append(g.calls, call{req.URL, req.ETag})
	g.inflight++
	g.perHost[host]++
	g.peak = max(g.peak, g.inflight)
	g.peakHost = max(g.peakHost, g.perHost[host])
	r, ok := g.replies[req.URL]
	if q := g.first[req.URL]; len(q) > 0 {
		r, ok, g.first[req.URL] = q[0], true, q[1:]
	}
	hook := g.hook
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.inflight--
		g.perHost[host]--
		g.mu.Unlock()
	}()
	if hook != nil {
		hook(req.URL)
	}
	if err := ctx.Err(); err != nil {
		return fetch.Response{}, err
	}
	if !ok {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeRefused, Status: 404}
	}
	if r.err != nil {
		return fetch.Response{}, r.err
	}
	if r.status == 304 || (req.ETag != "" && r.etag == req.ETag) {
		return fetch.Response{Status: 304, NotModified: true, ETag: r.etag}, nil
	}
	if r.status >= 500 || r.status == 429 {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeUnreachable, Status: r.status, RetryAfter: r.retryAfter}
	}
	if r.status != 0 && r.status != 200 {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeRefused, Status: r.status}
	}
	body := r.body
	if r.partial {
		if _, err := dst.Write(body[:len(body)/2]); err != nil {
			return fetch.Response{}, err
		}
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeUnreachable}
	}
	if int64(len(body)) > req.MaxBytes {
		if _, err := dst.Write(body[:req.MaxBytes]); err != nil {
			return fetch.Response{}, err
		}
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeTooLarge}
	}
	if _, err := dst.Write(body); err != nil {
		return fetch.Response{}, err
	}
	resp := fetch.Response{Status: 200, ETag: r.etag, Headers: map[string]string{}}
	if r.lastMod != "" {
		resp.Headers["Last-Modified"] = r.lastMod
	}
	return resp, nil
}

// memState is a store in a map.
type memState struct {
	mu sync.Mutex
	m  map[string]SourceState
}

func (s *memState) Source(_ context.Context, id string) (SourceState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[id], nil
}

func (s *memState) put(id string, st SourceState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]SourceState{}
	}
	s.m[id] = st
}

var clockNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

const licenceURL = "https://lic.example.org/LICENSE"

var licenceText = []byte("Licence text, line one.\nLine two with a café.\n")

func sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func hexsum(b []byte) string { return hex.EncodeToString(sum(b)) }

// listSource is the registry text of one announced text list.
func listSource(id string, class source.Class, extra string, urls ...string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "  - id: %s\n    class: %s\n    urls:\n", id, class)
	for _, u := range urls {
		fmt.Fprintf(&sb, "      - %s\n", u)
	}
	fmt.Fprintf(&sb, "    format: domains\n    licence: MIT\n    licence_url: %s\n    licence_sha256: %s\n    notice: \"n\"\n", licenceURL, hexsum(licenceText))
	if !strings.Contains(extra, "expect:") {
		sb.WriteString("    expect: {min: 1, max: 1000}\n")
	}
	if !strings.Contains(extra, "max_bytes:") {
		sb.WriteString("    max_bytes: 4096\n")
	}
	sb.WriteString("    match: suffix\n")
	if !strings.Contains(extra, "announced:") && !strings.Contains(extra, "unannounced") {
		sb.WriteString("    announced: \"2026-12-01\"\n")
	}
	sb.WriteString(strings.ReplaceAll(extra, "unannounced", ""))
	return sb.String()
}

func geoSource(id string, urls ...string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "  - id: %s\n    class: geoip\n    urls:\n", id)
	for _, u := range urls {
		fmt.Fprintf(&sb, "      - %s\n", u)
	}
	fmt.Fprintf(&sb, "    format: mmdb\n    licence: CC-BY-4.0\n    licence_url: %s\n    licence_sha256: %s\n    notice: \"n\"\n", licenceURL, hexsum(licenceText))
	sb.WriteString("    period: 720h\n    max_age: 120d\n    expect_modes:\n      ir_ipv4: {min: 1, max: 10}\n      ir_ipv6_64s: {min: 1, max: 10}\n    max_bytes: 4096\n    announced: \"2026-12-01\"\n")
	return sb.String()
}

func registry(t *testing.T, sources ...string) *source.Registry {
	t.Helper()
	reg, err := source.Parse([]byte("version: 1\ndefs: {}\nsources:\n" + strings.Join(sources, "") + "modes: {}\n"))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	return reg
}

func newFetcher(t *testing.T, reg *source.Registry, st State) *Fetcher {
	t.Helper()
	return newFetcherRaw(t, reg, st, 0)
}

func newFetcherRaw(t *testing.T, reg *source.Registry, st State, raw int64) *Fetcher {
	t.Helper()
	f, err := New(Config{Registry: reg, State: st, Now: func() time.Time { return clockNow }, RawLimit: raw})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// runClass runs one class into a fresh directory.
func runClass(t *testing.T, f *Fetcher, class source.Class, g fetch.Getter) (string, error) {
	t.Helper()
	dir := t.TempDir()
	return dir, f.Func(class)(context.Background(), g, dir)
}

func mustRun(t *testing.T, f *Fetcher, class source.Class, g fetch.Getter) (string, *Manifest) {
	t.Helper()
	dir, err := runClass(t, f, class, g)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	m, err := ReadManifest(os.DirFS(dir), f.reg, class)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	return dir, m
}

func entryOf(t *testing.T, m *Manifest, id string) Entry {
	t.Helper()
	for _, e := range m.Sources {
		if e.ID == id {
			return e
		}
	}
	t.Fatalf("no entry for %s in %d entries", id, len(m.Sources))
	return Entry{}
}

func gunzipFile(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("%s is not gzip: %v", path, err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

func exists(dir, rel string) bool {
	_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel)))
	return err == nil
}

func code(r Result) updates.Code { c, _ := r.Code(); return c }

func newFetcherAt(t *testing.T, reg *source.Registry, st State, now time.Time) *Fetcher {
	t.Helper()
	f, err := New(Config{Registry: reg, State: st, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func timeZero() time.Time { return time.Time{} }
