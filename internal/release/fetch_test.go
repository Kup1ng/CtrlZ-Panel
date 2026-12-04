package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeUpstream struct {
	srv  *httptest.Server
	hits atomic.Int64
	body atomic.Value // []byte
}

func newUpstream(t *testing.T, body string) *fakeUpstream {
	t.Helper()
	u := &fakeUpstream{}
	u.body.Store([]byte(body))
	mux := http.NewServeMux()
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		_, _ = w.Write(u.body.Load().([]byte))
	})
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		_, _ = w.Write([]byte(`{"tag_name":"v2"}`))
	})
	mux.HandleFunc("/hop", func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		http.Redirect(w, r, "/file", http.StatusFound)
	})
	mux.HandleFunc("/downgrade", func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		http.Redirect(w, r, "http://127.0.0.1:1/file", http.StatusFound)
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		http.NotFound(w, r)
	})
	u.srv = httptest.NewTLSServer(mux)
	t.Cleanup(u.srv.Close)
	return u
}

func (u *fakeUpstream) fetcher(t *testing.T) *Fetcher {
	return &Fetcher{Client: u.srv.Client(), Cache: filepath.Join(t.TempDir(), "cache"),
		Now: func() time.Time { return testNow }}
}

func pinned(path, body string) Source {
	sum := sha256.Sum256([]byte(body))
	return Source{Name: "in", Kind: KindFile, Licence: "MIT", Announced: "2026-12-01", Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:])}
}

func (u *fakeUpstream) source(path, body string) Source {
	s := pinned(path, body)
	s.URL = u.srv.URL + path
	return s
}

func cacheEntries(t *testing.T, f *Fetcher) []string {
	t.Helper()
	es, err := os.ReadDir(f.Cache)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// The guarantee of fixed rule 4: with no announcement no request is made, whatever else is true of the input.
func TestFetchSendsNothingBeforeTheAnnouncement(t *testing.T) {
	u := newUpstream(t, "payload")
	f := u.fetcher(t)
	for name, announced := range map[string]string{"empty": "", "future": "2026-12-05"} {
		in := u.source("/file", "payload")
		in.Announced = announced
		if _, err := f.Fetch(context.Background(), in); !errors.Is(err, ErrNotAnnounced) {
			t.Errorf("%s Fetch: %v", name, err)
		}
		in.Size, in.SHA256 = 0, ""
		if _, _, err := f.Pin(context.Background(), in); !errors.Is(err, ErrNotAnnounced) {
			t.Errorf("%s Pin: %v", name, err)
		}
	}
	s, _ := ParseSources([]byte(goodSources))
	s.Inputs[0].Announced = ""
	s.Inputs[0].LatestURL = u.srv.URL + "/latest"
	newer, skipped, err := f.Check(context.Background(), s)
	if err != nil || len(newer) != 0 || len(skipped) != 1 {
		t.Errorf("Check: %v %v %v", newer, skipped, err)
	}
	if u.hits.Load() != 0 {
		t.Errorf("%d requests reached the server", u.hits.Load())
	}
}

func TestFetchHoldsTheDownloadToThePin(t *testing.T) {
	u := newUpstream(t, "payload")
	f := u.fetcher(t)
	in := u.source("/file", "payload")
	p, err := f.Fetch(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "payload" {
		t.Fatalf("cached %q", b)
	}
	// A second fetch is served from the cache: the server is not asked again.
	before := u.hits.Load()
	if _, err := f.Fetch(context.Background(), in); err != nil || u.hits.Load() != before {
		t.Errorf("second fetch: %v, %d new requests", err, u.hits.Load()-before)
	}
	// A cache file that was changed is not trusted: it is fetched again.
	if err := os.WriteFile(p, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Fetch(context.Background(), in); err != nil || u.hits.Load() != before+1 {
		t.Errorf("after tampering: %v, requests %d", err, u.hits.Load()-before)
	}
	if b, _ := os.ReadFile(p); string(b) != "payload" {
		t.Error("the tampered cache file was kept")
	}
}

func TestFetchStopsOnADifferentDownload(t *testing.T) {
	cases := map[string]string{"same size, other bytes": "PAYLOAD", "longer": "payload plus more", "shorter": "pay"}
	for name, served := range cases {
		t.Run(name, func(t *testing.T) {
			u := newUpstream(t, served)
			f := u.fetcher(t)
			in := u.source("/file", "payload")
			if _, err := f.Fetch(context.Background(), in); !errors.Is(err, ErrHashMismatch) {
				t.Fatalf("err %v", err)
			}
			if es := cacheEntries(t, f); len(es) != 0 {
				t.Errorf("the cache holds %v after a mismatch", es)
			}
		})
	}
}

func TestFetchRefusals(t *testing.T) {
	u := newUpstream(t, "payload")
	f := u.fetcher(t)
	ctx := context.Background()
	in := u.source("/file", "payload")
	in.Size, in.SHA256 = 0, ""
	if _, err := f.Fetch(ctx, in); !errors.Is(err, ErrNotPinned) {
		t.Errorf("unpinned: %v", err)
	}
	if _, err := f.Fetch(ctx, Source{Name: "img", Kind: KindImage, Announced: "2026-12-01"}); err == nil {
		t.Error("an image input was fetched as a file")
	}
	if _, err := f.Fetch(ctx, u.source("/missing", "payload")); !errors.Is(err, ErrFetch) {
		t.Errorf("404: %v", err)
	}
	if _, err := f.Fetch(ctx, u.source("/downgrade", "payload")); !errors.Is(err, ErrFetch) {
		t.Errorf("a redirect to http: %v", err)
	}
	// A redirect inside https is followed, and the pin still decides.
	if _, err := f.Fetch(ctx, u.source("/hop", "payload")); err != nil {
		t.Errorf("a redirect on https: %v", err)
	}
}

func TestPin(t *testing.T) {
	u := newUpstream(t, "payload")
	f := u.fetcher(t)
	in := u.source("/file", "payload")
	want := in
	in.Size, in.SHA256 = 0, ""
	size, sum, err := f.Pin(context.Background(), in)
	if err != nil || size != want.Size || sum != want.SHA256 {
		t.Fatalf("pin %d %s %v", size, sum, err)
	}
	if es := cacheEntries(t, f); len(es) != 0 {
		t.Errorf("pin kept %v", es)
	}
	if _, _, err := f.Pin(context.Background(), want); !errors.Is(err, ErrAlreadyPinned) {
		t.Errorf("pin of a pinned input: %v", err)
	}
}

func TestCheckReportsANewerRelease(t *testing.T) {
	u := newUpstream(t, "x")
	f := u.fetcher(t)
	s := &Sources{Inputs: []Source{
		{Name: "a", Kind: KindFile, URL: "https://example.test/a", Licence: "MIT", Announced: "2026-12-01", Version: "v1", LatestURL: u.srv.URL + "/latest"},
		{Name: "b", Kind: KindFile, URL: "https://example.test/b", Licence: "MIT", Announced: "2026-12-01", Version: "v2", LatestURL: u.srv.URL + "/latest"},
	}}
	newer, _, err := f.Check(context.Background(), s)
	if err != nil || len(newer) != 1 || newer[0].Name != "a" || newer[0].Have != "v1" || newer[0].Latest != "v2" {
		t.Errorf("%+v %v", newer, err)
	}
}

// Two fetches of one input on one cache both have a half-written file at the same moment. Each must keep its own
// part file, or one run renames the other's still-growing file into the cache and hands out a truncated input.
func TestFetchRunsDoNotShareAPartFile(t *testing.T) {
	body := "0123456789abcdef"
	var arrived sync.WaitGroup
	arrived.Add(2)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body[:4]))
		w.(http.Flusher).Flush()
		arrived.Done()
		arrived.Wait() // both runs now hold an open part file
		_, _ = w.Write([]byte(body[4:]))
	}))
	t.Cleanup(srv.Close)
	f := &Fetcher{Client: srv.Client(), Cache: filepath.Join(t.TempDir(), "cache"), Now: func() time.Time { return testNow }}
	in := pinned("/x", body)
	in.URL = srv.URL + "/x"
	var wg sync.WaitGroup
	errs := make([]error, 2)
	paths := make([]string, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			paths[i], errs[i] = f.Fetch(context.Background(), in)
		}()
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("run %d: %v", i, errs[i])
		}
		got, err := os.ReadFile(paths[i])
		if err != nil || string(got) != body {
			t.Fatalf("run %d got %q, %v", i, got, err)
		}
	}
	if left := cacheEntries(t, f); len(left) != 1 {
		t.Errorf("the cache holds %v: a part file was left", left)
	}
}

// A killed fetch leaves its part file behind, and every run names its own, so no later run would clean it up.
// A part file that has been silent for over an hour goes at the next fetch; a fresh one (another run, still
// writing) stays.
func TestFetchSweepsStalePartFiles(t *testing.T) {
	u := newUpstream(t, "payload")
	f := u.fetcher(t)
	if err := os.MkdirAll(f.Cache, 0o755); err != nil {
		t.Fatal(err)
	}
	mk := func(name string, age time.Duration) {
		p := filepath.Join(f.Cache, name)
		if err := os.WriteFile(p, []byte("half"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, testNow.Add(-age), testNow.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	mk("aa.1234.part", 2*time.Hour)
	mk("pin-5678.part", 3*time.Hour)
	mk("bb.9999.part", 5*time.Minute)
	mk("keep.txt", 5*time.Hour) // not a part file
	if _, err := f.Fetch(context.Background(), u.source("/file", "payload")); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, n := range cacheEntries(t, f) {
		got[n] = true
	}
	if got["aa.1234.part"] || got["pin-5678.part"] {
		t.Errorf("a stale part file stayed: %v", got)
	}
	if !got["bb.9999.part"] || !got["keep.txt"] {
		t.Errorf("a fresh part file or another file was removed: %v", got)
	}
}
