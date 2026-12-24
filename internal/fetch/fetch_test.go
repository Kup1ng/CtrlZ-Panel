package fetch

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

var epoch = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return epoch }

func dateHeader(t time.Time) string { return t.UTC().Format(http.TimeFormat) }

func ok(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		_, _ = io.WriteString(w, body)
	})
}

func get(t *testing.T, c *Client, url string, max int64) (string, Response, error) {
	t.Helper()
	var buf bytes.Buffer
	resp, err := c.Get(context.Background(), Request{URL: url, MaxBytes: max}, &buf)
	return buf.String(), resp, err
}

func wantCode(t *testing.T, err error, want Code) {
	t.Helper()
	got, found := CodeOf(err)
	if !found || got != want {
		t.Fatalf("error %v, want code %q", err, want)
	}
	// 6.5: the text of an error is the code, never a URL, a header or a body.
	if err.Error() != string(want) {
		t.Fatalf("error text %q is not just the code", err.Error())
	}
}

func catalogClient(t *testing.T, ts *testServer) *Client {
	t.Helper()
	return ts.client(t, Config{Class: ClassCatalog, Hosts: []string{"feeds.example", "other.example"}, Now: fixedNow})
}

func TestGetWritesBodyAndReturnsHeaders(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		w.Header().Set("ETag", `"abc"`)
		w.Header().Set("X-Version", "7")
		w.Header().Set("X-Other", "not asked for")
		// The agent is Go's default, so a list host cannot tell a Ctrl Z panel from another Go client.
		if got := r.Header.Get("User-Agent"); !strings.HasPrefix(got, "Go-http-client/") {
			t.Errorf("user agent %q", got)
		}
		if r.Header.Get("If-None-Match") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("a plain request sent a validator, a cookie or a credential")
		}
		_, _ = io.WriteString(w, "hello")
	}), "feeds.example", "other.example")
	c := catalogClient(t, ts)
	var buf bytes.Buffer
	resp, err := c.Get(context.Background(), Request{URL: "https://feeds.example/list.txt", MaxBytes: 100, WantHeaders: []string{"x-version", "X-Missing"}}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if buf.String() != "hello" || resp.Status != 200 || resp.NotModified || resp.ETag != `"abc"` || !resp.Date.Equal(epoch) {
		t.Fatalf("%q %+v", buf.String(), resp)
	}
	if len(resp.Headers) != 1 || resp.Headers["X-Version"] != "7" {
		t.Fatalf("headers %v: only the named, present ones", resp.Headers)
	}
}

func TestRefusals(t *testing.T) {
	ts := newTestServer(t, ok("x"), "feeds.example", "other.example", "evil.example")
	c := catalogClient(t, ts)
	for name, u := range map[string]string{
		"http":              "http://feeds.example/x",
		"other port":        "https://feeds.example:8443/x",
		"host off the list": "https://evil.example/x",
		"subdomain":         "https://a.feeds.example/x",
		"user information":  "https://user:pw@feeds.example/x",
		"ip literal":        "https://93.184.216.34/x",
		"ip with port 443":  "https://93.184.216.34:443/x",
		"empty":             "",
		"no scheme":         "feeds.example/x",
		"file":              "file:///etc/passwd",
		"opaque":            "https:feeds.example",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := get(t, c, u, 100)
			wantCode(t, err, CodeRefused)
		})
	}
	// Spelling does not get round the list: case, a trailing dot and the default port name the same host.
	for _, u := range []string{"https://FEEDS.example/x", "https://feeds.example./x", "https://feeds.example:443/x"} {
		if _, _, err := get(t, c, u, 100); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// A deadline of the caller's own context is the caller's end, not a dead source: the scheduler must
// not count it against the source (O3A-r1-5).
func TestCallerDeadlineIsTheContextError(t *testing.T) {
	release := make(chan struct{})
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}), "feeds.example")
	t.Cleanup(func() { close(release) })
	c := catalogClient(t, ts)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := c.Get(ctx, Request{URL: "https://feeds.example/x", MaxBytes: 10}, io.Discard)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a caller deadline gave %v", err)
	}
	if _, isCode := CodeOf(err); isCode {
		t.Fatal("a caller deadline was counted as a dead source")
	}
}

func TestBadRequestShapesAreRefusedBeforeAnyDial(t *testing.T) {
	ts := newTestServer(t, ok("x"), "feeds.example")
	var dials atomic.Int32
	inner := ts.h.dial
	ts.h.dial = func(ctx context.Context, n, a string) (net.Conn, error) {
		dials.Add(1)
		return inner(ctx, n, a)
	}
	c := catalogClient(t, ts)
	for name, r := range map[string]Request{
		"no cap":         {URL: "https://feeds.example/x"},
		"negative cap":   {URL: "https://feeds.example/x", MaxBytes: -1},
		"cap over 4 GiB": {URL: "https://feeds.example/x", MaxBytes: MaxBytesCeiling + 1},
		"line break":     {URL: "https://feeds.example/x", MaxBytes: 10, ETag: "a\r\nX: y"},
		"non-ASCII":      {URL: "https://feeds.example/x", MaxBytes: 10, ETag: "caf\u00e9"},
		"long validator": {URL: "https://feeds.example/x", MaxBytes: 10, ETag: strings.Repeat("a", 2000)},
		// A list's own comment keys are not HTTP headers; the mistake must show at once.
		"comment key as header": {URL: "https://feeds.example/x", MaxBytes: 10, WantHeaders: []string{"Last modified"}},
		"empty header name":     {URL: "https://feeds.example/x", MaxBytes: 10, WantHeaders: []string{""}},
	} {
		if _, err := c.Get(context.Background(), r, io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			wantCode(t, err, CodeRefused)
		}
	}
	if dials.Load() != 0 {
		t.Fatalf("%d dials for refused requests", dials.Load())
	}
}

func TestRedirects(t *testing.T) {
	var hits atomic.Int32
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Date", dateHeader(epoch))
		switch r.URL.Path {
		case "/to-other":
			http.Redirect(w, r, "https://other.example/final", http.StatusFound)
		case "/to-evil":
			http.Redirect(w, r, "https://evil.example/final", http.StatusFound)
		case "/to-http":
			http.Redirect(w, r, "http://feeds.example/final", http.StatusFound)
		case "/to-port":
			http.Redirect(w, r, "https://feeds.example:8443/final", http.StatusFound)
		case "/to-ip":
			http.Redirect(w, r, "https://93.184.216.34/final", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/chain":
			n, _ := strconv.Atoi(r.URL.Query().Get("n"))
			if n == 0 {
				_, _ = io.WriteString(w, "end")
				return
			}
			http.Redirect(w, r, "/chain?n="+strconv.Itoa(n-1), http.StatusFound)
		default:
			_, _ = io.WriteString(w, "final")
		}
	}), "feeds.example", "other.example", "evil.example")
	c := catalogClient(t, ts)

	if body, _, err := get(t, c, "https://feeds.example/to-other", 100); err != nil || body != "final" {
		t.Fatalf("a redirect inside the list: %q %v", body, err)
	}
	for _, p := range []string{"/to-evil", "/to-http", "/to-port", "/to-ip"} {
		before := hits.Load()
		_, _, err := get(t, c, "https://feeds.example"+p, 100)
		wantCode(t, err, CodeRefused)
		if hits.Load()-before != 1 {
			t.Errorf("%s: the target of a refused redirect was requested", p)
		}
	}
	_, _, err := get(t, c, "https://feeds.example/loop", 100)
	wantCode(t, err, CodeRefused)
	if body, _, err := get(t, c, "https://feeds.example/chain?n=5", 100); err != nil || body != "end" {
		t.Fatalf("five redirects: %q %v", body, err)
	}
	_, _, err = get(t, c, "https://feeds.example/chain?n=6", 100)
	wantCode(t, err, CodeRefused)
}

func TestSizeCap(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		switch r.URL.Path {
		case "/declared":
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write(bytes.Repeat([]byte("a"), 1000))
		default: // streamed with no length, so only the count can stop it
			n, _ := strconv.Atoi(r.URL.Query().Get("n"))
			f := w.(http.Flusher)
			for i := 0; i < n; i += 100 {
				_, _ = w.Write(bytes.Repeat([]byte("b"), 100))
				f.Flush()
			}
		}
	}), "feeds.example")
	c := ts.client(t, Config{Class: ClassCatalog, Hosts: []string{"feeds.example"}, Now: fixedNow})

	body, _, err := get(t, c, "https://feeds.example/declared", 100)
	wantCode(t, err, CodeTooLarge)
	if body != "" {
		t.Fatalf("a declared length over the cap wrote %d bytes", len(body))
	}
	body, _, err = get(t, c, "https://feeds.example/stream?n=1000", 250)
	wantCode(t, err, CodeTooLarge)
	if len(body) > 250 {
		t.Fatalf("the writer got %d bytes past a cap of 250", len(body))
	}
	if body, _, err = get(t, c, "https://feeds.example/stream?n=300", 300); err != nil || len(body) != 300 {
		t.Fatalf("a body of exactly the cap: %d bytes, %v", len(body), err)
	}
	_, _, err = get(t, c, "https://feeds.example/stream?n=400", 399)
	wantCode(t, err, CodeTooLarge)
}

func TestDateRule(t *testing.T) {
	serve := func(date string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if date == "" {
				w.Header()["Date"] = nil // the server's own Date is suppressed too
			} else {
				w.Header().Set("Date", date)
			}
			_, _ = io.WriteString(w, "x")
		})
	}
	cases := []struct {
		name string
		date string
		want Code // "" is success
	}{
		{"now", dateHeader(epoch), ""},
		{"59 minutes ahead", dateHeader(epoch.Add(59 * time.Minute)), ""},
		{"59 minutes behind", dateHeader(epoch.Add(-59 * time.Minute)), ""},
		{"2 hours ahead", dateHeader(epoch.Add(2 * time.Hour)), CodeClockWrong},
		{"2 hours behind", dateHeader(epoch.Add(-2 * time.Hour)), CodeClockWrong},
		{"unreadable", "yesterday-ish", CodeClockWrong},
		{"absent", "", CodeClockWrong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := newTestServer(t, serve(tc.date), "feeds.example", "www.internic.net", "api.github.com")
			for name, cfg := range map[string]Config{
				"catalog": {Class: ClassCatalog, Hosts: []string{"feeds.example"}, Now: fixedNow},
				"root":    {Class: ClassRoot, Now: fixedNow},
			} {
				host := "feeds.example"
				if cfg.Class == ClassRoot {
					host = "www.internic.net"
				}
				_, _, err := get(t, ts.client(t, cfg), "https://"+host+"/x", 10)
				if tc.want == "" {
					if err != nil {
						t.Errorf("%s: %v", name, err)
					}
				} else {
					wantCode(t, err, tc.want)
				}
			}
			// A binary class is judged by signature, not by the clock.
			rel := ts.client(t, Config{Class: ClassRelease, Now: fixedNow})
			if _, _, err := get(t, rel, "https://api.github.com/x", 10); err != nil {
				t.Errorf("release class under a Date rule: %v", err)
			}
		})
	}
}

func TestConditionalGet(t *testing.T) {
	var sawValidator atomic.Value
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		sawValidator.Store(r.Header.Get("If-None-Match"))
		w.Header().Set("ETag", `"v2"`)
		if r.URL.Path == "/always304" || r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(w, "new")
	}), "feeds.example")
	c := catalogClient(t, ts)

	var buf bytes.Buffer
	resp, err := c.Get(context.Background(), Request{URL: "https://feeds.example/x", ETag: `"v1"`, MaxBytes: 10}, &buf)
	if err != nil || !resp.NotModified || resp.Status != 304 || buf.Len() != 0 {
		t.Fatalf("304: %+v %v %q", resp, err, buf.String())
	}
	if sawValidator.Load() != `"v1"` {
		t.Fatalf("validator sent %q", sawValidator.Load())
	}
	resp, err = c.Get(context.Background(), Request{URL: "https://feeds.example/x", ETag: `"old"`, MaxBytes: 10}, &buf)
	if err != nil || resp.NotModified || buf.String() != "new" || resp.ETag != `"v2"` {
		t.Fatalf("changed: %+v %v %q", resp, err, buf.String())
	}
	// A 304 to a request with no validator is no answer to it.
	_, _, err = get(t, c, "https://feeds.example/always304", 10)
	wantCode(t, err, CodeRefused)
}

// An error answer that has no Date (a bare error page, a proxy page) is the source's failure and not
// the panel's clock: the status is judged before the Date rule (O3A-r1-1, O3A-r1-6).
func TestErrorStatusWithoutDateIsNotClockWrong(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Date"] = nil
		code, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		w.WriteHeader(code)
	}), "feeds.example", "www.internic.net")
	want := map[int]Code{503: CodeUnreachable, 500: CodeUnreachable, 429: CodeUnreachable, 408: CodeUnreachable, 404: CodeRefused, 403: CodeRefused}
	for name, cfg := range map[string]Config{
		"catalog": {Class: ClassCatalog, Hosts: []string{"feeds.example"}, Now: fixedNow},
		"root":    {Class: ClassRoot, Now: fixedNow},
	} {
		host := "feeds.example"
		if cfg.Class == ClassRoot {
			host = "www.internic.net"
		}
		c := ts.client(t, cfg)
		for status, code := range want {
			_, _, err := get(t, c, "https://"+host+"/"+strconv.Itoa(status), 10)
			if _, isCode := CodeOf(err); !isCode || mustCode(err) != code {
				t.Errorf("%s %d: got %v, want %s", name, status, err, code)
			}
		}
		// A 304 can be repeated and so still needs a good clock.
		_, err := c.Get(context.Background(), Request{URL: "https://" + host + "/304", ETag: `"a"`, MaxBytes: 10}, io.Discard)
		wantCode(t, err, CodeClockWrong)
	}
}

func mustCode(err error) Code {
	c, _ := CodeOf(err)
	return c
}

func TestStatuses(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		code, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		w.WriteHeader(code)
		_, _ = io.WriteString(w, "https://feeds.example/secret-token-in-body")
	}), "feeds.example")
	c := catalogClient(t, ts)
	want := map[int]Code{
		500: CodeUnreachable, 502: CodeUnreachable, 503: CodeUnreachable, 429: CodeUnreachable, 408: CodeUnreachable,
		400: CodeRefused, 401: CodeRefused, 403: CodeRefused, 404: CodeRefused, 410: CodeRefused,
	}
	for status, code := range want {
		var buf bytes.Buffer
		_, err := c.Get(context.Background(), Request{URL: "https://feeds.example/" + strconv.Itoa(status), MaxBytes: 1000}, &buf)
		wantCode(t, err, code)
		var e *Error
		if !errors.As(err, &e) || e.Status != status {
			t.Errorf("%d: status not kept in %v", status, err)
		}
		if buf.Len() != 0 {
			t.Errorf("%d: an error body reached the writer", status)
		}
	}
}

func TestTimeoutIsUnreachableAndCancelIsTheContextError(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}), "feeds.example")
	t.Cleanup(func() { close(release) })

	ts.h.total = 150 * time.Millisecond
	c := catalogClient(t, ts)
	start := time.Now()
	_, _, err := get(t, c, "https://feeds.example/x", 10)
	wantCode(t, err, CodeUnreachable)
	if time.Since(start) > 5*time.Second {
		t.Fatal("the total time did not cover the body")
	}
	<-started // the first request's mark, so the next one is the second request's

	ts.h.total = 0
	c = catalogClient(t, ts)
	ctx, cancel := context.WithCancel(context.Background())
	// The caller cancels once the server has begun the answer, so the body read is what is cut.
	go func() { <-started; cancel() }()
	_, err = c.Get(ctx, Request{URL: "https://feeds.example/x", MaxBytes: 10}, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled caller got %v", err)
	}
	if _, isCode := CodeOf(err); isCode {
		t.Fatal("a shutdown was counted as a dead source")
	}
}

func TestTruncatedBodyIsUnreachable(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		w.Header().Set("Content-Length", "100")
		w.Header().Set("Content-Encoding", "identity")
		_, _ = io.WriteString(w, "short")
		panic(http.ErrAbortHandler)
	}), "feeds.example")
	_, _, err := get(t, catalogClient(t, ts), "https://feeds.example/x", 1000)
	wantCode(t, err, CodeUnreachable)
}

type failWriter struct{ err error }

func (f failWriter) Write([]byte) (int, error) { return 0, f.err }

func TestWriterErrorIsTheCallersOwn(t *testing.T) {
	ts := newTestServer(t, ok("hello"), "feeds.example")
	mine := errors.New("disk full")
	_, err := catalogClient(t, ts).Get(context.Background(), Request{URL: "https://feeds.example/x", MaxBytes: 100}, failWriter{mine})
	if !errors.Is(err, mine) {
		t.Fatalf("got %v", err)
	}
	if _, isCode := CodeOf(err); isCode {
		t.Fatal("a failure of the caller's writer was reported as the source's")
	}
}

func TestEnvironmentProxyIsNeverUsed(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	ts := newTestServer(t, ok("x"), "feeds.example")
	c := catalogClient(t, ts)
	if tr := c.hc.Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("a direct client holds a proxy function")
	}
	if _, _, err := get(t, c, "https://feeds.example/x", 10); err != nil {
		t.Fatal(err)
	}
}

func TestConfig(t *testing.T) {
	bad := []Config{
		{},
		{Class: 99},
		{Class: ClassACME, Hosts: []string{"extra.example"}},
		{Class: ClassRoot, Hosts: []string{"extra.example"}},
		{Class: ClassCatalog, Hosts: []string{"93.184.216.34"}},
		{Class: ClassCatalog, Hosts: []string{"::1"}},
		{Class: ClassCatalog, Hosts: []string{"a b.example"}},
		{Class: ClassCatalog, Hosts: []string{"a/b.example"}},
		{Class: ClassCatalog, Hosts: []string{"host.example:443"}},
		{Class: ClassCatalog, Hosts: []string{""}},
		{Class: ClassCatalog, Hosts: []string{".example"}},
		{Class: ClassCatalog, Hosts: []string{"a..example"}},
		{Class: ClassCatalog, Hosts: []string{"https://host.example"}},
		{Class: ClassRelease, Proxy: secret.New("ftp://127.0.0.1:21")},
	}
	for i, cfg := range bad {
		if _, err := New(cfg); err == nil {
			t.Errorf("config %d accepted", i)
		} else if !errors.Is(err, errConfig) {
			t.Errorf("config %d: %v", i, err)
		}
	}
	for _, cfg := range []Config{
		{Class: ClassACME}, {Class: ClassRoot}, {Class: ClassRelease},
		{Class: ClassCatalog}, {Class: ClassCatalog, Hosts: []string{"Feeds.Example.", "cdn-1.example.org"}},
		{Class: ClassRelease, Hosts: []string{"mirror.example"}, Proxy: secret.New("socks5://user:pw@10.0.0.1:1080")},
	} {
		if _, err := New(cfg); err != nil {
			t.Errorf("%+v: %v", cfg, err)
		}
	}
}

func TestClassHostLists(t *testing.T) {
	check := func(c Class, hosts ...string) {
		t.Helper()
		cl, err := New(Config{Class: c})
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			if !cl.g.hosts[h] {
				t.Errorf("class %d lacks %s", c, h)
			}
		}
	}
	check(ClassACME, "acme-v02.api.letsencrypt.org", "acme-staging-v02.api.letsencrypt.org", "acme.zerossl.com", "ari.trust-provider.com")
	check(ClassRoot, "www.internic.net")
	check(ClassRelease, "api.github.com")
	// A lab build adds Pebble's host to every class (lab.go), so the catalog list with no registry
	// hosts is empty in a release build and exactly that one host in a lab build.
	wantCatalog := 0
	if labBuild {
		wantCatalog = 1
	}
	if cl, _ := New(Config{Class: ClassCatalog}); len(cl.g.hosts) != wantCatalog || (labBuild && !cl.g.hosts["pebble"]) {
		t.Errorf("a catalog client with no registry hosts lists %v (lab build %v)", cl.g.hosts, labBuild)
	}
	// A class's list is its own: the root zone client does not reach GitHub.
	root, _ := New(Config{Class: ClassRoot})
	if root.g.hosts["api.github.com"] || root.g.hosts["acme.zerossl.com"] {
		t.Error("a class list leaks into another")
	}
	acme, _ := New(Config{Class: ClassACME})
	if acme.total != 2*time.Minute {
		t.Errorf("ACME total %v", acme.total)
	}
	if cl, _ := New(Config{Class: ClassCatalog}); cl.total != 10*time.Minute {
		t.Errorf("total %v", cl.total)
	}
}

func TestMirrorHost(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "",
		"https://mirror.example":        "mirror.example",
		"https://Mirror.Example/":       "mirror.example",
		"https://mirror.example/ctrlz/": "mirror.example",
		"https://mirror.example:443/x":  "mirror.example",
		"https://mirror.example./x":     "mirror.example",
	} {
		got, err := MirrorHost(in)
		if err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{
		"http://mirror.example", "https://mirror.example:8443", "https://u:p@mirror.example", "https://93.184.216.34/",
		"mirror.example", "ftp://mirror.example", "https://[::1]/", "https://", "://",
	} {
		if got, err := MirrorHost(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestHTTPClientIsForACMEOnly(t *testing.T) {
	for _, c := range []Class{ClassCatalog, ClassRoot, ClassRelease} {
		cl, _ := New(Config{Class: c})
		if cl.HTTPClient() != nil {
			t.Errorf("class %d hands out an http client, which would skip the cap and the Date rule", c)
		}
	}
	ts := newTestServer(t, ok("directory"), "acme.zerossl.com", "evil.example")
	acme := ts.client(t, Config{Class: ClassACME})
	hc := acme.HTTPClient()
	if hc == nil || hc.Timeout != 2*time.Minute {
		t.Fatalf("acme http client %+v", hc)
	}
	resp, err := hc.Get("https://acme.zerossl.com/directory")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, u := range []string{"https://evil.example/", "http://acme.zerossl.com/", "https://acme.zerossl.com:8443/"} {
		if r, err := hc.Get(u); err == nil {
			r.Body.Close()
			t.Errorf("%s reached through the ACME http client", u)
		} else if !errors.Is(err, errRefused) {
			t.Errorf("%s: %v", u, err)
		}
	}
}
