package fetcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// waits records the pauses of a run instead of sitting them out.
type waits struct {
	mu sync.Mutex
	d  []time.Duration
}

func (w *waits) wait(ctx context.Context, d time.Duration) error {
	w.mu.Lock()
	w.d = append(w.d, d)
	w.mu.Unlock()
	return ctx.Err()
}

func (w *waits) seen() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.d)
}

func pacedFetcher(t *testing.T, reg *source.Registry, wait func(context.Context, time.Duration) error) *Fetcher {
	t.Helper()
	f, err := New(Config{Registry: reg, State: &memState{}, Now: func() time.Time { return clockNow }, Wait: wait})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// oneProvider is three sources on three hosts of one provider.
func oneProvider(t *testing.T) (*source.Registry, *fakeGetter, []string) {
	var srcs, urls []string
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	for _, h := range []string{"one", "two", "three"} {
		u := "https://" + h + ".example.org/list"
		srcs = append(srcs, listSource("p/"+h, source.ClassFilters, "    provider: p\n", u))
		urls = append(urls, u)
		g.set(u, reply{body: []byte(h + ".example\n")})
	}
	return registry(t, srcs...), g, urls
}

// The hosts of one provider are asked providerGap apart. That they are asked one at a time is
// TestTheTurnIsHeldWhileItsRequestRuns.
//
// Mutations: the turn and the gap by host and not by provider (no gap is waited); the gap waited before the first request too
// (three waits).
func TestTheHostsOfOneProviderAreAskedWithAGap(t *testing.T) {
	reg, g, urls := oneProvider(t)
	w := &waits{}
	_, m := mustRun(t, pacedFetcher(t, reg, w.wait), source.ClassFilters, g)
	for _, e := range m.Sources {
		if e.Result != ResultOK {
			t.Errorf("%s: %s", e.ID, e.Result)
		}
	}
	for _, u := range urls {
		if n := len(g.callsTo(u)); n != 1 {
			t.Errorf("%s asked %d times", u, n)
		}
	}
	if got := w.seen(); !slices.Equal(got, []time.Duration{providerGap, providerGap}) {
		t.Errorf("waits = %v", got)
	}
}

// getterFunc is a fetch.Getter of one function.
type getterFunc func(context.Context, fetch.Request, io.Writer) (fetch.Response, error)

func (f getterFunc) Get(ctx context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	return f(ctx, req, dst)
}

// A request runs under the turn of its provider, or of its host where it has none, so no second request there can start before
// it has returned. The turn itself is asked from inside the request, which needs no clock to stand for "another source has got
// there by now".
//
// Mutations: the turn taken by host and not by provider; the turn given back before the request; a turn that holds two.
func TestTheTurnIsHeldWhileItsRequestRuns(t *testing.T) {
	providers := map[string]string{"one.example.org": "p", "two.example.org": "p"}
	want := map[string]string{"one.example.org": "p", "two.example.org": "p", "h.example.org": "h.example.org"}
	var p *pacer
	asked := 0
	next := getterFunc(func(_ context.Context, req fetch.Request, _ io.Writer) (fetch.Response, error) {
		asked++
		u, err := url.Parse(req.URL)
		if err != nil {
			return fetch.Response{}, err
		}
		key := want[u.Hostname()]
		q := p.queues.of(key)
		select {
		case q.turn <- struct{}{}:
			<-q.turn
			t.Errorf("%s was asked while the turn of %s was free", u.Hostname(), key)
		default:
		}
		return fetch.Response{Status: 200}, nil
	})
	p = newPacer(next, providers, (&waits{}).wait)
	for _, h := range []string{"one", "two", "h"} {
		req := fetch.Request{URL: "https://" + h + ".example.org/list"}
		if _, err := p.source().Get(context.Background(), req, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 3 {
		t.Errorf("%d requests, want 3", asked)
	}
}

// A 429 or 503 is tried again, at most twice, after Retry-After or else after a minute and then two; any other answer is not.
//
// Mutations: no retry; a third retry; Retry-After ignored; a 500 or a 404 retried; a wait longer than the run sits out waited
// anyway, or cut short and asked again.
func TestAThrottledAnswerIsTriedAgain(t *testing.T) {
	const u = "https://a.example.org/a.txt"
	busy := func(status int, after time.Duration) reply { return reply{status: status, retryAfter: after} }
	for name, tc := range map[string]struct {
		first []reply
		calls int
		waits []time.Duration
		code  updates.Code
	}{
		"429 then 200":         {[]reply{busy(429, 0)}, 2, []time.Duration{retryWait}, ""},
		"503 twice":            {[]reply{busy(503, 0), busy(503, 0)}, 3, []time.Duration{retryWait, 2 * retryWait}, ""},
		"Retry-After":          {[]reply{busy(429, 90*time.Second), busy(429, 3*time.Second)}, 3, []time.Duration{90 * time.Second, 3 * time.Second}, ""},
		"three times 429":      {[]reply{busy(429, 0), busy(429, 0), busy(429, 0)}, 3, []time.Duration{retryWait, 2 * retryWait}, updates.CodeUnreachable},
		"the longest wait":     {[]reply{busy(429, longestWait)}, 2, []time.Duration{longestWait}, ""},
		"a longer Retry-After": {[]reply{busy(429, longestWait+time.Second)}, 1, nil, updates.CodeUnreachable},
		"a 500":                {[]reply{busy(500, 0)}, 1, nil, updates.CodeUnreachable},
		"a 404":                {[]reply{busy(404, 0)}, 1, nil, updates.CodeRefused},
	} {
		t.Run(name, func(t *testing.T) {
			g := served()
			g.first[u] = tc.first
			w := &waits{}
			_, m := mustRun(t, pacedFetcher(t, registry(t, listSource("one/a", source.ClassFilters, "", u)), w.wait), source.ClassFilters, g)
			if n := len(g.callsTo(u)); n != tc.calls {
				t.Errorf("asked %d times, want %d", n, tc.calls)
			}
			if got := w.seen(); !slices.Equal(got, tc.waits) {
				t.Errorf("waits = %v, want %v", got, tc.waits)
			}
			if got := code(entryOf(t, m, "one/a").Result); got != tc.code {
				t.Errorf("code = %q, want %q", got, tc.code)
			}
		})
	}
}

// The retries are of the source, not of the request: a licence that was throttled once leaves one for the data.
//
// Mutation: a budget for each request, so a source with several files asks a throttling host without end.
func TestTheRetriesAreOfTheSource(t *testing.T) {
	g := served()
	g.first[licenceURL] = []reply{{status: 429}}
	g.first[aURL] = []reply{{status: 429}, {status: 429}}
	w := &waits{}
	_, m := mustRun(t, pacedFetcher(t, registry(t, listSource("one/a", source.ClassFilters, "", aURL)), w.wait), source.ClassFilters, g)
	if code(entryOf(t, m, "one/a").Result) != updates.CodeUnreachable || len(g.callsTo(aURL)) != 2 {
		t.Errorf("result %s after %d data requests", entryOf(t, m, "one/a").Result, len(g.callsTo(aURL)))
	}
}

// A provider that asks for longer than a run waits is left alone for the rest of the run, by every source of it.
//
// Mutation: the next source of the provider asks after the usual gap.
func TestAProviderThatAsksForLongIsNotAskedAgain(t *testing.T) {
	reg, g, urls := oneProvider(t)
	for _, u := range urls {
		g.set(u, reply{status: 429, retryAfter: time.Hour})
	}
	_, m := mustRun(t, pacedFetcher(t, reg, (&waits{}).wait), source.ClassFilters, g)
	n := 0
	for _, u := range urls {
		n += len(g.callsTo(u))
	}
	if n != 1 {
		t.Errorf("the provider was asked %d times after it asked for an hour", n)
	}
	for _, e := range m.Sources {
		if code(e.Result) != updates.CodeUnreachable {
			t.Errorf("%s: %s", e.ID, e.Result)
		}
	}
}

// The retries of one host are bounded in all, so a host that throttles every one of its many sources cannot hold a run for
// hours; each source left over is still asked once.
//
// Mutations: no bound for a host (more waits than waitPerServer); the sources after the bound not asked at all.
func TestTheWaitsForOneHostAreBounded(t *testing.T) {
	var srcs, urls []string
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	for i := range 7 {
		u := fmt.Sprintf("https://h.example.org/%d", i)
		srcs = append(srcs, listSource(fmt.Sprintf("s%02d", i), source.ClassFilters, "", u))
		urls = append(urls, u)
		g.set(u, reply{status: 429})
	}
	w := &waits{}
	mustRun(t, pacedFetcher(t, registry(t, srcs...), w.wait), source.ClassFilters, g)
	var total time.Duration
	for _, d := range w.seen() {
		total += d
	}
	// Five sources get both retries, which is the whole bound; the two after them get none.
	asked := 0
	for _, u := range urls {
		n := len(g.callsTo(u))
		if n < 1 {
			t.Errorf("%s was not asked", u)
		}
		asked += n
	}
	if total != waitPerServer || asked != 5*3+2 {
		t.Errorf("waited %v over %d requests", total, asked)
	}
}

// A source that sits out a wait holds no other up: here as many sources wait as there are places for requests, and the rest are
// still asked before any wait ends.
//
// Mutations: a place held during a wait; a fixed set of workers that sit out the waits themselves. Either leaves the last
// sources unasked until a wait is over, which here never happens first.
func TestAWaitHoldsNoOtherSourceUp(t *testing.T) {
	var srcs []string
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	const throttled, others = hostsAtOnce, hostsAtOnce + 2
	free := map[string]bool{}
	for i := range throttled + others {
		u := fmt.Sprintf("https://h%d.example.org/list", i)
		srcs = append(srcs, listSource(fmt.Sprintf("s%02d", i), source.ClassFilters, "", u))
		g.set(u, reply{body: []byte("x.example\n")})
		if i < throttled {
			g.first[u] = []reply{{status: 429}}
		} else {
			free[u] = true
		}
	}
	var mu sync.Mutex
	asked := 0
	allAsked := make(chan struct{})
	g.hook = func(u string) {
		if !free[u] {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if asked++; asked == others {
			close(allAsked)
		}
	}
	f := pacedFetcher(t, registry(t, srcs...), func(context.Context, time.Duration) error {
		select {
		case <-allAsked:
			return nil
		case <-time.After(5 * time.Second):
			t.Error("the other sources were held up by a wait")
			return context.DeadlineExceeded
		}
	})
	// A wait that times out fails its source and not the run, so every source is looked at.
	_, m := mustRun(t, f, source.ClassFilters, g)
	for _, e := range m.Sources {
		if e.Result != ResultOK {
			t.Errorf("%s: %s", e.ID, e.Result)
		}
	}
}

// A context that ends during a wait ends the run with its error, and writes no manifest.
func TestACancelDuringAWaitEndsTheRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := served()
	g.first[aURL] = []reply{{status: 429}}
	f := pacedFetcher(t, twoSources(t), func(ctx context.Context, _ time.Duration) error {
		cancel()
		return sleep(ctx, time.Hour)
	})
	dir := t.TempDir()
	if err := f.Func(source.ClassFilters)(ctx, g, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if exists(dir, ManifestName) {
		t.Error("a manifest was written")
	}
}

const (
	splitMan = "https://a.example.org/list/big.manifest.txt"
	splitOne = "https://a.example.org/list/big1.txt"
	splitTwo = "https://a.example.org/list/big2.txt"
)

func splitRegistry(t *testing.T) *source.Registry {
	return registry(t, listSource("split", source.ClassFilters, "    max_parts: 3\n", splitMan))
}

func splitFake(manifest string) *fakeGetter {
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	g.set(splitMan, reply{body: []byte(manifest), etag: `"m"`})
	// The first part does not end its last line.
	g.set(splitOne, reply{body: []byte("a.example\nb.example"), etag: `"p1"`})
	g.set(splitTwo, reply{body: []byte("c.example\n"), etag: `"p2"`})
	return g
}

// A split list is fetched as its manifest names it and stored as one file: the parts in the order of their numbers, a newline
// between two where the first ends without one, the hash of the joined bytes, and no validator sent or kept.
//
// Mutations: the parts in the manifest's order; no newline, so two names run into one; a file for each part; the address of the
// manifest's line asked for; a validator of the manifest or of a part kept or sent.
func TestASplitListIsJoinedIntoOneFile(t *testing.T) {
	reg := splitRegistry(t)
	g := splitFake("https://elsewhere.example.net/x/big2.txt\r\n\r\n./big1.txt\r\n")
	st := &memState{}
	st.put("split", SourceState{ETag: `"m"`, LicenceSHA256: sum(licenceText)})
	dir, m := mustRun(t, newFetcher(t, reg, st), source.ClassFilters, g)
	e := entryOf(t, m, "split")
	joined := []byte("a.example\nb.example\nc.example\n")
	if e.Result != ResultOK || e.ETag != "" || len(e.Files) != 1 || e.Files[0].Name != "0.gz" ||
		e.Files[0].SHA256 != hexsum(joined) || e.Files[0].Size != int64(len(joined)) {
		t.Fatalf("entry = %+v", e)
	}
	if got := gunzipFile(t, dir+"/split/0.gz"); string(got) != string(joined) {
		t.Errorf("stored file holds %q", got)
	}
	if got, want := g.urls(), []string{licenceURL, splitMan, splitOne, splitTwo}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
	for _, c := range g.calls {
		if c.etag != "" {
			t.Errorf("%s was asked with a validator", c.url)
		}
	}

	// A bundle may not claim a validator for a split list, or a 304 for it.
	e.Result, e.ETag, e.Files = ResultNotModified, `"m"`, nil
	s, _ := reg.Get("split")
	if err := judgeEntry(nil, &s, &e); !errors.Is(err, errManifest) || !strings.Contains(err.Error(), "ETag") {
		t.Errorf("a validator on a split list: %v", err)
	}
}

// A manifest in another form refuses the source before any part is asked for, and so does a part that is missing or parts that
// pass the source's max_bytes together. Nothing of the source stays.
//
// Mutations: a manifest read leniently; the parts that did arrive kept; max_bytes spent by each part anew.
func TestASplitListThatCannotBeReadWholeIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		manifest string
		change   func(g *fakeGetter)
		code     updates.Code
		parts    int
	}{
		"a hash before the name":   {manifest: "abc123  big1.txt\n", code: updates.CodeBadFile},
		"a gap":                    {manifest: "big1.txt\nbig3.txt\n", code: updates.CodeBadFile},
		"more parts than allowed":  {manifest: "big1.txt\nbig2.txt\nbig3.txt\nbig4.txt\n", code: updates.CodeBadFile},
		"a page of HTML":           {manifest: "<html></html>\n", code: updates.CodeBadFile},
		"empty":                    {manifest: "\n", code: updates.CodeBadFile},
		"a manifest above its cap": {manifest: strings.Repeat("big1.txt\n", manifestBytes/8), code: updates.CodeBadFile},
		"a part not published":     {manifest: "big1.txt\nbig2.txt\nbig3.txt\n", code: updates.CodeRefused, parts: 3},
		"parts above max_bytes together": {manifest: "big1.txt\nbig2.txt\n", code: updates.CodeTooLarge, parts: 2, change: func(g *fakeGetter) {
			g.set(splitOne, reply{body: []byte(strings.Repeat("a.example\n", 300))})
			g.set(splitTwo, reply{body: []byte(strings.Repeat("b.example\n", 300))})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			g := splitFake(tc.manifest)
			if tc.change != nil {
				tc.change(g)
			}
			dir, m := mustRun(t, newFetcher(t, splitRegistry(t), &memState{}), source.ClassFilters, g)
			e := entryOf(t, m, "split")
			if code(e.Result) != tc.code || exists(dir, "split") {
				t.Fatalf("entry = %+v", e)
			}
			parts := 0
			for _, u := range g.urls() {
				if p, err := url.Parse(u); err == nil && strings.HasPrefix(p.Path, "/list/big") && u != splitMan {
					parts++
				}
			}
			if parts != tc.parts {
				t.Errorf("%d parts asked for, want %d", parts, tc.parts)
			}
		})
	}
}
