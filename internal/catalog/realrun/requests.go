package realrun

import (
	"context"
	"errors"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// The fetch function keeps one code for a source that failed (6.2), and a `refused` or `unreachable` cannot be repaired from the
// code. The run therefore hands it a client that remembers what each request came to, and prints that for a source that failed.

// request is what one Get came to: numbers and closed words, and the host of a refused redirect.
type request struct {
	seconds      int
	result       string
	status       int
	cause        fetch.Cause
	media, host  string
	bytes, limit int64
	declared     int64
	// retryAfter is the wait a 429 or 503 asked for, in seconds.
	retryAfter int
}

// recorder is the client with a memory. The fetch function asks several hosts at once, so it is locked.
type recorder struct {
	next fetch.Getter
	mu   sync.Mutex
	made map[string][]request // by the URL asked for, which is a constant of the registry
	// keep are the manifests of the split lists, whose text is kept (up to the fetch function's own cap) so that the form of
	// one that was refused can be printed. No other body is held.
	keep map[string]bool
	kept map[string][]byte
}

func newRecorder(next fetch.Getter, sources []source.Source) *recorder {
	c := &recorder{next: next, made: map[string][]request{}, keep: map[string]bool{}, kept: map[string][]byte{}}
	for _, s := range sources {
		if s.MaxParts > 0 {
			c.keep[s.URLs[0]] = true
		}
	}
	return c
}

type counted struct {
	w io.Writer
	n int64
	// text is what is kept of a manifest.
	keep bool
	text []byte
}

// manifestKept is as much of a manifest as the fetch function reads.
const manifestKept = 4096

func (c *counted) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	if c.keep {
		c.text = append(c.text, p[:min(len(p), manifestKept-len(c.text))]...)
	}
	return n, err
}

// Get implements fetch.Getter and changes nothing of the request but the headers it asks to see, or of the answer.
func (c *recorder) Get(ctx context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	asked := req
	asked.WantHeaders = append(slices.Clone(req.WantHeaders), "Content-Type")
	w := &counted{w: dst, keep: c.keep[req.URL]}
	start := appclock.Now()
	resp, err := c.next.Get(ctx, asked, w)
	q := request{seconds: int(appclock.Now().Sub(start).Seconds()), result: "answered", status: resp.Status, bytes: w.n, limit: req.MaxBytes,
		media: "none"}
	if err == nil {
		q.media = fetch.MediaFamily(resp.Headers["Content-Type"])
	} else {
		q.result = "error" // the writer's error or the context's
		var fe *fetch.Error
		if errors.As(err, &fe) {
			q.result, q.status, q.cause, q.host, q.declared = string(fe.Code), fe.Status, fe.Cause, fe.Host, fe.Size
			q.retryAfter = int(fe.RetryAfter.Seconds())
			if fe.Media != "" {
				q.media = fe.Media
			}
		}
	}
	c.mu.Lock()
	c.made[req.URL] = append(c.made[req.URL], q)
	if w.keep && len(w.text) > 0 {
		c.kept[req.URL] = w.text
	}
	c.mu.Unlock()
	return resp, err
}

// printRequests prints every request made for a source: its licence text, its files, the parts of a split list and its
// published checksum, one line a try. A source of a shared licence shares that one request. A split list also has the masked
// form of its manifest printed, because a manifest in another form is refused and only its form says how to read it.
func (r *run) printRequests(s source.Source) {
	if r.requests == nil {
		return
	}
	ask := func(what, name, url string) {
		r.requests.mu.Lock()
		made := slices.Clone(r.requests.made[url])
		r.requests.mu.Unlock()
		for i, q := range made {
			cause, host := string(q.cause), q.host
			if cause == "" {
				cause = "none"
			}
			if host == "" {
				host = "none"
			}
			kv := []any{"id", s.ID, "what", what, "name", name, "try", i + 1, "of", len(made), "result", q.result, "cause", cause,
				"status", q.status, "type", q.media, "bytes", q.bytes, "limit", q.limit, "declared", q.declared, "seconds", q.seconds,
				"redirect_host", inert(host)}
			if q.retryAfter > 0 {
				kv = append(kv, "retry_after_seconds", q.retryAfter)
			}
			r.line("request", kv...)
		}
	}
	ask("licence", "licence", s.LicenceURL)
	for _, raw := range s.URLs {
		name := path.Base(raw)
		// A monthly file is asked for under this month's name and then last month's.
		this := r.now.UTC().AddDate(0, 0, 1-r.now.UTC().Day())
		urls := []string{raw}
		if m := source.MonthURL(raw, this); m != raw {
			urls = []string{m, source.MonthURL(raw, this.AddDate(0, -1, 0))}
		}
		for j, u := range urls {
			what := "data"
			if len(urls) > 1 {
				what = "data_month_" + strconv.Itoa(j)
			}
			ask(what, name, u)
		}
	}
	if s.MaxParts > 0 {
		for n := 1; n <= s.MaxParts; n++ {
			ask("part", s.PartName(n), s.PartURL(n))
		}
		r.printManifest(s)
	}
	if s.ChecksumURL != "" {
		ask("checksum", "checksum", s.ChecksumURL)
	}
}

// manifestLines is how many lines of a manifest are shown.
const manifestLines = 16

// printManifest prints the form of the manifest of a split list, when one arrived: its size, its number of lines and each
// line's masked shape. Nothing of an upstream file comes into the report but the number of a line that is the list's own name,
// in any case, with a number: the third real run (2026-12-24) had three such lines for two parts, and a shape cannot say which.
func (r *run) printManifest(s source.Source) {
	r.requests.mu.Lock()
	text := r.requests.kept[s.URLs[0]]
	r.requests.mu.Unlock()
	if text == nil {
		return
	}
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	r.line("manifest", "id", s.ID, "bytes", len(text), "lines", len(lines))
	for i, l := range lines[:min(len(lines), manifestLines)] {
		num, exact := partNumber(l, s.PartStem())
		r.line("manifest-shape", "id", s.ID, "line", i+1, "bytes", len(l), "part", num, "exact_name", exact, "text", quotedShape([]byte(l)))
	}
}

// partNumber is the number of a manifest line that ends in "<stem><digits>.txt" in any case, "none" for any other line, and
// whether the case is the stem's own.
func partNumber(line, stem string) (string, string) {
	name := strings.TrimSpace(line)
	name = name[strings.LastIndexByte(name, '/')+1:]
	if len(name) <= len(stem) || !strings.EqualFold(name[:len(stem)], stem) {
		return "none", "no"
	}
	num := strings.TrimSuffix(strings.ToLower(name[len(stem):]), ".txt")
	if num == "" || len(num) > 4 || strings.Trim(num, "0123456789") != "" {
		return "none", "no"
	}
	if name != stem+num+".txt" {
		return num, "no"
	}
	return num, "yes"
}
