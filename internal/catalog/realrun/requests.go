package realrun

import (
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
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
}

// recorder is the client with a memory. The fetch function asks several hosts at once, so it is locked.
type recorder struct {
	next fetch.Getter
	mu   sync.Mutex
	made map[string][]request // by the URL asked for, which is a constant of the registry
}

func newRecorder(next fetch.Getter) *recorder {
	return &recorder{next: next, made: map[string][]request{}}
}

type counted struct {
	w io.Writer
	n int64
}

func (c *counted) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// Get implements fetch.Getter and changes nothing of the request but the headers it asks to see, or of the answer.
func (c *recorder) Get(ctx context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	asked := req
	asked.WantHeaders = append(slices.Clone(req.WantHeaders), "Content-Type")
	w := &counted{w: dst}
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
			if fe.Media != "" {
				q.media = fe.Media
			}
		}
	}
	c.mu.Lock()
	c.made[req.URL] = append(c.made[req.URL], q)
	c.mu.Unlock()
	return resp, err
}

// printRequests prints every request made for a source: its licence text, its files and its published checksum. A source of a
// shared licence shares that one request.
func (r *run) printRequests(s source.Source) {
	if r.requests == nil {
		return
	}
	one := func(what, name, url string) {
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
			r.line("request", "id", s.ID, "what", what, "name", name, "try", i+1, "of", len(made), "result", q.result, "cause", cause,
				"status", q.status, "type", q.media, "bytes", q.bytes, "limit", q.limit, "declared", q.declared, "seconds", q.seconds,
				"redirect_host", inert(host))
		}
	}
	one("licence", "licence", s.LicenceURL)
	for i, raw := range s.URLs {
		name := fileName(s, i)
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
			one(what, name, u)
		}
	}
	if s.ChecksumURL != "" {
		one("checksum", "checksum", s.ChecksumURL)
	}
}
