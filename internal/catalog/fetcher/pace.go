package fetcher

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// The pacing of 6.2: what keeps a panel, and the real data run, from hammering a provider. One request at a time goes to a
// host, or to all the hosts of one provider of the registry together; hostsAtOnce requests are in flight in all; two requests
// to one provider are providerGap apart; and a 429 or a 503 is tried again after a wait, at most retriesPerSource times for
// one source in one run. A wait holds the turn of its own provider or host and nothing else: the sources that ask the same
// server stand behind it, which is what the wait is for, and no other source does.
const (
	providerGap = 30 * time.Second
	// retryWait is the first wait after a 429 or a 503 that gives no Retry-After; the next one of the source is twice as long.
	retryWait = time.Minute
	// longestWait is the longest wait a run sits out. A server that asks for more is left to the next run, which the backoff
	// of p6-ops 6.6 and the class's interval set: waiting less than it asked would be the hammering this is there to stop.
	// With retriesPerSource it also bounds what one source waits in a run, ten minutes, the time of one fetch.
	longestWait      = 5 * time.Minute
	retriesPerSource = 2
	// waitPerServer is the most one provider or host is waited for after a 429 or 503 in one run, whatever the number of its
	// sources. One host carries most of the registry: without this a host that throttles everything would hold its sources for
	// minutes each, hours in all. When it is spent each source left is asked once.
	waitPerServer = 15 * time.Minute
)

// pacer is the state of the pacing for one class run.
type pacer struct {
	next fetch.Getter
	wait func(context.Context, time.Duration) error
	// providers maps a host to the provider the registry gives it (source.Registry.Providers).
	providers map[string]string
	// places holds one token for each request in flight. It is taken last and given back first, so that a source that waits for
	// its turn or for a provider holds none: were it otherwise, four waiting sources would stop every other.
	places chan struct{}
	queues turns
}

// turns holds the queue of each provider or host of one run. It is a type of its own, with no channel and no clock beside its
// mutex: a map behind a lock, which the source rules tell from a hand-written cache.
type turns struct {
	mu sync.Mutex
	m  map[string]*queue
}

// of returns the queue of a provider or host, made when it is first asked for.
func (t *turns) of(key string) *queue {
	t.mu.Lock()
	defer t.mu.Unlock()
	q := t.m[key]
	if q == nil {
		q = &queue{turn: make(chan struct{}, 1)}
		t.m[key] = q
	}
	return q
}

// queue is the turn of one provider or host. The turn is a channel and not a mutex: a mutex held across a call that takes a
// context is refused by the cache-loader lint, and a channel lets a caller whose context ends stop waiting.
type queue struct {
	turn chan struct{}
	// asked, shut and waited are read and written by the holder of turn alone. asked says a request was made, so the next one
	// waits the gap; shut says the provider asked for a wait longer than the run sits out, so it is not asked again in this run;
	// waited is what the retries have waited.
	asked, shut bool
	waited      time.Duration
}

func newPacer(next fetch.Getter, providers map[string]string, wait func(context.Context, time.Duration) error) *pacer {
	return &pacer{next: next, providers: providers, wait: wait, places: make(chan struct{}, hostsAtOnce), queues: turns{m: map[string]*queue{}}}
}

// source returns the Getter of one source: the run's pacing with that source's own retries.
func (p *pacer) source() *paced { return &paced{p: p, left: retriesPerSource} }

// paced is what one source asks through. It is used by one goroutine.
type paced struct {
	p    *pacer
	left int
}

// Get implements fetch.Getter. The host is the one the request names; a redirect the client follows inside the class's list
// is the client's own business.
func (s *paced) Get(ctx context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	host := ""
	if u, err := url.Parse(req.URL); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	provider := s.p.providers[host]
	key := host
	if provider != "" {
		key = provider
	}
	q := s.p.queues.of(key)
	select {
	case q.turn <- struct{}{}:
	case <-ctx.Done():
		return fetch.Response{}, ctx.Err()
	}
	defer func() { <-q.turn }()

	if q.shut {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeUnreachable, Status: http.StatusTooManyRequests, Cause: fetch.CauseStatus}
	}
	if provider != "" && q.asked {
		if err := s.p.wait(ctx, providerGap); err != nil {
			return fetch.Response{}, err
		}
	}
	for {
		q.asked = true
		resp, err := s.p.ask(ctx, req, dst)
		// Only an answer's status is tried again. The client judges the status before it copies a byte, so dst has had none and
		// the second try writes a whole body from its beginning.
		var fe *fetch.Error
		if !errors.As(err, &fe) || (fe.Status != http.StatusTooManyRequests && fe.Status != http.StatusServiceUnavailable) {
			return resp, err
		}
		if fe.RetryAfter > longestWait {
			q.shut = provider != ""
			return resp, err
		}
		if s.left == 0 {
			return resp, err
		}
		d := fe.RetryAfter
		if d <= 0 {
			d = retryWait << (retriesPerSource - s.left)
		}
		if provider != "" {
			d = max(d, providerGap)
		}
		if q.waited+d > waitPerServer {
			return resp, err
		}
		q.waited += d
		s.left--
		if werr := s.p.wait(ctx, d); werr != nil {
			return fetch.Response{}, werr
		}
	}
}

// ask makes one request in one of the run's places.
func (p *pacer) ask(ctx context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	select {
	case p.places <- struct{}{}:
	case <-ctx.Done():
		return fetch.Response{}, ctx.Err()
	}
	defer func() { <-p.places }()
	return p.next.Get(ctx, req, dst)
}

// sleep waits d, or until the context ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
