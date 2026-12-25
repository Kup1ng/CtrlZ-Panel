package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/sms/smshttp"
)

// Config builds a Client.
type Config struct {
	// Class picks the compiled-in host list, the total time and the clock rule.
	Class Class
	// Hosts adds to the list of ClassCatalog (the hosts of CAT's registry) and ClassRelease (the
	// release mirror's host, see MirrorHost). Any other class refuses it, and each entry must be
	// a plain DNS name, so the list stays one the code names.
	Hosts []string
	// Proxy is the `egress_proxy` line, or empty for none. With a proxy the client dials only
	// the proxy and the proxy resolves the names; the address rule does not apply to it (6.5).
	// The value never appears in an error or a log. It may carry a user and a password, so it is a secret.String: printing a Config
	// shows no part of it.
	Proxy secret.String
	// Now is the panel's clock for the Date rule. Nil reads the machine's.
	Now appclock.Func
}

// hooks are what a test replaces. They are unexported, so no caller outside the package can turn
// a rule off, and a lint that finds a field set from outside would have nothing to find.
type hooks struct {
	// roots replaces the image's bundle of trusted roots, so a test can trust its own server.
	roots *x509.CertPool
	// dial replaces the dial of a direct client, so a test's fake host names reach a local server.
	// The address rule is tested on its own and through a real dial.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// total shortens the total time.
	total time.Duration
}

// Client is the one outbound HTTP client of the worker (6.5). It is safe for concurrent use.
type Client struct {
	class Class
	spec  classSpec
	g     *guard
	now   appclock.Func
	hc    *http.Client
	total time.Duration
}

var _ Getter = (*Client)(nil)

// New returns a client for the class.
func New(cfg Config) (*Client, error) { return newClient(cfg, hooks{}) }

func newClient(cfg Config, h hooks) (*Client, error) {
	spec, ok := specOf(cfg.Class)
	if !ok || (len(cfg.Hosts) > 0 && !spec.extra) {
		return nil, errConfig
	}
	extra := extraRules()
	list := append([]string(nil), spec.hosts...)
	for _, raw := range cfg.Hosts {
		n, ok := normHost(raw)
		if !ok {
			return nil, errConfig
		}
		list = append(list, n)
	}
	px, err := parseProxy(cfg.Proxy.Reveal())
	if err != nil {
		return nil, err
	}
	g := newGuard(list, extra)

	roots := h.roots
	if roots == nil {
		roots = bundleRoots()
	}
	total := spec.total
	if h.total > 0 {
		total = h.total
	}

	// The dial. Direct: the dialer resolves the name and its Control hook judges the address it
	// is about to connect to. With a proxy: the only address ever dialled is the proxy's, and
	// the target's name goes to the proxy inside CONNECT or the SOCKS request.
	dial := g.directDial(nil)
	switch {
	case px != nil:
		plain := &net.Dialer{Timeout: 15 * time.Second}
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != px.addr {
				return nil, errRefused
			}
			return plain.DialContext(ctx, network, addr)
		}
	case h.dial != nil:
		dial = h.dial
	}

	tr := &http.Transport{
		// Never the environment's proxy: HTTPS_PROXY must not aim a fetch somewhere the
		// firewall rule of 9.5 does not name.
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    15 * time.Second,
		ResponseHeaderTimeout:  60 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        30 * time.Second,
		ForceAttemptHTTP2:      true,
	}
	if px != nil {
		pu := px.u
		tr.Proxy = func(*http.Request) (*url.URL, error) { return pu, nil }
	}

	c := &Client{class: cfg.Class, spec: spec, g: g, now: appclock.Or(cfg.Now), total: total}
	c.hc = &http.Client{
		Transport: tr,
		// A redirect is followed only inside the class's list, and only so far. The timeout of a
		// request is the context of Get, which also covers the body.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return &redirectError{}
			}
			if g.checkURL(req.URL) != nil {
				return &redirectError{host: refusedHost(req.URL)}
			}
			return nil
		},
	}
	return c, nil
}

// bundleRoots reads the roots the image ships (smshttp.BundlePath), never the system pool, which
// honours SSL_CERT_FILE and SSL_CERT_DIR. A missing or empty bundle gives an empty pool, which
// trusts nothing, so every handshake fails and the client fails closed.
func bundleRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	if pem, err := os.ReadFile(smshttp.BundlePath); err == nil {
		pool.AppendCertsFromPEM(pem)
	}
	addLabRoots(pool) // nothing in a release build
	return pool
}

// HTTPClient returns the client for ClassACME, for the issuer to hand to lego, which owns its
// requests. It carries the class's host list, the redirect rule, the address rule, the proxy and
// the 2 minute time of one call, but not the size cap or the Date rule, which belong to Get. It
// returns nil for every other class, so a data fetch cannot skip them.
func (c *Client) HTTPClient() *http.Client {
	if c.class != ClassACME {
		return nil
	}
	cp := *c.hc
	cp.Timeout = c.total
	// The host list and the scheme are judged on the request too: net/http calls CheckRedirect
	// only after the first one.
	cp.Transport = guardedTransport{rt: c.hc.Transport, g: c.g}
	return &cp
}

// guardedTransport judges the first request of a client the way Get does, for callers that use
// the *http.Client directly.
type guardedTransport struct {
	rt http.RoundTripper
	g  *guard
}

func (t guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := t.g.checkURL(r.URL); err != nil {
		return nil, err
	}
	return t.rt.RoundTrip(r)
}

// Get fetches req.URL into dst under every rule of 6.5. It makes one attempt: backoff and
// retries are the scheduler's (6.6).
func (c *Client) Get(ctx context.Context, req Request, dst io.Writer) (Response, error) {
	if req.MaxBytes <= 0 || req.MaxBytes > MaxBytesCeiling || !validETag(req.ETag) || !validHeaderNames(req.WantHeaders) {
		return Response{}, &Error{Code: CodeRefused, Cause: CauseRequest}
	}
	u, err := url.Parse(req.URL)
	if err != nil || c.g.checkURL(u) != nil {
		return Response{}, &Error{Code: CodeRefused, Cause: CauseRequest}
	}

	tctx, cancel := context.WithTimeout(ctx, c.total)
	defer cancel()
	hr, err := http.NewRequestWithContext(tctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Response{}, &Error{Code: CodeRefused, Cause: CauseRequest}
	}
	// No project data goes out: only the validator is added to what net/http sends. The agent is
	// left to Go's default on purpose: a string of ours would let a list host tell a Ctrl Z panel
	// from any other Go client.
	if req.ETag != "" {
		hr.Header.Set("If-None-Match", req.ETag)
	}

	resp, err := c.hc.Do(hr)
	if err != nil {
		return Response{}, c.fail(ctx, err)
	}
	defer resp.Body.Close()

	out := Response{Status: resp.StatusCode, ETag: resp.Header.Get("ETag")}
	if d, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		out.Date = d
	}

	// answered is the failure of an answer that came: its status and the family of its type.
	media := MediaFamily(resp.Header.Get("Content-Type"))
	answered := func(code Code, cause Cause) *Error {
		return &Error{Code: code, Status: resp.StatusCode, Cause: cause, Media: media}
	}
	// failed is the failure while the body was read.
	failed := func(err error) error {
		err = c.fail(ctx, err)
		var fe *Error
		if errors.As(err, &fe) {
			fe.Status, fe.Media = resp.StatusCode, media
		}
		return err
	}

	// The status is judged first: an error answer publishes nothing, so a missing or wrong Date
	// on it must not be reported as the panel's own clock being wrong (p6-ops 6.5).
	switch {
	case resp.StatusCode == http.StatusNotModified:
		// A 304 to a request that sent no validator is not an answer to it.
		if req.ETag == "" {
			return Response{}, answered(CodeRefused, CauseStatus)
		}
		out.NotModified = true
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout:
		e := answered(CodeUnreachable, CauseStatus)
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			e.RetryAfter = retryAfter(resp.Header.Get("Retry-After"), out.Date)
		}
		return Response{}, e
	default:
		return Response{}, answered(CodeRefused, CauseStatus)
	}

	// Only a 200 or a 304 can be published or repeated, so only they need a good clock.
	if c.spec.dateRule && !c.dateOK(out.Date) {
		return Response{}, answered(CodeClockWrong, CauseDate)
	}
	if len(req.WantHeaders) > 0 {
		out.Headers = make(map[string]string, len(req.WantHeaders))
		for _, name := range req.WantHeaders {
			if vs := resp.Header.Values(name); len(vs) > 0 {
				out.Headers[http.CanonicalHeaderKey(name)] = vs[0]
			}
		}
	}
	if out.NotModified {
		return out, nil
	}

	if resp.ContentLength > req.MaxBytes {
		e := answered(CodeTooLarge, CauseDeclaredSize)
		e.Size = resp.ContentLength
		return Response{}, e
	}
	if err := copyCapped(dst, resp.Body, req.MaxBytes); err != nil {
		var we writeError
		switch {
		case errors.As(err, &we):
			return Response{}, we.err
		case errors.Is(err, errTooLarge):
			return Response{}, answered(CodeTooLarge, CauseBodySize)
		default:
			return Response{}, failed(err)
		}
	}
	// A body that ended after the request's context did is not a whole body. net/http closes the
	// connection on that end, the close sends a TLS close_notify, and a server that answers it with
	// the closing chunk makes the cut read look like a clean EOF, so a list cut by our own time
	// limit or the caller's deadline would be published as complete. Judged after the copy, the
	// context decides, whichever way the read ended.
	if cerr := tctx.Err(); cerr != nil {
		return Response{}, failed(cerr)
	}
	return out, nil
}

// fail turns a transport error into the code the caller stores. The caller's own cancellation is
// returned as the context error, so a shutdown is not counted as a dead source; the client's own
// deadline is a timeout and so unreachable. The text of err is dropped on purpose: Go's errors
// hold the full URL.
func (c *Client) fail(parent context.Context, err error) error {
	// Any end of the caller's context is its own, a deadline included: the client's own time
	// limit lives on a derived context, so it never shows here and stays unreachable below.
	if perr := parent.Err(); perr != nil {
		return perr
	}
	var re *redirectError
	if errors.As(err, &re) {
		return &Error{Code: CodeRefused, Cause: CauseRedirect, Host: re.host}
	}
	if errors.Is(err, errRefused) {
		return &Error{Code: CodeRefused, Cause: CauseAddress}
	}
	return &Error{Code: CodeUnreachable, Cause: causeOf(err)}
}

// dateOK is the Date rule of a data class: the header is there and within MaxClockSkew of the
// panel's clock either way.
func (c *Client) dateOK(d time.Time) bool {
	if d.IsZero() {
		return false
	}
	skew := c.now().Sub(d)
	if skew < 0 {
		skew = -skew
	}
	return skew <= MaxClockSkew
}

// retryAfter reads a Retry-After header: seconds, or a date, which is measured from the answer's own Date so that no clock of
// ours is read and a server with a wrong clock still says the length it meant. It is 0 for a header that is absent, unreadable
// or not in the future. A huge number of seconds stays huge (up to a year) rather than wrapping round to a short wait.
func retryAfter(v string, date time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	const year = 365 * 24 * time.Hour
	// A number too large even for ParseUint comes back as its largest value with ErrRange, and is a long wait all the same.
	if n, err := strconv.ParseUint(v, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		if n > uint64(year/time.Second) {
			return year
		}
		return time.Duration(n) * time.Second
	}
	at, err := http.ParseTime(v)
	if err != nil || date.IsZero() || !at.After(date) {
		return 0
	}
	return min(at.Sub(date), year)
}

// validETag allows what a validator can be: empty, or printable ASCII with no line break, which
// net/http would refuse after a dial was already planned.
func validETag(s string) bool {
	if len(s) > 1024 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// validHeaderNames refuses a WantHeaders entry that is not an HTTP field name. A name such as
// `Last modified` (a key of a list's own comment block, which CAT reads from the body) can never
// match a header, and an empty answer for it would hide the mistake.
func validHeaderNames(names []string) bool {
	for _, n := range names {
		if n == "" {
			return false
		}
		for i := 0; i < len(n); i++ {
			c := n[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
			default:
				return false
			}
		}
	}
	return true
}

var errTooLarge = errors.New("fetch: body too large")

// writeError tells a failure of the caller's writer from one of the connection.
type writeError struct{ err error }

func (w writeError) Error() string { return "fetch: write failed" }
func (w writeError) Unwrap() error { return w.err }

// copyCapped copies at most limit bytes, and fails with errTooLarge when there is one more byte.
// The writer never gets more than limit bytes, so a caller that hashes and compresses as it
// writes does not spend memory or time on a body that will be refused.
func copyCapped(dst io.Writer, src io.Reader, limit int64) error {
	n, err := io.Copy(errWriter{dst}, io.LimitReader(src, limit))
	if err != nil {
		return err
	}
	if n < limit {
		return nil
	}
	var one [1]byte
	for {
		k, err := src.Read(one[:])
		if k > 0 {
			return errTooLarge
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// errWriter marks the errors of the caller's writer, because io.Copy gives a write error and a read
// error back alike.
type errWriter struct{ w io.Writer }

func (e errWriter) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	if err != nil {
		err = writeError{err}
	}
	return n, err
}
