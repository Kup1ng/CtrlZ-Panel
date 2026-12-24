// Package fetch is the panel's one outbound HTTP client but SMS (p6-ops 6.5). Everything the
// worker downloads, whether a catalogue source, the root zone, a release hint or an ACME
// directory, goes through it, so the rules of 6.5 hold in one place: a closed host list per
// class, HTTPS on 443 only, no redirect off the list, a dial only to a public address (or to
// the egress proxy), a size cap, a total time, a conditional GET and, for the data classes, a
// check that the panel's clock agrees with the server's.
//
// This file is the interface other packages build on: the types of a request and its answer,
// the closed error codes and the Getter that CAT's fetch functions take, so they can be written
// and tested against a fake before the real client (client.go) is wired in. Nothing here
// dials.
package fetch

import (
	"context"
	"errors"
	"io"
	"time"
)

// Code is the whole of an error's text. A URL, a header or a body never enters an error of this
// package, because a source URL can carry a token and a log line is the easiest place to leak
// one (6.5: "Error text is a code"). The values are a subset of the `last_error` codes of 6.6,
// so the caller can store one as it is.
type Code string

// The codes a fetch can end with.
const (
	// CodeUnreachable: the network, the name, the TLS handshake or the time failed, or the
	// server answered 5xx, 429 or 408. A later try can succeed.
	CodeUnreachable Code = "unreachable"
	// CodeRefused: this client refused the request before or while it was made (not https, a
	// port other than 443, a host off the class's list, a redirect off it, an address that is
	// not public) or the server answered with a status that says no (4xx).
	CodeRefused Code = "refused"
	// CodeTooLarge: the body is longer than the cap of the request.
	CodeTooLarge Code = "too_large"
	// CodeClockWrong: a data class got no Date header, or one more than an hour from the
	// panel's clock, so the panel publishes nothing until its clock is right (6.5).
	CodeClockWrong Code = "clock_wrong"
)

// Error is a failed fetch. Error() is the code and nothing else.
type Error struct {
	Code Code
	// Status is the HTTP status when the server answered, else 0. It is a number, never text of
	// the answer.
	Status int
	// Cause, Media, Size and Host are what a person needs to repair a source (cause.go). The panel's own decisions read Code and
	// Status only.
	Cause Cause
	// Media is the family of the answer's Content-Type, when an answer came.
	Media string
	// Size is the length the server declared, for CauseDeclaredSize.
	Size int64
	// Host is the host of a refused redirect.
	Host string
	// RetryAfter is the wait a 429 or a 503 asked for in its Retry-After header, else 0. It is a length, never text of the
	// answer; the caller decides how long a wait it honours.
	RetryAfter time.Duration
}

func (e *Error) Error() string { return string(e.Code) }

// CodeOf returns the code of err when err is, or wraps, an *Error.
func CodeOf(err error) (Code, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Code, true
	}
	return "", false
}

// Class says which of the closed host lists, times and clock rules a client has (6.5).
type Class uint8

const (
	// ClassACME: the CA directories and ARI hosts, a total time of 2 minutes, no Date rule. The
	// issuer reaches it through HTTPClient, because lego owns the requests.
	ClassACME Class = iota + 1
	// ClassCatalog: the hosts of CAT's registry, which CAT passes in Config.Hosts. A data class.
	ClassCatalog
	// ClassRoot: www.internic.net, for the root zone. A data class.
	ClassRoot
	// ClassRelease: api.github.com for the Xray version, and the release mirror's host from
	// Config.Hosts. A binary class, so no Date rule: its bytes are checked by signature.
	ClassRelease
)

// Valid says c is one of the four classes.
func (c Class) Valid() bool { return c >= ClassACME && c <= ClassRelease }

// Limits of 6.5 and of the table in 12.
const (
	// TotalTime is the whole of one fetch, from the dial to the last byte.
	TotalTime = 10 * time.Minute
	// ACMETotalTime is one ACME call.
	ACMETotalTime = 2 * time.Minute
	// MaxClockSkew is how far a data class's Date header may be from the panel's clock.
	MaxClockSkew = time.Hour
	// MaxBytesCeiling is the largest cap any request may ask for: the file in a bundle (4 GiB,
	// SC 13) is the largest thing the panel ever takes.
	MaxBytesCeiling int64 = 4 << 30
	// MaxRedirects bounds a chain of redirects, all of which must stay on the class's list.
	MaxRedirects = 5
)

// Request is one conditional GET.
type Request struct {
	// URL is absolute, https, on port 443 (or no port), with no user information.
	URL string
	// ETag is the validator of the last body fetched, sent as If-None-Match. Empty sends none.
	ETag string
	// MaxBytes caps the body, counted after any transfer decoding. It must be above 0 and at
	// most MaxBytesCeiling. A longer body is CodeTooLarge, and no byte past the cap reaches the
	// writer.
	MaxBytes int64
	// WantHeaders names the HTTP response headers the caller needs (for example Last-Modified).
	// Each must be a valid field name, or the request is refused. The client returns the first
	// value of each and keeps no other header, so a caller cannot read a header it did not name.
	// The `Last modified`, `Version` and `Number of entries` of a catalogue list are lines of the
	// file's own comment block and not HTTP headers: CAT reads them from the body in its
	// streaming writer.
	WantHeaders []string
}

// Response is what a fetch learned besides the body.
type Response struct {
	// Status is 200 or 304. Any other status is an *Error.
	Status int
	// NotModified is true for a 304 answer to a request that sent an ETag. The writer got no
	// byte.
	NotModified bool
	// ETag is the validator of the answer, as sent; empty when there is none.
	ETag string
	// Date is the server's Date header; zero when absent or unreadable.
	Date time.Time
	// Headers holds the WantHeaders that were present, keyed by the canonical name.
	Headers map[string]string
}

// Getter is the client as its users see it. CAT's fetch functions take a Getter, and their tests
// give them a fake, so no test of theirs touches a network.
//
// Get streams the body to dst while it reads, so a caller can hash it and gzip it in one pass
// and never holds a whole body. A body that was written before an error is the caller's to
// discard. An error is an *Error, the context's own error when the caller's context ended (so a
// shutdown is not counted as a dead source), or the error of dst, unchanged.
type Getter interface {
	Get(ctx context.Context, req Request, dst io.Writer) (Response, error)
}
