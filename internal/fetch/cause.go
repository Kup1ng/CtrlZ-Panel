package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
)

// Cause says which step of a fetch failed. It is a closed word beside the code, for a person who has to repair a source: the code
// says what the panel does about it, and `refused` alone does not tell a 404 from a redirect off the list. No value holds text of
// the URL or the answer, and Error() stays the code.
type Cause string

// The causes.
const (
	CauseRequest      Cause = "request"  // refused before a byte went out
	CauseStatus       Cause = "status"   // Status says which
	CauseRedirect     Cause = "redirect" // off the list, or too many; Host names a host off it
	CauseAddress      Cause = "address"  // the name answered no address a client may dial
	CauseDNS          Cause = "dns"
	CauseConnect      Cause = "connect"
	CauseTLS          Cause = "tls"
	CauseTimeout      Cause = "timeout"   // with a Status, while the body was read
	CauseTruncated    Cause = "truncated" // the connection ended before the answer did
	CauseTransport    Cause = "transport"
	CauseDeclaredSize Cause = "declared_size" // Size is the Content-Length that is over the cap
	CauseBodySize     Cause = "body_size"
	CauseDate         Cause = "date"
)

// redirectError is what CheckRedirect answers. net/http wraps it, and Get finds the host again with errors.As.
type redirectError struct{ host string }

func (e *redirectError) Error() string { return "fetch: redirect refused" }

// Unwrap makes it one of this package's own refusals.
func (e *redirectError) Unwrap() error { return errRefused }

// refusedHost is the host a refused redirect pointed at, as a plain DNS name: the rest of a Location can carry a token, and a
// host that is not a name (an address, a port trick) is left out.
func refusedHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	h, ok := normHost(u.Hostname())
	if !ok {
		return ""
	}
	return h
}

// causeOf reads a transport error's kind. The order matters: a dial that timed out is a connect failure, not a slow server.
func causeOf(err error) Cause {
	var dns *net.DNSError
	var op *net.OpError
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var timed net.Error
	switch {
	case errors.As(err, &dns):
		return CauseDNS
	case errors.Is(err, errDialFailed), errors.As(err, &op) && op.Op == "dial":
		return CauseConnect
	case errors.As(err, &cert), errors.As(err, &record), errors.As(err, &alert):
		return CauseTLS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timed) && timed.Timeout():
		return CauseTimeout
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return CauseTruncated
	}
	return CauseTransport
}

// MediaFamily puts a Content-Type into a closed set of families, so that the header's own text goes nowhere. An HTML page where a
// list should be is the case it is there for.
func MediaFamily(contentType string) string {
	if contentType == "" {
		return "none"
	}
	// The type before its parameters is all that is judged, and the answer is one of this list whatever the header holds, so the
	// header needs no full parse.
	t, _, _ := strings.Cut(contentType, ";")
	t = strings.ToLower(strings.TrimSpace(t))
	if !strings.Contains(t, "/") {
		return "other"
	}
	switch {
	case t == "text/html", t == "application/xhtml+xml":
		return "html"
	case t == "application/json", strings.HasSuffix(t, "+json"):
		return "json"
	case t == "application/xml", t == "text/xml", strings.HasSuffix(t, "+xml"):
		return "xml"
	case strings.HasPrefix(t, "text/"):
		return "text"
	case t == "application/octet-stream":
		return "octet"
	case t == "application/gzip", t == "application/x-gzip":
		return "gzip"
	}
	return "other"
}
