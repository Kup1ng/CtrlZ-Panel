package fetch

import (
	"errors"
	"io"
	"net/http"
	"testing"
)

// Catches: a failure that does not say which step failed, a Content-Type or a Location reaching it as text, and a cause that
// changes the code or the text of the error.
func TestFailuresSayTheirCause(t *testing.T) {
	ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", dateHeader(epoch))
		switch r.URL.Path {
		case "/gone":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
		case "/busy":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/away":
			http.Redirect(w, r, "https://Evil.Example/token?s=1", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/declared":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "0123456789")
		case "/streamed":
			_, _ = io.WriteString(w, "01234")
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, "56789")
		}
	}), "feeds.example", "other.example", "evil.example")
	c := catalogClient(t, ts)
	for path, want := range map[string]Error{
		"/gone":     {Code: CodeRefused, Status: 404, Cause: CauseStatus, Media: "html"},
		"/busy":     {Code: CodeUnreachable, Status: 429, Cause: CauseStatus, Media: "none"},
		"/away":     {Code: CodeRefused, Cause: CauseRedirect, Host: "evil.example"},
		"/loop":     {Code: CodeRefused, Cause: CauseRedirect},
		"/declared": {Code: CodeTooLarge, Status: 200, Cause: CauseDeclaredSize, Media: "text", Size: 10},
		"/streamed": {Code: CodeTooLarge, Status: 200, Cause: CauseBodySize, Media: "text"},
	} {
		_, _, err := get(t, c, "https://feeds.example"+path, 7)
		var fe *Error
		if !errors.As(err, &fe) || *fe != want {
			t.Errorf("%s: %+v, want %+v", path, fe, want)
			continue
		}
		wantCode(t, err, want.Code)
	}
	_, _, err := get(t, c, "https://evil.example/x", 7)
	var fe *Error
	if !errors.As(err, &fe) || fe.Cause != CauseRequest {
		t.Errorf("a host off the list: %+v", fe)
	}
}

// Catches: a header of an upstream reaching the report as its own text, and an HTML page not told apart from a list.
func TestMediaFamilyIsAClosedWord(t *testing.T) {
	for header, want := range map[string]string{
		"": "none", "text/html": "html", " TEXT/HTML ; charset=utf-8": "html", "application/xhtml+xml": "html",
		"text/plain; charset=utf-8": "text", "application/json": "json", "application/problem+json": "json",
		"text/xml": "xml", "application/atom+xml": "xml", "application/octet-stream": "octet",
		"application/x-gzip": "gzip", "image/png": "other", "secret": "other", "; charset=utf-8": "other",
	} {
		if got := MediaFamily(header); got != want {
			t.Errorf("%q: %q, want %q", header, got, want)
		}
	}
}
