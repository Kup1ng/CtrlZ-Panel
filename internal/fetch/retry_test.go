package fetch

import (
	"net/http"
	"testing"
	"time"
)

// Retry-After of a 429 or a 503 reaches the caller as a length: seconds, or a date measured from the answer's own Date.
//
// Mutations: the header dropped; a date measured from our clock; a huge number wrapping to a short wait; a length on a status
// that is not 429 or 503.
func TestRetryAfterReachesTheCaller(t *testing.T) {
	const year = 365 * 24 * time.Hour
	for _, tc := range []struct {
		status int
		header string
		want   time.Duration
	}{
		{429, "", 0},
		{429, "0", 0},
		{429, "-5", 0},
		{429, "soon", 0},
		{429, "120", 2 * time.Minute},
		{503, " 30 ", 30 * time.Second},
		{429, dateHeader(epoch.Add(90 * time.Second)), 90 * time.Second},
		{429, dateHeader(epoch.Add(-time.Minute)), 0},
		{429, "99999999999", year},
		{429, "99999999999999999999999999", year},
		{500, "120", 0},
		{408, "120", 0},
	} {
		ts := newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Date", dateHeader(epoch))
			if tc.header != "" {
				w.Header().Set("Retry-After", tc.header)
			}
			w.WriteHeader(tc.status)
		}), "feeds.example")
		_, _, err := get(t, catalogClient(t, ts), "https://feeds.example/x", 10)
		wantCode(t, err, CodeUnreachable)
		if got := err.(*Error).RetryAfter; got != tc.want {
			t.Errorf("status %d, Retry-After %q: %v, want %v", tc.status, tc.header, got, tc.want)
		}
	}
}
