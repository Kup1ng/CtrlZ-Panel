package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The hub's /healthz tells the truth about its log (p4-nodes 5.5 item 7): 503 with the state while it waits or is stuck, 200
// otherwise and for every role that has nothing to say. The check behind Compose and `ctrlz health` reads the status code.
func TestHealthzAnswers503WhileARoleSaysItIsUnwell(t *testing.T) {
	say := ""
	cases := []struct {
		unwell func() string
		say    string
		code   int
		status string
	}{
		{nil, "", http.StatusOK, "ok"},
		{func() string { return say }, "", http.StatusOK, "ok"},
		{func() string { return say }, "waiting", http.StatusServiceUnavailable, "waiting"},
		{func() string { return say }, "stuck", http.StatusServiceUnavailable, "stuck"},
	}
	for _, c := range cases {
		say = c.say
		r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		r.RemoteAddr = "127.0.0.1:40000" // the mux answers loopback peers only
		w := httptest.NewRecorder()
		healthMux(Role("hub"), nil, c.unwell).Handler().ServeHTTP(w, r)
		if w.Code != c.code || !strings.Contains(w.Body.String(), `"status":"`+c.status+`"`) {
			t.Errorf("%q: %d %s", c.say, w.Code, w.Body.String())
		}
	}
}
