package httpx_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// The claim gate (P3 7.5 steps 0 and 1): the one operation of the claim host is judged by its own rules, and every other operation
// still goes through the host check and the CSRF layers, which refuse the claim host.
func TestClaimGateJudgesTheClaimRouteAndNothingElse(t *testing.T) {
	reached := ""
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached += "handler"; w.WriteHeader(http.StatusOK) })
	mark := func(name string) func(http.Handler) http.Handler {
		return func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached += name + ","; h.ServeHTTP(w, r) })
		}
	}
	gate := httpx.ClaimGate("/api/v1", httpx.StaticHost("verify.example.org"), true, mark("hostcheck"), mark("csrf"))(next)
	do := func(method, path, host string, hdr map[string]string) (int, string) {
		reached = ""
		r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader("{}"))
		r.Host = host
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		return w.Code, reached
	}
	ok := map[string]string{"X-Ctrlz-Proto": "HTTP/2.0", "Content-Type": "application/json"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range ok {
			m[a] = b
		}
		m[k] = v
		return m
	}
	path := "/api/v1" + httpx.ClaimPath

	if code, got := do("POST", path, "verify.example.org", ok); code != 200 || got != "handler" {
		t.Errorf("a script on the claim host: %d %q", code, got)
	}
	if code, got := do("POST", path, "verify.example.org", with("Origin", "https://verify.example.org")); code != 200 || got != "handler" {
		t.Errorf("the page of the claim host: %d %q", code, got)
	}
	for name, h := range map[string]map[string]string{
		"proto absent": {"Content-Type": "application/json"}, "http/3": with("X-Ctrlz-Proto", "HTTP/3.0"),
	} {
		if code, got := do("POST", path, "verify.example.org", h); code != 404 || got != "" {
			t.Errorf("%s: %d %q, want the one 404 before anything is read", name, code, got)
		}
	}
	if code, _ := do("POST", path, "panel.example.org", ok); code != 404 {
		t.Errorf("the claim route on the panel host: %d", code)
	}
	if code, _ := do("GET", path, "verify.example.org", ok); code != 404 {
		t.Errorf("a GET: %d", code)
	}
	for name, h := range map[string]map[string]string{
		"text/plain": with("Content-Type", "text/plain"), "cross-site": with("Sec-Fetch-Site", "cross-site"),
		"same-site": with("Sec-Fetch-Site", "same-site"), "another origin": with("Origin", "https://panel.example.org"),
		"an http origin": with("Origin", "http://verify.example.org"),
	} {
		if code, got := do("POST", path, "verify.example.org", h); code != 403 || got == "handler" {
			t.Errorf("%s: %d %q, want 403 and nothing written", name, code, got)
		}
	}
	// Every other route meets the host check first, with the claim host or without.
	if code, got := do("POST", "/api/v1/auth/login", "verify.example.org", ok); !strings.HasPrefix(got, "hostcheck,") {
		t.Errorf("another route on the claim host: %d %q", code, got)
	}
}

// With no claim host configured the claim route answers the one 404 on every host, and reaches neither the host check nor the handler:
// served on the panel host it would have none of the transport and cross-site checks (A-r1-2).
func TestClaimGateWithNoClaimHostRefusesTheRoute(t *testing.T) {
	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })
	pass := func(h http.Handler) http.Handler { return h }
	gate := httpx.ClaimGate("/api/v1", nil, true, pass, pass)(next)
	for _, host := range []string{"panel.example.org", "verify.example.org"} {
		r := httptest.NewRequest("POST", "https://"+host+"/api/v1"+httpx.ClaimPath, strings.NewReader("{}"))
		r.Host = host
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Ctrlz-Proto", "HTTP/3.0")
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		if w.Code != 404 || reached {
			t.Errorf("%s: %d, handler reached %v, want the 404", host, w.Code, reached)
		}
	}
	// Another route is untouched.
	r := httptest.NewRequest("POST", "https://panel.example.org/api/v1/auth/login", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, r)
	if !reached {
		t.Error("another route did not reach the normal chain")
	}
}

// The path is compared whole and escaped: a request whose decoded path ends in the claim path, with an encoded slash in a parameter, is
// another operation and takes the normal chain (A-r1-14).
func TestClaimGateMatchesTheEscapedPath(t *testing.T) {
	hit := ""
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit += "handler" })
	host := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit += "hostcheck,"; h.ServeHTTP(w, r) })
	}
	pass := func(h http.Handler) http.Handler { return h }
	gate := httpx.ClaimGate("/api/v1", httpx.StaticHost("verify.example.org"), true, host, pass)(next)
	for _, p := range []string{"/api/v1/things/public%2Fclaim-link", "/api/v1/public/claim-link/", "/x/api/v1/public/claim-link"} {
		hit = ""
		r := httptest.NewRequest("POST", "https://panel.example.org"+p, strings.NewReader("{}"))
		r.Host = "panel.example.org"
		gate.ServeHTTP(httptest.NewRecorder(), r)
		if !strings.HasPrefix(hit, "hostcheck,") {
			t.Errorf("%s took the claim branch: %q", p, hit)
		}
	}
}
