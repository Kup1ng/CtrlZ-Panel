package httpx

import (
	"net/http"
	"net/url"
	"strings"
)

// ClaimPath is the one operation of the claim host (docs/specs/p3-endpoints.md 7.5): POST /public/claim-link, below the base path.
const ClaimPath = "/public/claim-link"

// CodeForbidden is the 403 of the cross-site refusal of the claim route (7.5 step 1).
const CodeForbidden = "forbidden"

// ClaimGate wraps the host check and the CSRF layers (steps 6 and 7 of the pipeline). Every request but the claim route passes through
// them unchanged. The claim route has steps 0 and 1 of its own, which replace both for this one operation and no other (P3 7.5, round 5):
//
//  0. Host is the claim host and X-Ctrlz-Proto, which Caddy overwrites, says HTTP/1.1 or HTTP/2.0: otherwise the one 404, before anything
//     is read or charged. Over HTTP/3 a sender could spoof the source of a confirmed press under QUIC 0-RTT, and a press counts only
//     over a completed TCP handshake (P3 4.6 rule 1).
//  1. Content-Type is application/json (a page of another site cannot send it without a preflight, and api approves none),
//     Sec-Fetch-Site is absent or same-origin, and Origin is absent or the claim host's own: otherwise 403. A script such as curl on a
//     router sends neither header and passes.
//
// The claim host is never added to HostCheck, to the trusted origins of CrossOriginProtection or to the Origin allow-list of any other
// operation, so every other route still refuses it: the claim host and the panel host are same-site, and the panel's Lax session
// cookie goes with a request from a claim-host page.
func ClaimGate(basePath string, claimHost HostSource, httpsOnly bool, hostCheck, csrf func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		normal := hostCheck(csrf(next))
		claimPath := basePath + ClaimPath
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The escaped path is compared whole: chi routes on RawPath when there is one, so a decoded suffix match would let a request for
			// another operation (an encoded slash in a path parameter) take the claim branch and skip the host check and the CSRF layers.
			if r.URL.EscapedPath() != claimPath {
				normal.ServeHTTP(w, r)
				return
			}
			if claimHost == nil {
				// No claim host is configured: the service has no claim link, and the route must not be served on the panel host with
				// none of steps 0 and 1 (QUIC 0-RTT source spoofing is what they stop).
				Write(w, r, NotFound())
				return
			}
			h, err := claimHost(r.Context())
			if err != nil {
				writeFault(w, r, err)
				return
			}
			proto := r.Header.Get("X-Ctrlz-Proto")
			if r.Method != http.MethodPost || !sameHost(r.Host, h) || (proto != "HTTP/1.1" && proto != "HTTP/2.0") {
				Write(w, r, NotFound())
				return
			}
			if !isPlainJSON(r.Header.Get("Content-Type")) {
				Write(w, r, New(http.StatusForbidden, CodeForbidden))
				return
			}
			if v := r.Header.Get("Sec-Fetch-Site"); v != "" && v != "same-origin" {
				Write(w, r, New(http.StatusForbidden, CodeForbidden))
				return
			}
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || !sameHost(u.Host, h) || (httpsOnly && u.Scheme != "https") {
					Write(w, r, New(http.StatusForbidden, CodeForbidden))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// isPlainJSON says whether a Content-Type is application/json exactly, with parameters allowed. It is not isJSONType, which also takes
// the +json suffixes: a form post of another site cannot send either without a preflight, but the claim route asks for the one type its
// own page and a router's curl line send, so nothing else is read.
func isPlainJSON(ct string) bool {
	mt, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(mt), "application/json")
}
