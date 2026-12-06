package lint_test

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The claim link page and the site that serves it (D82, spec p3 7.5 The page, Host, Transport). Three facts are held here because a change to one of
// them alone breaks the link silently: the page's Content-Security-Policy admits its script and style by hash, so editing the page without the
// Caddyfile leaves a page the browser refuses to run; the panel's Caddy has no HTTP/3 listener, because only the source of a completed TCP handshake
// proves the address a press claims; and the claim host serves nothing but the three things of the spec (the page, the command text for a machine without a browser, and the press).

var (
	claimScriptRe = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	claimStyleRe  = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	claimSiteRe   = regexp.MustCompile(`(?s)\n\{\$CTRLZ_CLAIM_HOST:[a-z.]+\} \{\n(.*?)\n\}\n`)
)

func claimHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func claimPage(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "caddy", "claim", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// claimPageProblems checks the page file and the Caddyfile together.
func claimPageProblems(page, cf string) []string {
	var out []string
	site := claimSiteRe.FindStringSubmatch(cf)
	if site == nil {
		return []string{"the Caddyfile has no claim host site block"}
	}
	block := site[1]

	script := claimScriptRe.FindAllStringSubmatch(page, -1)
	style := claimStyleRe.FindAllStringSubmatch(page, -1)
	if len(script) != 1 || len(style) != 1 {
		return append(out, "the page must have exactly one inline script and one inline style")
	}
	csp := regexp.MustCompile(`Content-Security-Policy "([^"]*)"`).FindStringSubmatch(block)
	if csp == nil {
		return append(out, "the claim page has no Content-Security-Policy line")
	}
	policy := csp[1]
	for _, want := range []string{
		"default-src 'none'", "script-src " + claimHash(script[0][1]), "style-src " + claimHash(style[0][1]),
		"connect-src 'self'", "form-action 'none'", "base-uri 'none'", "frame-ancestors 'none'",
	} {
		if !strings.Contains(policy, want) {
			out = append(out, "the CSP of the claim page does not hold "+want)
		}
	}
	if strings.Contains(policy, "unsafe") {
		out = append(out, "the CSP of the claim page allows something unsafe")
	}

	// The page loads nothing and links to nothing (rule 9), carries no inline handler or style attribute (the CSP would refuse them), and sends no
	// request on load: its one request is made from the two buttons.
	for _, bad := range []string{"http://", "https://", "src=", "href=", "@import", "url(", " onclick=", " onload=", " style=", "<link", "<iframe", "<img"} {
		if strings.Contains(page, bad) {
			out = append(out, "the claim page holds "+bad)
		}
	}
	if !strings.Contains(page, `/api/v1/public/claim-link`) || strings.Count(page, "fetch(") != 1 {
		out = append(out, "the page must make its requests through one fetch to the claim route")
	}

	for _, want := range []string{
		`Cache-Control "no-store"`, `X-Robots-Tag "noindex"`, `Referrer-Policy "no-referrer"`,
		`header_up X-Ctrlz-Proto {http.request.proto}`, `method GET HEAD`, `method POST`, `path /api/v1/public/claim-link`, `respond "" 404`,
	} {
		if !strings.Contains(block, want) {
			out = append(out, "the claim host does not say: "+want)
		}
	}
	out = append(out, claimTextProblems(block)...)
	// Nothing of the frontend is reachable on it.
	for _, bad := range []string{"web-panel", "web-admin", "admin:8081", "_next"} {
		if strings.Contains(block, bad) {
			out = append(out, "the claim host reaches "+bad)
		}
	}
	// No HTTP/3 and no other protocol (7.5 Transport).
	if !regexp.MustCompile(`(?m)^\t\tprotocols h1 h2$`).MatchString(cf) {
		out = append(out, "the global servers block does not say `protocols h1 h2`")
	}
	if strings.Contains(cf, "h3") {
		out = append(out, "the Caddyfile mentions h3")
	}
	// The panel's host answers 404 to the route, before its /api/* handle.
	panel := cf[strings.Index(cf, "{$CTRLZ_PANEL_HOST:panel.localhost} {"):]
	i, j := strings.Index(panel, "@claim_route path /api/v1/public/claim-link"), strings.Index(panel, "handle /api/* {")
	if i < 0 || j < 0 || i > j {
		out = append(out, "the panel host does not refuse the claim route before its /api/* handle")
	}
	return out
}

func TestClaimPageAndItsSiteAgree(t *testing.T) {
	if p := claimPageProblems(claimPage(t), readDeploy(t, "caddy", "Caddyfile")); len(p) != 0 {
		t.Fatalf("%s", strings.Join(p, "\n"))
	}
}

func TestClaimPageLintCanFail(t *testing.T) {
	page, cf := claimPage(t), readDeploy(t, "caddy", "Caddyfile")
	for name, c := range map[string]struct{ page, cf, want string }{
		"a script edited without its hash": {strings.Replace(page, `"use strict";`, `"use strict"; `, 1), cf, "script-src"},
		"a style edited without its hash":  {strings.Replace(page, "box-sizing: border-box;", "box-sizing: content-box;", 1), cf, "style-src"},
		"an external address":              {strings.Replace(page, "<title>", "<!-- https://cdn.example/x.js --><title>", 1), cf, "https://"},
		"a stylesheet link":                {strings.Replace(page, "<title>", `<link rel="stylesheet"><title>`, 1), cf, "<link"},
		"http3 back":                       {page, strings.Replace(cf, "protocols h1 h2", "protocols h1 h2 h3", 1), "global servers block"},
		"no protocols line":                {page, strings.Replace(cf, "\t\tprotocols h1 h2\n", "", 1), "global servers block"},
		"the proto header not overwritten": {page, strings.Replace(cf, "header_up X-Ctrlz-Proto {http.request.proto}", "", 1), "X-Ctrlz-Proto"},
		"the frontend on the claim host":   {page, strings.Replace(cf, "\thandle {\n\t\trespond \"\" 404\n\t}\n\thandle_errors {\n\t\timport hardening \"camera=(), microphone=(), geolocation=(), publickey-credentials-get=(), publickey-credentials-create=(), clipboard-write=()\"", "\thandle {\n\t\treverse_proxy web-panel:3000\n\t}\n\thandle_errors {\n\t\timport hardening \"camera=(), microphone=(), geolocation=(), publickey-credentials-get=(), publickey-credentials-create=(), clipboard-write=()\"", 1), "web-panel"},
		"the route open on the panel host": {page, strings.Replace(cf, "@claim_route path /api/v1/public/claim-link /api/v1/public/claim-link/*", "@claim_route path /nothing", 1), "panel host"},
	} {
		if c.page == page && c.cf == cf {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if p := strings.Join(claimPageProblems(c.page, c.cf), "\n"); !strings.Contains(p, c.want) {
			t.Errorf("%s: not caught (%q)", name, p)
		}
	}
}
