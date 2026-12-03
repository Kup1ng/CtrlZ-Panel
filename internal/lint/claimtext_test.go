package lint_test

import (
	"regexp"
	"strings"
	"testing"
)

// The command text of the claim host (spec p3 7.5 The page): a GET of /c/<value> whose Accept header lacks text/html, which is what curl and wget
// send, gets the lines to run on a machine without a browser. The branch is a static answer, so it must never proxy, serve a file or repeat any
// part of the request but the value the path matcher took; and it must never overlap the page's branch, or a browser would be handed the text.

var (
	// The branch that answers a client without a browser's Accept header, and the matcher blocks that choose between it and the page.
	claimTextRe        = regexp.MustCompile(`(?s)\n\thandle @claim_text \{\n(.*?)\n\t\}\n`)
	claimTextMatcherRe = regexp.MustCompile(`(?s)\n\t@claim_text \{\n(.*?)\n\t\}\n`)
	claimPageMatcherRe = regexp.MustCompile(`(?s)\n\t@claim_page \{\n(.*?)\n\t\}\n`)
)

// The Caddyfile writes the braces and quotes of the JSON with a backslash, because the body is read for placeholders when it is sent. The value and
// the claim host are the only two placeholders in it.
var (
	bs           = string(rune(92))
	claimValuePh = "{http.regexp.claim_val.1}"
	claimHostEnv = "{$CTRLZ_CLAIM_HOST:verify.localhost}"
	claimJSON    = bs + "{" + bs + `"link` + bs + `":` + bs + `"` + claimValuePh + bs + `",` + bs + `"confirm` + bs + `":true}`
	// The unconfirmed press: it writes nothing and answers the account code, so it comes first (spec p3 7.5 Two presses).
	claimJSONAsk = bs + "{" + bs + `"link` + bs + `":` + bs + `"` + claimValuePh + bs + `"}`
	claimCurlAsk = "curl -4 -sS -H 'Content-Type: application/json' -d '" + claimJSONAsk + "' https://" + claimHostEnv + "/api/v1/public/claim-link"
	claimWgetAsk = "wget -O- --header='Content-Type: application/json' --post-data='" + claimJSONAsk + "' https://" + claimHostEnv + "/api/v1/public/claim-link"
	// BusyBox wget checks no TLS certificate, so the text names GNU wget only (CL-r3-1): the link value and the account code travel over this connection.
	claimWgetNote = "use GNU wget (BusyBox wget does not check the certificate, so install curl or GNU wget there):"
	claimWarnEn   = "Your account code is at the top of your panel. If this is not your code, stop here."
	claimWarnFa   = "کد حساب شما بالای پنل شماست. اگر این کد مال شما نیست، همینجا متوقف شوید."
	claimCurl     = "curl -4 -sS -H 'Content-Type: application/json' -d '" + claimJSON + "' https://" + claimHostEnv + "/api/v1/public/claim-link"
	claimWget     = "wget -O- --header='Content-Type: application/json' --post-data='" + claimJSON + "' https://" + claimHostEnv + "/api/v1/public/claim-link"
)

// claimTextProblems checks the branch of the claim host that answers a GET without text/html in Accept.
func claimTextProblems(block string) []string {
	var out []string
	m, p := claimTextMatcherRe.FindStringSubmatch(block), claimPageMatcherRe.FindStringSubmatch(block)
	h := claimTextRe.FindStringSubmatch(block)
	if m == nil || p == nil || h == nil {
		return []string{"the claim host lacks @claim_page, @claim_text or handle @claim_text"}
	}
	// The two matchers split on the Accept header and never overlap, so a browser never gets the text and a command-line client never the page.
	if !strings.Contains(m[1], "not header Accept *text/html*") || strings.Contains(p[1], "not header") || !strings.Contains(p[1], "header Accept *text/html*") {
		out = append(out, "the page and the text must be split by the Accept header: text/html for the page, its absence for the text")
	}
	for _, want := range []string{"method GET HEAD", "path_regexp claim_val ^/c/([A-Za-z2-7]+)$", "[A-Za-z2-7]{26}"} {
		if !strings.Contains(m[1], want) {
			out = append(out, "the matcher of the command text does not say: "+want)
		}
	}
	body := h[1]
	for _, want := range []string{
		`Content-Type "text/plain; charset=utf-8"`, `Cache-Control "no-store"`, `X-Robots-Tag "noindex"`, `Referrer-Policy "no-referrer"`, `" 200`,
		claimCurl, claimWget, claimCurlAsk, claimWgetAsk, claimWarnEn, claimWarnFa, claimWgetNote,
	} {
		if !strings.Contains(body, want) {
			out = append(out, "the command text does not say: "+want)
		}
	}
	// The confirmed line is the tenant's last step. A one-step confirm on our own domain would let a tenant send someone else its link as "run what
	// it prints" and link the reader's server with the account code never shown, so the unconfirmed press and the warning must come before it.
	ask, warnEn, warnFa, confirm := strings.Index(body, claimCurlAsk), strings.Index(body, claimWarnEn), strings.Index(body, claimWarnFa), strings.Index(body, claimCurl)
	if !(0 <= ask && ask < warnEn && warnEn < warnFa && warnFa < confirm) {
		out = append(out, "the command text must give the unconfirmed press and the account code warning (English, then Persian) before the confirmed line")
	}
	// Both wget lines follow the note, and the text never offers BusyBox wget as a way to press (it would send the link value over an unchecked connection).
	if strings.Count(body, claimWgetNote) != 2 || strings.Contains(body, "GNU or BusyBox") {
		out = append(out, "each wget line must follow the note that names GNU wget only, and BusyBox wget must not be offered")
	}
	// It is a static answer: nothing is proxied or served from disk, so a GET writes nothing and reads nothing from the api.
	for _, bad := range []string{"reverse_proxy", "file_server", "rewrite", "wget -4", "curl -fsS"} {
		if strings.Contains(body, bad) {
			out = append(out, "the command text holds "+bad)
		}
	}
	// The host comes from the variable of the site address and the value from the matcher. Any other placeholder (the request's Host, path, query or
	// a header) would repeat something the sender chose, and a bare brace is a placeholder unless it is written with a backslash.
	i := strings.Index(body, "respond \"")
	if i < 0 {
		return append(out, "the command text branch has no respond")
	}
	text := body[i:]
	rest := strings.NewReplacer(claimValuePh, "", claimHostEnv, "", bs+"{", "").Replace(text)
	if strings.Contains(rest, "{") {
		out = append(out, "the command text reads a placeholder other than the value and the claim host")
	}
	if strings.Count(text, claimValuePh) != 4 || strings.Count(text, claimHostEnv) != 4 {
		out = append(out, "the command text must name the value once and the host once in each of its four lines")
	}
	return out
}

type claimTextCase struct{ page, cf, want string }

// claimTextCases are the edits TestClaimPageLintCanFail applies to the Caddyfile: each must be caught by the problem named.
func claimTextCases(page, cf string) map[string]claimTextCase {
	return map[string]claimTextCase{
		"the text branch proxies":     {page, strings.Replace(cf, `respond "This request wrote nothing.`, "reverse_proxy api:8080\n\t\trespond \"This request wrote nothing.", 1), "reverse_proxy"},
		"the host read from request":  {page, strings.Replace(cf, claimHostEnv+"/api", "{http.request.host}/api", 1), "placeholder"},
		"the value read from query":   {page, strings.Replace(cf, claimValuePh, "{http.request.uri.query}", 1), "placeholder"},
		"curl with -f again":          {page, strings.Replace(cf, "curl -4 -sS", "curl -4 -fsS", 1), "curl -4 -sS"},
		"wget forced to IPv4":         {page, strings.Replace(cf, "wget -O-", "wget -4 -O-", 1), "wget"},
		"the text without no-store":   {page, strings.Replace(cf, `Cache-Control "no-store"`, `Cache-Control "max-age=60"`, 1), "no-store"},
		"the text for a browser too":  {page, strings.Replace(cf, "\t\tnot header Accept *text/html*\n", "", 1), "Accept header"},
		"the page for every client":   {page, strings.Replace(cf, "\t\theader Accept *text/html*\n\t}\n\t@claim_text", "\t}\n\t@claim_text", 1), "Accept header"},
		"the branch lost altogether":  {page, strings.Replace(cf, "handle @claim_text {", "handle @claim_gone {", 1), "lacks"},
		"the warning dropped":         {page, strings.Replace(cf, claimWarnEn, "Be careful.", 1), "account code warning"},
		"the persian warning dropped": {page, strings.Replace(cf, claimWarnFa, "", 1), "account code warning"},
		"no unconfirmed press":        {page, strings.Replace(cf, claimJSONAsk+"' https://"+claimHostEnv, claimJSON+"' https://"+claimHostEnv, 2), "does not say"},
		"the warning after the press": {page, moveWarningAfterPress(cf), "account code warning"},
		"the text in plain brace use": {page, strings.Replace(cf, bs+"{"+bs+`"link`, `{`+bs+`"link`, 1), "placeholder"},
		"BusyBox wget offered again":  {page, strings.Replace(cf, "use GNU wget (BusyBox wget does not check the certificate, so install curl or GNU wget there)", "GNU or BusyBox wget", 1), "GNU wget only"},
	}
}

func TestClaimTextBranchLintCanFail(t *testing.T) {
	page, cf := claimPage(t), readDeploy(t, "caddy", "Caddyfile")
	for name, c := range claimTextCases(page, cf) {
		if c.cf == cf {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if p := strings.Join(claimPageProblems(c.page, c.cf), "\n"); !strings.Contains(p, c.want) {
			t.Errorf("%s: not caught (%q)", name, p)
		}
	}
}

// moveWarningAfterPress takes both warning lines out of their place between the two steps and appends them after the last line, so the confirmed
// line comes before them.
func moveWarningAfterPress(cf string) string {
	both := claimWarnEn + "\n" + claimWarnFa + "\n"
	out := strings.Replace(cf, both, "", 1)
	end := "/api/v1/public/claim-link\n\" 200"
	return strings.Replace(out, end, "/api/v1/public/claim-link\n"+both+"\" 200", 1)
}
