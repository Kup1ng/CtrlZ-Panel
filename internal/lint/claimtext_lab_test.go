package lint_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The claim host in the real Caddy (needs Docker, like the other caddyLab tests): a GET of /c/<value> from a client that does not ask for HTML gets
// the command text, a browser gets the page, and neither writes anything. The lines are compared whole, so a placeholder or an escape that Caddy
// reads differently from what the static lint assumes shows here.
func TestClaimHostAnswersAClientWithoutABrowser(t *testing.T) {
	l := newCaddyLab(t)
	l.start()
	l.ready()

	const value = "abcdefabcdefabcdefabcdefab" // 26 characters of [a-z2-7]
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "verify.localhost"}, // Caddy's own private CA
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+l.port)
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	do := func(method, path, accept string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, "https://verify.localhost"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	// The certificate of the claim host is made when Caddy loads its config, which can be a moment after the panel host answers.
	testwait.UntilEvery(t, 40*time.Second, 500*time.Millisecond, "the claim host to answer", func() bool {
		req, _ := http.NewRequest("GET", "https://verify.localhost/nothing", nil)
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return true
	})

	curl := "curl -4 -sS -H 'Content-Type: application/json' -d '{\"link\":\"" + value + "\",\"confirm\":true}' https://verify.localhost/api/v1/public/claim-link"
	wget := "wget -O- --header='Content-Type: application/json' --post-data='{\"link\":\"" + value + "\",\"confirm\":true}' https://verify.localhost/api/v1/public/claim-link"

	askCurl := "curl -4 -sS -H 'Content-Type: application/json' -d '{\"link\":\"" + value + "\"}' https://verify.localhost/api/v1/public/claim-link"
	askWget := "wget -O- --header='Content-Type: application/json' --post-data='{\"link\":\"" + value + "\"}' https://verify.localhost/api/v1/public/claim-link"
	const warnEn = "Your account code is at the top of your panel. If this is not your code, stop here."

	for _, accept := range []string{"*/*", "", "text/plain", "application/json"} {
		resp, body := do("GET", "/c/"+value+"?CANARYQUERYVALUE=1", accept)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("Accept %q: %d %q, want 200 text/plain", accept, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		for k, want := range map[string]string{"Cache-Control": "no-store", "X-Robots-Tag": "noindex", "Referrer-Policy": "no-referrer"} {
			if got := resp.Header.Get(k); got != want {
				t.Errorf("Accept %q: %s is %q, want %q", accept, k, got, want)
			}
		}
		for _, want := range []string{askCurl, askWget, curl, wget} {
			if !strings.Contains(body, want+"\n") {
				t.Errorf("Accept %q: the text lacks the line %q:\n%s", accept, want, body)
			}
		}
		if strings.Count(body, "BusyBox wget does not check the certificate") != 2 || strings.Contains(body, "GNU or BusyBox") {
			t.Errorf("Accept %q: the text must name GNU wget only and say BusyBox wget checks no certificate:\n%s", accept, body)
		}
		// The unconfirmed press and the warning come before the confirmed line, so a lured reader sees the account code first.
		if a, w, c := strings.Index(body, askCurl), strings.Index(body, warnEn), strings.Index(body, curl); !(0 <= a && a < w && w < c) {
			t.Errorf("Accept %q: the unconfirmed press, the warning and the confirmed line are out of order:\n%s", accept, body)
		}
		if strings.Contains(body, "CANARYQUERYVALUE") || strings.Contains(body, "\\") {
			t.Errorf("Accept %q: the text repeats the query or holds an escape:\n%s", accept, body)
		}
	}

	// A browser sends text/html on every navigation and gets the page, never the text.
	resp, body := do("GET", "/c/"+value, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") || !strings.Contains(body, "<script>") || strings.Contains(body, "wrote nothing") {
		t.Errorf("a browser got %d %q, want the page", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("the page lost its Content-Security-Policy")
	}

	// HEAD answers the headers of the text and no body; every other shape of the path or method is the 404 it was.
	if resp, body := do("HEAD", "/c/"+value, "*/*"); resp.StatusCode != 200 || body != "" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Errorf("HEAD got %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	for _, c := range []struct{ method, path string }{
		{"POST", "/c/" + value}, {"GET", "/c/" + value[:25]}, {"GET", "/c/" + value + "a"}, {"GET", "/c/abcdefabcdefabcdefabcdefa1"}, {"GET", "/c/" + value + "/"},
		{"GET", "/"}, {"GET", "/api/v1/public/claim-link"},
	} {
		if resp, body := do(c.method, c.path, "*/*"); resp.StatusCode != 404 || strings.Contains(body, "curl") {
			t.Errorf("%s %s got %d, want the 404", c.method, c.path, resp.StatusCode)
		}
	}
}
