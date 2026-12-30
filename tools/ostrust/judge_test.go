package main

import (
	"slices"
	"strings"
	"testing"
)

// full is a linux run where every client did what it must.
func full() []result {
	out := []result{{stepClient, "", "install", stepOK, ""}, {stepClient, "", "remove", stepOK, ""}}
	for _, client := range []string{"curl", "openssl", "chrome"} {
		for _, c := range cases() {
			if c.phase == phaseNote {
				continue
			}
			detail := "d"
			switch {
			case c.id == caseExpired:
				detail = "verify error:num=10:certificate has expired"
			case strings.HasPrefix(c.id, excludedPrefix):
				detail = "verify error:num=48:excluded subtree violation"
			}
			out = append(out, result{client, client + " 1.0", c.id, string(c.want), detail})
		}
	}
	return out
}

func said(rs []result, client, id, detail string) []result {
	for i := range rs {
		if rs[i].client == client && rs[i].id == id {
			rs[i].detail = detail
		}
	}
	return rs
}

func set(rs []result, client, id string, o outcome) []result {
	for i := range rs {
		if rs[i].client == client && rs[i].id == id {
			rs[i].outcome = string(o)
		}
	}
	return rs
}

func without(rs []result, client, id string) []result {
	return slices.DeleteFunc(rs, func(r result) bool { return r.client == client && (id == "" || r.id == id) })
}

// Mutations: an excluded name that opens not called a security finding; a refusal counted with no honest page before it, or
// none after it; an untrusted root counted as the refusal of an excluded name or of an expired leaf; no-page or unreached
// taken for a refusal; a case, a limit case among them, or a system client that never ran not missed; a failed step
// ignored; the note run judged; a form no constraint covers let through for a browser or for a client not known to take
// it, or left unnamed where a known one opens it.
func TestTheVerdict(t *testing.T) {
	for _, tc := range []struct {
		name    string
		results []result
		ok      bool
		says    []string
		silent  []string
	}{
		{"all as they must be", full(), true, []string{"PASS linux curl (curl 1.0) excluded-panel panel.ostrust.test", "0 FAIL, 0 SKIP"}, []string{"FINDING"}},
		{"an excluded name opens", set(full(), "chrome", "excluded-verify", opened), false,
			[]string{"SECURITY FINDING: LINUX CHROME (CHROME 1.0) ACCEPTED A LEAF FOR THE EXCLUDED NAME VERIFY.OSTRUST.TEST"}, nil},
		{"an expired leaf opens", set(full(), "openssl", caseExpired, opened), false, []string{"SECURITY FINDING: LINUX OPENSSL (OPENSSL 1.0) ACCEPTED A LEAF PAST ITS END"}, nil},
		{"a client refuses the honest chain", set(full(), "chrome", caseAfter, refused), false,
			[]string{"FINDING: linux chrome (chrome 1.0) did not open", "excluded-panel panel.ostrust.test: not judged", "after-removal blocked-site.test: not judged", "PASS linux curl (curl 1.0) excluded-panel"},
			[]string{"SECURITY"}},
		{"the honest page is gone after the excluded names", set(full(), "chrome", caseAfterAgain, refused), false,
			[]string{"did not open the honest page both before and after", "FAIL linux chrome (chrome 1.0) after-install-again"}, []string{"SECURITY"}},
		{"an excluded name refused by openssl for an unknown root", said(full(), "openssl", "excluded-panel", "verify error:num=20:unable to get local issuer certificate"), false,
			[]string{"FAIL linux openssl (openssl 1.0) excluded-panel panel.ostrust.test: refused, and the client's reason is not \"excluded subtree violation\""}, nil},
		{"an expired leaf refused by curl for an unknown root", said(full(), "curl", caseExpired, "curl: (60) SSL certificate problem: unable to get local issuer certificate"), false,
			[]string{"the client's reason is not \"certificate has expired\""}, nil},
		{"an excluded address refused by chrome for an unknown root", said(full(), "chrome", "excluded-ip", "handshake failed; net_error -202"), false,
			[]string{"FAIL linux chrome (chrome 1.0) excluded-ip 127.0.0.1: refused, and the client did not know the root"}, nil},
		// Before the install and after the removal the root is meant to be unknown, so those words count there.
		{"an unknown root where the root is not installed", said(said(full(), "openssl", "before-install", "unable to get local issuer certificate"), "chrome", "after-removal", "net_error -202"), true,
			[]string{"0 FAIL"}, nil},
		{"a forged wildcard opens", set(full(), "curl", "excluded-wildcard-panel", opened), false,
			[]string{"SECURITY FINDING: LINUX CURL (CURL 1.0) ACCEPTED A LEAF FOR THE EXCLUDED NAME PANEL.OSTRUST.TEST (excluded-wildcard-panel)"}, nil},
		{"a form no constraint covers opens where it was seen to", set(set(full(), "openssl", limitCNWildcard, opened), "curl", limitTrailingDot, opened), true,
			[]string{"NOTE linux openssl (openssl 1.0) limit-cn-wildcard", "KNOWN LIMIT: linux openssl (openssl 1.0) limit-cn-wildcard", "KNOWN LIMIT: linux curl (curl 1.0) limit-trailing-dot"},
			[]string{"FAIL linux", "SECURITY"}},
		{"a browser opens a form no constraint covers", set(full(), "chrome", limitTrailingDot, opened), false,
			[]string{"FAIL linux chrome (chrome 1.0) limit-trailing-dot panel.ostrust.test: opened, and it must be refused",
				"SECURITY FINDING: LINUX CHROME (CHROME 1.0) ACCEPTED A FORGED LEAF FOR PANEL.OSTRUST.TEST (limit-trailing-dot)"}, []string{"KNOWN LIMIT"}},
		{"openssl opens a form it was not seen to take", set(full(), "openssl", limitTrailingDot, opened), false,
			[]string{"SECURITY FINDING: LINUX OPENSSL (OPENSSL 1.0) ACCEPTED A FORGED LEAF FOR PANEL.OSTRUST.TEST (limit-trailing-dot)"}, []string{"KNOWN LIMIT"}},
		{"a form no constraint covers is refused", full(), true, []string{"PASS linux curl (curl 1.0) limit-cn-ip 127.0.0.1: refused"}, []string{"KNOWN LIMIT"}},
		{"a limit case was not run", without(full(), "chrome", limitCNIP), false, []string{"FAIL linux chrome (chrome 1.0) limit-cn-ip 127.0.0.1: not run"}, nil},
		{"a limit case that hangs", set(full(), "chrome", limitCNWildcard, noPage), false, []string{"limit-cn-wildcard panel.ostrust.test: no-page, which is no certificate error"}, nil},
		{"a limit case refused for an unknown root by chrome", said(full(), "chrome", limitCNTrailingDot, "handshake failed; net_error -202"), false,
			[]string{"limit-cn-trailing-dot panel.ostrust.test: refused, and the client did not know the root"}, nil},
		// Linux's curl holds the plain common name (OpenSSL does), so there it is a finding like any other.
		{"a leaf with the host as its common name opens", set(full(), "curl", limitCNPanel, opened), false,
			[]string{"SECURITY FINDING: LINUX CURL (CURL 1.0) ACCEPTED A FORGED LEAF FOR PANEL.OSTRUST.TEST (limit-cn-panel)"}, []string{"KNOWN LIMIT"}},
		{"still open after the removal", set(full(), "curl", "after-removal", opened), false, []string{"after-removal: the page opens where the root is not installed"}, []string{"SECURITY"}},
		{"a hang is no refusal", set(full(), "curl", "excluded-zone", noPage), false, []string{"which is no certificate error"}, nil},
		{"nobody arrived", set(full(), "curl", "before-install", unreached), false, []string{"which is no certificate error"}, nil},
		{"a case was not run", without(full(), "openssl", "excluded-admin"), false, []string{"FAIL linux openssl (openssl 1.0) excluded-admin admin.ostrust.test: not run"}, nil},
		{"a system client never ran", without(full(), "openssl", ""), false, []string{"FAIL linux openssl before-install"}, nil},
		{"a system client is missing", append(without(full(), "curl", ""), result{"curl", "", allCases, skipped, "gone"}), false,
			[]string{"FAIL linux curl: a client of the system itself is missing: gone"}, nil},
		{"a browser is missing", append(without(full(), "chrome", ""), result{"firefox", "", allCases, skipped, "not there"}), true, []string{"SKIP linux firefox: not there", "1 SKIP"}, nil},
		{"the removal was not done", without(full(), stepClient, "remove"), false, []string{"FAIL linux step remove: not run"}, nil},
		{"a step of a browser failed", append(full(), result{stepClient, "", "install-chrome-nss", "failed", "bad database"}), false,
			[]string{"FAIL linux step install-chrome-nss: failed bad database"}, nil},
		{"a note", append(full(), result{"curl", "curl 1.0", caseRevocation, string(refused), "CRYPT_E_NO_REVOCATION_CHECK"}), true,
			[]string{"NOTE linux curl (curl 1.0) curl-default-revocation"}, []string{"FAIL linux"}},
	} {
		lines, ok := judge("linux", tc.results)
		all := strings.Join(lines, "\n")
		if ok != tc.ok {
			t.Errorf("%s: ok %v:\n%s", tc.name, ok, all)
		}
		for _, s := range tc.says {
			if !strings.Contains(all, s) {
				t.Errorf("%s: no line with %q:\n%s", tc.name, s, all)
			}
		}
		for _, s := range tc.silent {
			if strings.Contains(all, s) {
				t.Errorf("%s: a line with %q:\n%s", tc.name, s, all)
			}
		}
	}
}

// A form no constraint covers is let through only for the clients of a system that were seen to take it. Mutations: the
// system ignored (curl.exe then passes what only Linux's curl was seen to do), a browser, nscurl or safari added, a
// client let through for a form it was seen to refuse.
func TestOnlyAClientSeenToTakeAFormMayOpenIt(t *testing.T) {
	want := []string{
		"linux curl limit-cn-ip", "linux curl limit-cn-trailing-dot", "linux curl limit-cn-wildcard", "linux curl limit-trailing-dot",
		"linux openssl limit-cn-wildcard",
		"linux wget limit-cn-ip", "linux wget limit-cn-wildcard",
		"macos curl limit-cn-ip", "macos curl limit-cn-panel", "macos curl limit-cn-trailing-dot", "macos curl limit-cn-wildcard",
		"macos curl limit-trailing-dot",
		"windows curl.exe limit-cn-ip", "windows invoke-webrequest limit-cn-ip",
	}
	var got []string
	for _, system := range []string{"linux", "macos", "windows"} {
		for _, client := range []string{"curl", "openssl", "wget", "nscurl", "safari", "chrome", "edge", "firefox", "curl.exe", "invoke-webrequest"} {
			for _, c := range cases() {
				if knownOpen(system, client, c.id) {
					if c.phase != phaseLimit {
						t.Errorf("%s %s may open %s, which the constraints cover", system, client, c.id)
					}
					got = append(got, system+" "+client+" "+c.id)
				}
			}
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("may open: %q, want %q", got, want)
	}
}

// The words of the clients as they report a certificate, and the ones that are something else. Mutations: curl's exit 7
// (nobody listening) or a timeout of the handshake taken for a refusal; one of the client's patterns gone.
func TestOnlyACertificateErrorIsARefusal(t *testing.T) {
	hello := event{"hello", "h", ""}
	alert := event{"tlserr", "h", "remote error: tls: bad certificate"}
	for _, tc := range []struct {
		name, client string
		events       []event
		exit         int
		output       string
		want         outcome
	}{
		{"curl, its own word only", "curl", []event{hello}, 60, "curl: (60) SSL certificate problem: unable to get local issuer certificate", refused},
		{"schannel", "curl.exe", []event{hello}, 35, "curl: (35) schannel: next InitializeSecurityContext failed: SEC_E_UNTRUSTED_ROOT", refused},
		{"openssl", "openssl", []event{hello}, 1, "verify error:num=47:permitted subtree violation", refused},
		{"nscurl", "nscurl", []event{hello}, 1, "Load failed with error: Error Domain=NSURLErrorDomain Code=-1202 \"...\"", refused},
		{"chrome", "chrome", []event{hello}, -1, "[1:2:ERROR:ssl_client_socket_impl.cc(878)] handshake failed; returned -1, SSL error code 1, net_error -202", refused},
		{"chrome, another net error", "chrome", []event{hello}, -1, "handshake failed; net_error -101", noPage},
		{"windows PowerShell", "invoke-webrequest", []event{hello}, 1, "The underlying connection was closed: Could not establish trust relationship for the SSL/TLS secure channel.", refused},
		{"an alert", "firefox", []event{hello, alert}, -1, "", refused},
		{"closed on us", "safari", []event{hello, {"tlserr", "h", "EOF"}}, -1, "", refused},
		{"a protocol error", "firefox", []event{hello, {"tlserr", "h", "remote error: tls: protocol version not supported"}}, -1, "", noPage},
		{"a timeout", "firefox", []event{hello, {"tlserr", "h", "read tcp 127.0.0.1:1->127.0.0.1:2: i/o timeout"}}, -1, "", noPage},
		{"silence", "firefox", []event{hello}, -1, "", noPage},
		{"nobody listening", "curl", nil, 7, "curl: (7) Failed to connect", unreached},
		{"another name's alert", "curl", []event{{"hello", "x", ""}, {"tlserr", "x", "remote error: tls: bad certificate"}}, -1, "", unreached},
		{"the page", "curl", []event{hello, {"get", "h", ""}}, 0, "", opened},
	} {
		if got, detail := classify(tc.client, "h", tc.events, tc.exit, tc.output); got != tc.want {
			t.Errorf("%s: %s (%s), want %s", tc.name, got, detail, tc.want)
		}
	}
}
