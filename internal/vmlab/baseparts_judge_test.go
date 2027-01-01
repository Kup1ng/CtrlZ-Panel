package vmlab

import (
	"fmt"
	"html"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The judges of the parts of `base` beside the run of 11.6 (scripts/vmlab/basesteps.sh): `install --check` on the host that is
// about to be installed, the sign-in pages of the two real dashboards, the fingerprint line of first-login.mdx, the repeated
// install three ways, and the admins' host commands with the search for their passwords (T-362, T-363, T-565).

const (
	fileCheck         = "install/check.tsv"
	fileCheckReadyOut = "install/check-ready.out"
	fileCheckSSHOut   = "install/check-ssh2222.out"
	fileFingerprint   = "fingerprint.tsv"
	fileWays          = "install/ways.tsv"
	fileVerbs         = "verbs/results.tsv"
	fileHunt          = "verbs/hunt.tsv"
)

// The dashboards of a lab release of `base` and the hosts the client asks them on (scripts/vmlab/lib.sh; a script test holds
// the two to each other).
var dashboardHosts = []struct{ name, host string }{{"panel", "panel.lab.test"}, {"admin", "admin.lab.test"}}

// labDomain is the end of every name of the lab: a page may load from nowhere else.
const labDomain = ".lab.test"

// panelServiceCount is the number of long-running services of the panel (PANEL_SERVICES of steps.sh; a script test holds the
// two to each other). A repeated install that makes nothing again is shown against all of them, and not against the few a
// listing that half failed would give.
const panelServiceCount = 11

var baseParts = []requiredFile{
	{Path: fileCheck},
	{Path: fileCheckReadyOut, Written: "install/check-$c.out"},
	{Path: fileCheckSSHOut, Written: "install/check-$c.out"},
	{Path: fileFingerprint},
	{Path: "dashboards/panel.headers", Written: "dashboards/$name.${f#*:}"},
	{Path: "dashboards/panel.tsv", Written: "dashboards/$name.${f#*:}"},
	{Path: "dashboards/admin.headers", Written: "dashboards/$name.${f#*:}"},
	{Path: "dashboards/admin.tsv", Written: "dashboards/$name.${f#*:}"},
	{Path: fileWays},
	{Path: fileVerbs},
	{Path: fileHunt},
}

func judgeBaseParts(d *labDir, m meta) []string {
	var out []string
	add := func(p []string) { out = append(out, p...) }
	add(judgeRealWeb(m))
	add(judgeInstallCheck(d.rows(fileCheck), d.read(fileCheckReadyOut), d.read(fileCheckSSHOut)))
	add(judgeFingerprint(d.rows(fileFingerprint)))
	for _, h := range dashboardHosts {
		base := "dashboards/" + h.name
		add(judgeDashboard(h.name, h.host, d.readPrivate(base+".html"), d.readPrivate(base+".css"), d.read(base+".headers"), d.rows(base+".tsv")))
	}
	add(judgeFacts("repeat-ways", d.rows(fileWays), waysFacts))
	add(judgeFacts("admin-verbs", d.rows(fileVerbs), verbsFacts))
	add(judgeHunt(d.rows(fileHunt)))
	return out
}

// judgeRealWeb: the run of `base` is the one that carries the real dashboards (lab-inputs.sh VMLAB_WEB); with the placeholder
// every dashboard fact below would be about a page of the lab's own.
func judgeRealWeb(m meta) []string {
	var p problems
	if m["WEB"] != "real" {
		p.add("web", "the lab release carries %q web images, want the real ones (VMLAB_WEB=real)", m["WEB"])
	}
	return p
}

// envPrivate names the folder of what the judge reads and no artifact may hold: the dashboards' pages and stylesheets, which
// carry compiled HeroUI Pro code (step_dashboards writes them under $WORK/private). It is on the machine that ran the lab.
const envPrivate = "CTRLZ_VMLAB_PRIVATE"

// readPrivate reads a file of that folder. An unset folder or a missing file is a problem and never a skip: a dashboard that
// was not looked at is not one that passed. It is not part of d.reads, which holds the required files of the log directory.
func (d *labDir) readPrivate(rel string) string {
	dir := os.Getenv(envPrivate)
	if dir == "" {
		d.p.add("files", "%s is not set, so the private %s cannot be read", envPrivate, rel)
		return ""
	}
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		d.p.add("files", "the private %s cannot be read (the script did not write it)", rel)
		return ""
	}
	return string(b)
}

// clip bounds a string of a private file before it enters a message. The messages are printed in the public log of the job,
// and a url() of a compiled stylesheet may be any length.
func clip(s string) string {
	const most = 120
	if len(s) <= most {
		return s
	}
	return s[:most] + "..."
}

var reSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// judgeInstallCheck reads install/check.tsv (case, rc, the host's hash before, and after): on a host ready for the install
// `install --check` ends 0, and with sshd on port 2222 it ends 37 and names what it read; neither changes the host.
func judgeInstallCheck(rows [][]string, ready, ssh string) []string {
	var p problems
	want := map[string]string{"ready": "0", "ssh2222": "37"}
	got := map[string]bool{}
	for _, r := range rows {
		if len(r) != 4 || want[r[0]] == "" || got[r[0]] {
			p.add("install-check", "a row is not one of the two cases, or is given twice: %q", r)
			continue
		}
		got[r[0]] = true
		if r[1] != want[r[0]] {
			p.add("install-check", "%s ended %s, want %s", r[0], r[1], want[r[0]])
		}
		if !reSHA256.MatchString(r[2]) || !reSHA256.MatchString(r[3]) {
			p.add("install-check", "%s: the host was not hashed before and after", r[0])
		} else if r[2] != r[3] {
			p.add("install-check", "%s changed the host", r[0])
		}
	}
	for _, c := range sortedKeys(want) {
		if !got[c] {
			p.add("install-check", "the case %s was not run", c)
		}
	}
	if !strings.Contains(ready, "every check of step 1 passed") {
		p.add("install-check", "the ready host was not said to pass every check")
	}
	if !strings.Contains(ssh, "listens on TCP 2222") || !strings.Contains(ssh, "read from ssh.socket") {
		p.add("install-check", "the refusal of port 2222 does not say where sshd listens and what it read")
	}
	return p
}

var reFingerprint = regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`)

// judgeFingerprint reads fingerprint.tsv: the command of first-login.mdx, run on the server, names the certificate the client
// is served, and its issuer is the one the page names.
func judgeFingerprint(rows [][]string) []string {
	var p problems
	got := map[string]string{}
	for _, r := range rows {
		if len(r) != 2 {
			p.add("fingerprint", "a row has %d fields, want 2", len(r))
			continue
		}
		got[r[0]] = r[1]
	}
	if !strings.Contains(got["issuer"], "Caddy Local Authority") {
		p.add("fingerprint", "the issuer is %q, the page says it starts with Caddy Local Authority", got["issuer"])
	}
	if !reFingerprint.MatchString(got["served"]) {
		p.add("fingerprint", "the served certificate's fingerprint was not read: %q", got["served"])
	}
	if got["doc"] != got["served"] {
		p.add("fingerprint", "the command of the page prints %q and the certificate served is %q", got["doc"], got["served"])
	}
	return p
}

var (
	reHTMLTag  = regexp.MustCompile(`(?i)<(script|link|img|source)\b[^>]*>`)
	reHTMLRef  = regexp.MustCompile(`(?i)\s(src|href)="([^"]*)"`)
	reCSSMark  = regexp.MustCompile(`(?m)^/\* lab: (.*) \*/$`)
	reCSSRef   = regexp.MustCompile(`url\(\s*(?:"([^"]*)"|'([^']*)'|([^)"'\s]+))\s*\)|@import\s+(?:"([^"]*)"|'([^']*)')`)
	reCSPHeads = regexp.MustCompile(`(?im)^content-security-policy:(.*)$`)
)

// judgeDashboard holds /fa/login of one host: the page and everything it and its stylesheets name is served by that host, each
// one answered 200 with bytes, there is a script of the app and a stylesheet among them, and the page's policy lets a browser
// load from no host outside the lab.
func judgeDashboard(name, host, page, css, headers string, rows [][]string) []string {
	var p problems
	verdict := "dashboard-" + name
	type answer struct{ status, ctype string }
	fetched := map[string]answer{}
	for _, r := range rows {
		if len(r) != 4 {
			p.add(verdict, "a row has %d fields, want 4", len(r))
			continue
		}
		if n, err := strconv.Atoi(r[2]); err != nil || n <= 0 {
			p.add(verdict, "%s answered with no bytes", r[0])
		}
		if r[1] != "200" {
			p.add(verdict, "%s answered %s, want 200", r[0], r[1])
		}
		fetched[r[0]] = answer{r[1], strings.ToLower(r[3])}
	}
	if !strings.HasPrefix(fetched["/fa/login"].ctype, "text/html") {
		p.add(verdict, "/fa/login was not served as a page")
	}

	// held judges one reference made by a file at base, a path of this host.
	var scripts, sheets int
	held := func(base, ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.HasPrefix(ref, "#") || strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "blob:") {
			return
		}
		u, err := url.Parse(ref)
		if err != nil {
			p.add(verdict, "a reference does not parse: %q", clip(ref))
			return
		}
		if u.Scheme != "" && u.Scheme != "https" {
			p.add(verdict, "the page loads over %s: %q", clip(u.Scheme), clip(ref))
			return
		}
		if u.Host != "" && u.Host != host {
			p.add(verdict, "the page loads from another host: %q", clip(ref))
			return
		}
		full := u.EscapedPath()
		if !strings.HasPrefix(full, "/") {
			full = path.Join(path.Dir(base), full)
		}
		if u.RawQuery != "" {
			full += "?" + u.RawQuery
		}
		a, ok := fetched[full]
		if !ok {
			p.add(verdict, "%s is named by the page and was never asked for", clip(full))
			return
		}
		bare, _, _ := strings.Cut(full, "?")
		if strings.HasPrefix(bare, "/_next/static/") && strings.HasSuffix(bare, ".js") && strings.Contains(a.ctype, "javascript") {
			scripts++
		}
		if strings.HasSuffix(bare, ".css") && strings.HasPrefix(a.ctype, "text/css") {
			sheets++
		}
	}
	for _, tag := range reHTMLTag.FindAllString(page, -1) {
		for _, m := range reHTMLRef.FindAllStringSubmatch(tag, -1) {
			held("/fa/login", html.UnescapeString(m[2]))
		}
	}
	marks := reCSSMark.FindAllStringSubmatchIndex(css, -1)
	for i, mk := range marks {
		end := len(css)
		if i+1 < len(marks) {
			end = marks[i+1][0]
		}
		base := css[mk[2]:mk[3]]
		for _, m := range reCSSRef.FindAllStringSubmatch(css[mk[1]:end], -1) {
			ref := strings.Join(m[1:], "") // one group of the five matched
			held(base, ref)
		}
	}
	if scripts == 0 {
		p.add(verdict, "the page loads no script of the app")
	}
	if sheets == 0 {
		p.add(verdict, "the page loads no stylesheet")
	}
	judgeCSP(&p, verdict, headers)
	return p
}

// judgeCSP: a browser asks a host the markup does not name when a script makes it; what stops that is the policy, so every
// source of every directive must be a keyword, data, blob, or a name of the lab.
func judgeCSP(p *problems, verdict, headers string) {
	policies := reCSPHeads.FindAllStringSubmatch(headers, -1)
	if len(policies) == 0 {
		p.add(verdict, "the page has no Content-Security-Policy")
		return
	}
	defaults := false
	for _, policy := range policies {
		for _, directive := range strings.Split(strings.TrimSpace(policy[1]), ";") {
			f := strings.Fields(directive)
			if len(f) == 0 {
				continue
			}
			switch f[0] {
			case "default-src":
				defaults = true
			case "report-uri", "report-to", "sandbox", "require-trusted-types-for", "trusted-types":
				continue // not lists of sources
			}
			for _, src := range f[1:] {
				if strings.HasPrefix(src, "'") || src == "data:" || src == "blob:" {
					continue
				}
				h := strings.TrimPrefix(strings.TrimPrefix(src, "https://"), "wss://")
				h, _, _ = strings.Cut(h, "/")
				h, _, _ = strings.Cut(h, ":")
				if !strings.HasSuffix(h, labDomain) {
					p.add(verdict, "the policy's %s lets the page load from %q", f[0], src)
				}
			}
		}
	}
	if !defaults {
		p.add(verdict, "the policy has no default-src")
	}
}

// fact is one reading a step records as `case name value`, and what it must be: a value; `sha256`; `has TEXT`; `>=N`;
// `=case.name`, the value of another fact; or `!=case.name`, a hash that differs from that one.
type fact struct{ Case, Name, Want string }

func factHolds(want, got string, all map[string]string) bool {
	switch {
	case want == "sha256":
		return reSHA256.MatchString(got)
	case strings.HasPrefix(want, "has "):
		return strings.Contains(got, want[len("has "):])
	case strings.HasPrefix(want, ">="):
		n, err := strconv.Atoi(got)
		least, err2 := strconv.Atoi(want[2:])
		return err == nil && err2 == nil && n >= least
	case strings.HasPrefix(want, "!="):
		other := all[want[2:]]
		return reSHA256.MatchString(other) && reSHA256.MatchString(got) && got != other
	case strings.HasPrefix(want, "="):
		other, ok := all[want[1:]]
		return ok && other != "-" && got == other
	}
	return got == want
}

// judgeFacts holds the rows of a step to its table: every fact once, no other, and each one as wanted. A case that did not run
// leaves its facts out, which is a finding of each of them.
func judgeFacts(verdict string, rows [][]string, table []fact) []string {
	var p problems
	got := map[string]string{}
	known := map[string]bool{}
	for _, f := range table {
		known[f.Case+"."+f.Name] = true
	}
	for _, r := range rows {
		if len(r) != 3 {
			p.add(verdict, "a row has %d fields, want 3: %q", len(r), r)
			continue
		}
		k := r[0] + "." + r[1]
		if !known[k] {
			p.add(verdict, "%s is a reading no verdict asks for", k)
			continue
		}
		if _, dup := got[k]; dup {
			p.add(verdict, "%s is recorded twice", k)
		}
		got[k] = r[2]
	}
	for _, f := range table {
		k := f.Case + "." + f.Name
		v, ok := got[k]
		switch {
		case !ok:
			p.add(verdict, "%s was not recorded", k)
		case !factHolds(f.Want, v, got):
			p.add(verdict, "%s is %q, want %s", k, v, f.Want)
		}
	}
	return p
}

// ofCase gives each NAME WANT pair the case c.
func ofCase(c string, pairs ...string) []fact {
	var out []fact
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, fact{c, pairs[i], pairs[i+1]})
	}
	return out
}

// wayFacts are what each repeated install must show: it ends 0 over a healthy panel whose first admin it finds, the claim page
// is the release's file, and neither node lost a question while it ran.
func wayFacts(c, recreated string) []fact {
	n := strconv.Itoa(panelServiceCount)
	return ofCase(c, "rc", "0", "healthy", "1", "services-before", n, "services-after", n, "recreated", recreated, "restarted", "-",
		"admin-exists", "1", "claim-status", "200", "claim-sha", "=before.claim-sha", "asked-node1", ">=20", "asked-node2", ">=20", "lost", "0")
}

// timeSource is the source the first install of `base` names (the client, which serves no time).
const timeSource = "has server 10.77.0.20 iburst"

var waysFacts = slices.Concat(
	ofCase("before", "claim-sha", "sha256", "caddyfile-sha", "sha256", "chrony", timeSource, "bootstrap-file", "has "+mode600),
	// Unchanged: nothing is made again.
	wayFacts("unchanged", "-"),
	ofCase("unchanged", "chrony", "=before.chrony", "bootstrap-file", "=before.bootstrap-file"),
	// Damaged: the container showed the damage, only caddy is made again, and the files are the release's once more.
	ofCase("damaged", "seen-claim-sha", "!=before.claim-sha", "seen-caddyfile-sha", "!=before.caddyfile-sha"),
	wayFacts("damaged", "caddy"),
	ofCase("damaged", "file-claim-sha", "=before.claim-sha", "file-caddyfile-sha", "=before.caddyfile-sha",
		"container-caddyfile-sha", "=before.caddyfile-sha"),
	// Without --ntp the sources of the first install stay, and the install says so.
	wayFacts("no-ntp", "-"),
	ofCase("no-ntp", "chrony", "=before.chrony", "kept-said", "1"),
)

// mode600 is the mode and owner of every file that holds a password.
const mode600 = "600 root"

var verbsFacts = slices.Concat(
	ofCase("install", "bootstrap-password", mode600),
	// The control before it: the same password and code signed in, so the 401 after is the reset's. The one-off is looked at
	// while it runs: a read-only root, /out the one writable mount beside six secrets, and the shell and the compose client in
	// the tool's process group, none stopped.
	ofCase("reset-password", "before", "200", "seen", "1", "readonly", "true", "writable", "/out", "secrets", "6",
		"pgroup-sh", "same", "pgroup-compose", "same", "stopped", "0", "rc", "0", "file-mode", mode600, "old", "401",
		"one-time", "200", "change", "204", "sign-in", "200", "notice", "1", "left-containers", "0", "left-dirs", "0"),
	ofCase("reset-totp", "rc", "0", "file-mode", mode600, "old", "401", "one-time", "200", "change", "204", "enrol", "204",
		"old-authenticator", "401", "sign-in", "200", "notice", "1", "left-containers", "0", "left-dirs", "0"),
	// Five wrong ones use up the budget; the sixth and even the right one are refused by the account's budget until unlock.
	ofCase("lockout", "wrong", "401,401,401,401,401", "sixth", "429 too_many_attempts", "right-locked", "429 too_many_attempts",
		"unlock-rc", "0", "unlock-said", "1", "after", "200"),
	ofCase("sms", "stage-a", "200", "pending-rc", "0", "pending-shows", "1", "pending-hides-key", "1", "wrong-rc", "1",
		"wrong-said", "1", "still-pending", "true", "confirm-rc", "0", "cleared", "1", "active-hint", "1", "stage-b", "200",
		"pending-replace", "1", "discard-rc", "0", "discarded", "1", "hint-kept", "1"),
	ofCase("ctrl-c", "seen", "1", "rc", "1", "said", "1", "left-containers", "0", "left-dirs", "0", "next-rc", "0",
		"file-mode", mode600, "next-one-time", "200", "next-change", "204"),
	ofCase("cut", "seen", "1", "tool-ended", "1", "unlock-rc", "0", "left-containers", "0", "left-dirs", "0"),
	ofCase("final", "rc", "0", "file-mode", mode600, "one-time", "200", "change", "204", "sign-in", "200",
		"left-containers", "0", "left-dirs", "0"),
	ofCase("admin-service", "readonly", "true", "same-mounts", "1"),
	// The search below had at least this many passwords, codes' seeds and keys to look for.
	ofCase("hunt", "patterns", ">=8"),
)

// huntSources are where the search for the passwords looks.
var huntSources = []string{"ps", "environ", "journal", "logs", "inspect", "audit"}

// judgeHunt reads verbs/hunt.tsv (source, lines, hits of the control, hits of the passwords): each source was read and holds
// its control, so the search would have found a password in it, and it holds none.
func judgeHunt(rows [][]string) []string {
	var p problems
	got := map[string]bool{}
	for _, r := range rows {
		if len(r) != 4 || !slices.Contains(huntSources, r[0]) || got[r[0]] {
			p.add("hunt", "a row is not one of the sources, or is given twice: %q", r)
			continue
		}
		got[r[0]] = true
		var n [3]int
		for i := range n {
			v, err := strconv.Atoi(strings.TrimSpace(r[i+1]))
			if err != nil {
				v = -1
			}
			n[i] = v
		}
		if n[0] <= 0 {
			p.add("hunt", "%s was not read", r[0])
		}
		if n[1] <= 0 {
			p.add("hunt", "%s does not hold the control, so a search of it proves nothing", r[0])
		}
		if n[2] != 0 {
			p.add("hunt", "%s holds a password of the run (%s lines)", r[0], fmt.Sprint(n[2]))
		}
	}
	for _, s := range huntSources {
		if !got[s] {
			p.add("hunt", "%s was not searched", s)
		}
	}
	return p
}
