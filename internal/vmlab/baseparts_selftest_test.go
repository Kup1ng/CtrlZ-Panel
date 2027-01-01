package vmlab

import (
	"regexp"
	"strings"
	"testing"
)

// The breaks the judges of baseparts_judge_test.go exist for (TestJudgeLabAcceptsAGoodRun holds the other side), and the ties
// of basesteps.sh to the tables those judges read.

func TestBasePartsJudgeRefusesEachBreak(t *testing.T) {
	other := "0" + goodSHA[1:]
	fp := strings.TrimSuffix(strings.Repeat("A1:", 32), ":")
	row := func(file, c string) string {
		dir, _ := writeGoodLab(t)
		d := &labDir{root: dir}
		for _, r := range d.rows(file) {
			if strings.Join(r[:2], ".") == c {
				return strings.Join(r, "\t")
			}
		}
		t.Fatalf("%s: the good lab has no %s", file, c)
		return ""
	}
	// said replaces the value of one fact of a table.
	said := func(file, c, v string) mutation {
		r := row(file, c)
		return mutation{file, r + "\n", r[:strings.LastIndex(r, "\t")+1] + v + "\n"}
	}
	cases := []struct {
		name string
		mut  mutation
		want string
	}{
		{"the placeholder dashboards", mutation{fileMeta, "WEB=real", "WEB=placeholder"}, "want the real ones"},

		{"the check of a ready host refused it", mutation{fileCheck, "ready\t0\t", "ready\t12\t"}, "ready ended 12, want 0"},
		{"the check passed a host with sshd on 2222", mutation{fileCheck, "ssh2222\t37\t", "ssh2222\t0\t"}, "ssh2222 ended 0, want 37"},
		{"the check changed the host", mutation{fileCheck, "ready\t0\t" + goodSHA, "ready\t0\t" + other}, "ready changed the host"},
		{"the host was not hashed", mutation{fileCheck, "ready\t0\t" + goodSHA + "\t" + goodSHA, "ready\t0\t\t"}, "was not hashed"},
		{"a case of the check did not run", mutation{fileCheck, "*", "ready\t0\t" + goodSHA + "\t" + goodSHA + "\n"}, "the case ssh2222 was not run"},
		{"the ready check said nothing", mutation{fileCheckReadyOut, "every check", "no check"}, "was not said to pass"},
		{"the refusal does not name the socket", mutation{fileCheckSSHOut, "ssh.socket", "sshd -T"}, "does not say where sshd listens"},

		{"another issuer", mutation{fileFingerprint, "Caddy Local Authority", "Some Other CA"}, "the issuer is"},
		{"the command names another certificate", mutation{fileFingerprint, "doc\t" + fp, "doc\t" + "B2" + fp[2:]}, "the command of the page prints"},
		{"no certificate was served", mutation{fileFingerprint, "served\t" + fp, "served\t"}, "was not read"},

		{"a script answered 404", mutation{"dashboards/panel.tsv", "main.js\t200", "main.js\t404"}, "answered 404"},
		{"a file came empty", mutation{"dashboards/admin.tsv", "app.css\t200\t300", "app.css\t200\t0"}, "no bytes"},
		{"a script on another host", mutation{"dashboards/panel.html", `src="/_next/static/chunks/main.js"`, `src="https://cdn.example.com/main.js"`}, "loads from another host"},
		{"a protocol relative style", mutation{"dashboards/admin.html", `href="/_next/static/chunks/app.css"`, `href="//fonts.example.com/a.css"`}, "loads from another host"},
		{"a reference the step never asked for", mutation{"dashboards/panel.html", "</head>", `<img src="/logo.png"></head>`}, "was never asked for"},
		{"a font from outside in the stylesheet", mutation{"dashboards/panel.css", "url(../media/dana.woff2)", "url(https://fonts.example.com/f.woff2)"}, "loads from another host"},
		{"an import from outside", mutation{"dashboards/panel.css", "@font-face", "@import \"https://example.com/x.css\";@font-face"}, "loads from another host"},
		{"no script of the app", mutation{"dashboards/panel.tsv", "application/javascript", "text/plain"}, "loads no script of the app"},
		{"no stylesheet", mutation{"dashboards/admin.tsv", "text/css", "text/html"}, "loads no stylesheet"},
		{"the sign-in page is not a page", mutation{"dashboards/panel.tsv", "900\ttext/html", "900\tapplication/json"}, "was not served as a page"},
		{"the policy lets a CDN in", mutation{"dashboards/panel.headers", "script-src 'self'", "script-src 'self' https://cdn.example.com"}, "lets the page load from"},
		{"the policy lets everything in", mutation{"dashboards/admin.headers", "img-src 'self' data:", "img-src *"}, "lets the page load from \"*\""},
		{"no policy", mutation{"dashboards/panel.headers", "content-security-policy:", "x-other:"}, "has no Content-Security-Policy"},
		{"a policy with no default", mutation{"dashboards/panel.headers", "default-src 'none'; ", ""}, "has no default-src"},

		{"the container never showed the damage", said(fileWays, "damaged.seen-claim-sha", goodPartValue(t, fileWays, "before.claim-sha")), "damaged.seen-claim-sha"},
		{"the repair made every service again", said(fileWays, "damaged.recreated", "admin,api,caddy"), `damaged.recreated is "admin,api,caddy", want caddy`},
		{"the repair did not come through the container", said(fileWays, "damaged.container-caddyfile-sha", other), "damaged.container-caddyfile-sha"},
		{"an unchanged install restarted a service", said(fileWays, "unchanged.restarted", "worker"), "unchanged.restarted"},
		{"a question was lost", said(fileWays, "no-ntp.lost", "1"), `no-ntp.lost is "1"`},
		{"the probe asked nothing", said(fileWays, "damaged.asked-node2", "0"), "damaged.asked-node2"},
		{"the first admin's file was written again", said(fileWays, "unchanged.bootstrap-file", "2027-01-01 00:00:00 25 600 root"), "unchanged.bootstrap-file"},
		{"the time sources were dropped", said(fileWays, "no-ntp.chrony", "-"), "no-ntp.chrony"},

		{"the old password still signs in", said(fileVerbs, "reset-password.old", "200"), `reset-password.old is "200", want 401`},
		{"the one-off has a writable root", said(fileVerbs, "reset-password.readonly", "false"), "reset-password.readonly"},
		{"the client is not in the tool's group", said(fileVerbs, "reset-password.pgroup-compose", "other"), "reset-password.pgroup-compose"},
		{"the sixth try was not refused by the account's budget", said(fileVerbs, "lockout.sixth", "429 rate_limited"), "lockout.sixth"},
		{"a wrong fingerprint was taken", said(fileVerbs, "sms.wrong-rc", "0"), "sms.wrong-rc"},
		{"a Ctrl-C left a directory", said(fileVerbs, "ctrl-c.left-dirs", "1"), "ctrl-c.left-dirs"},
		{"a cut session left the tool running", said(fileVerbs, "cut.tool-ended", "0"), "cut.tool-ended"},
		{"a reading nobody asks for", mutation{fileVerbs, "", "cut\tother\t1\n"}, "cut.other is a reading no verdict asks for"},

		{"a password in the journal", mutation{fileHunt, "journal\t120\t1\t0", "journal\t120\t1\t2"}, "journal holds a password"},
		{"a search that finds no control", mutation{fileHunt, "environ\t120\t1\t0", "environ\t120\t0\t0"}, "environ does not hold the control"},
		{"a source that was not read", mutation{fileHunt, "logs\t120\t1\t0", "logs\t0\t1\t0"}, "logs was not read"},
		{"a source not searched", mutation{fileHunt, "audit\t120\t1\t0\n", ""}, "audit was not searched"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, secrets := writeGoodLab(t)
			tc.mut.apply(t, dir)
			got := strings.Join(judgeLab(dir, secrets), "\n")
			if !strings.Contains(got, tc.want) {
				t.Fatalf("the judge did not name the break %q:\n%s", tc.want, got)
			}
		})
	}
}

// goodPartValue is the value of one fact of the good lab.
func goodPartValue(t *testing.T, file, c string) string {
	t.Helper()
	dir, _ := writeGoodLab(t)
	d := &labDir{root: dir}
	for _, r := range d.rows(file) {
		if strings.Join(r[:2], ".") == c {
			return r[2]
		}
	}
	t.Fatalf("%s: the good lab has no %s", file, c)
	return ""
}

// Every fact of the two tables is refused when it is wrong and when it is missing: a fact whose rule takes any value, or that
// no verdict asks for, would let its break through.
//
// Mutation: judgeFacts that skips the missing ones, or a rule of factHolds that answers true.
func TestEveryFactOfTheBasePartsIsHeld(t *testing.T) {
	for verdict, table := range map[string][]fact{"repeat-ways": waysFacts, "admin-verbs": verbsFacts} {
		good := tsvRows(goodFacts(table))
		if p := judgeFacts(verdict, good, table); len(p) != 0 {
			t.Fatalf("%s: good rows are refused: %v", verdict, p)
		}
		for i, f := range table {
			k := f.Case + "." + f.Name
			wrong := append([][]string(nil), good...)
			wrong[i] = []string{f.Case, f.Name, "x-wrong"}
			if got := strings.Join(judgeFacts(verdict, wrong, table), "\n"); !strings.Contains(got, k+` is "x-wrong"`) {
				t.Errorf("%s: a wrong %s passes: %q", verdict, k, got)
			}
			gone := append(append([][]string(nil), good[:i]...), good[i+1:]...)
			if got := strings.Join(judgeFacts(verdict, gone, table), "\n"); !strings.Contains(got, k+" was not recorded") {
				t.Errorf("%s: a missing %s passes: %q", verdict, k, got)
			}
		}
	}
}

// basesteps.sh records every fact the two tables ask for, under the same case and name. A fact written by a function the case
// calls is held to the call.
//
// Mutation: a case that no longer calls verbs_left, or a name changed on one side only.
func TestBaseStepsRecordEveryFactTheJudgeReads(t *testing.T) {
	text := code(readScript(t, "basesteps.sh"))
	has := func(pattern string) bool { return regexp.MustCompile(pattern).MatchString(text) }
	q := regexp.QuoteMeta
	for _, f := range verbsFacts {
		var need []string
		switch f.Name {
		case "left-containers", "left-dirs":
			need = []string{`(?m)^\s*verbs_left ` + q(f.Case) + `$`, q(`\t` + f.Name + `\t`)}
		case "file-mode":
			need = []string{`(?m)^\s*read_reset ` + q(f.Case) + ` `, `vfact "\$1" file-mode `}
		case "seen":
			need = []string{`(?m)^\s*watch_start (resume|hold) ` + q(f.Case) + `$`, q(`\tseen\t`)}
		case "readonly", "writable", "secrets", "pgroup-sh", "pgroup-compose", "stopped":
			if f.Case == "admin-service" {
				need = []string{`vfact admin-service ` + q(f.Name) + ` `}
				break
			}
			need = []string{`(?m)^\s*watch_start resume ` + q(f.Case) + `$`, `(fact |print ")` + q(f.Name) + ` `}
		default:
			need = []string{`vfact ` + q(f.Case) + ` ` + q(f.Name) + ` `}
		}
		for _, n := range need {
			if !has(n) {
				t.Errorf("basesteps.sh does not record %s %s (no match of %s)", f.Case, f.Name, n)
			}
		}
	}
	for _, f := range waysFacts {
		direct := `way_fact ` + q(f.Case) + ` ` + q(f.Name) + ` `
		byRun := `way_fact "\$(c|1)" ` + q(f.Name) + ` `
		run := `(?m)^\s*way_run ` + q(f.Case) + `( |$)`
		if !has(direct) && !(has(run) && has(byRun)) {
			t.Errorf("basesteps.sh does not record %s %s", f.Case, f.Name)
		}
	}
}

// The command the fingerprint step runs on the server is the one first-login.mdx tells the operator to run, in both languages,
// with the lab's admin host in the place of the page's.
//
// Mutation: an option changed in the page or in the step alone.
func TestFirstLoginFingerprintLineIsWhatTheLabRuns(t *testing.T) {
	step := strings.ReplaceAll(readScript(t, "basesteps.sh"), "\r", "")
	re := regexp.MustCompile(`(?m)^echo \| openssl s_client .*$`)
	for _, page := range []string{"../../content/en/tech/first-login.mdx", "../../content/fa/tech/first-login.mdx"} {
		line := strings.TrimRight(re.FindString(strings.ReplaceAll(readScript(t, page), "\r", "")), " ")
		if line == "" || !strings.Contains(line, "admin.example.com") {
			t.Fatalf("%s: the fingerprint command is not where this test reads it: %q", page, line)
		}
		if want := strings.Replace(line, "admin.example.com", `"$1"`, 1); !strings.Contains(step, "\n"+want+"\n") {
			t.Errorf("%s: the step does not run %q", page, want)
		}
	}
}

// The numbers and names the judges hold the run to are those of the scripts.
//
// Mutation: a service added to PANEL_SERVICES, or a host or the client's address changed in lib.sh.
func TestBasePartsConstantsAreTheScripts(t *testing.T) {
	m := regexp.MustCompile(`(?m)^PANEL_SERVICES="([^"]*)"$`).FindStringSubmatch(readScript(t, "steps.sh"))
	if m == nil || len(strings.Fields(m[1])) != panelServiceCount {
		t.Errorf("PANEL_SERVICES of steps.sh does not have %d services", panelServiceCount)
	}
	lib := readScript(t, "lib.sh")
	for _, h := range dashboardHosts {
		if !strings.Contains(lib, "\n"+strings.ToUpper(h.name)+"_HOST="+h.host+"\n") || !strings.HasSuffix(h.host, labDomain) {
			t.Errorf("lib.sh does not put the %s dashboard on %s", h.name, h.host)
		}
	}
	client := strings.TrimSuffix(strings.TrimPrefix(timeSource, "has server "), " iburst")
	if !strings.Contains(lib, "[client]="+client+")") {
		t.Errorf("the client of lib.sh is not %s", client)
	}
}
