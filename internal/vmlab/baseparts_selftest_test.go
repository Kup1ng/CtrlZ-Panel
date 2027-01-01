package vmlab

import (
	"io/fs"
	"os"
	"path/filepath"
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
		{"a script on another host", mutation{"../private/dashboards/panel.html", `src="/_next/static/chunks/main.js"`, `src="https://cdn.example.com/main.js"`}, "loads from another host"},
		{"a protocol relative style", mutation{"../private/dashboards/admin.html", `href="/_next/static/chunks/app.css"`, `href="//fonts.example.com/a.css"`}, "loads from another host"},
		{"a reference the step never asked for", mutation{"../private/dashboards/panel.html", "</head>", `<img src="/logo.png"></head>`}, "was never asked for"},
		{"a font from outside in the stylesheet", mutation{"../private/dashboards/panel.css", "url(../media/dana.woff2)", "url(https://fonts.example.com/f.woff2)"}, "loads from another host"},
		{"an import from outside", mutation{"../private/dashboards/panel.css", "@font-face", "@import \"https://example.com/x.css\";@font-face"}, "loads from another host"},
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

// A line of a command is found in what its terminal showed, with Compose's cursor codes before it, and only that line.
//
// Mutation: tty_text that takes the carriage returns away and nothing else (run 53123206310).
func TestTtyTextReadsTheLineBehindComposesCodes(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/basesteps.sh"
printf '\033[?25l\033[1A\033[0G\033[32m+\033[0m run 1/1\r\n\033[?25hunlocked\r\nnot unlocked\r\n' >"$WORK/tty"
echo "found $(tty_text "$WORK/tty" | grep -cx unlocked)"
echo "left $(tty_text "$WORK/tty" | grep -c $'\033' || true)"
`)
	if !strings.Contains(out, "found 1\n") || !strings.Contains(out, "left 0\n") {
		t.Errorf("the line was not read: %q", out)
	}
}

// Docker 29 took the fields ID, Status and From out of an event, and a format that names one prints nothing but an error.
//
// Mutation: the watcher asks for {{.ID}} again (run 53123206310).
func TestNoScriptReadsAFieldDockerEventsNoLongerHas(t *testing.T) {
	text := regexp.MustCompile(`\\\r?\n`).ReplaceAllString(readScript(t, "basesteps.sh"), " ")
	lines := regexp.MustCompile(`(?m)^.*docker events .*--format.*$`).FindAllString(text, -1)
	if len(lines) == 0 {
		t.Fatal("no docker events with a format was found")
	}
	for _, l := range lines {
		if regexp.MustCompile(`\{\{\s*\.(ID|Status|From)\b`).MatchString(l) {
			t.Errorf("a field that is gone: %s", l)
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

// The pages of the dashboards are read from the private folder of the run alone. A run without the folder, or without one of
// the files, is red: a page left in the log directory, where an artifact would publish it, does not stand in.
//
// Mutation: a skip when the variable is unset, or a fallback to the log directory.
func TestJudgeReadsTheDashboardsFromThePrivateFolderOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		breaks func(t *testing.T, dir, private string)
		want   string
	}{
		"no private folder": {
			func(t *testing.T, _, _ string) { t.Setenv(envPrivate, "") },
			"CTRLZ_VMLAB_PRIVATE is not set, so the private dashboards/panel.html cannot be read",
		},
		"a page that is only in the logs": {
			func(t *testing.T, dir, private string) {
				if err := os.Rename(filepath.Join(private, "dashboards", "admin.html"), filepath.Join(dir, "dashboards", "admin.html")); err != nil {
					t.Fatal(err)
				}
			},
			"the private dashboards/admin.html cannot be read",
		},
		"no stylesheet was saved": {
			func(t *testing.T, _, private string) {
				if err := os.Remove(filepath.Join(private, "dashboards", "panel.css")); err != nil {
					t.Fatal(err)
				}
			},
			"the private dashboards/panel.css cannot be read",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, secrets := writeGoodLab(t)
			tc.breaks(t, dir, os.Getenv(envPrivate))
			if got := strings.Join(judgeLab(dir, secrets), "\n"); !strings.Contains(got, tc.want) {
				t.Fatalf("the judge did not name %q:\n%s", tc.want, got)
			}
		})
	}
}

// The judge's messages are printed in the public log of the job, and a reference of a compiled page may be any length: none of
// it is quoted past a short beginning.
//
// Mutation: one of the messages quotes the reference as it stands.
func TestJudgeNeverPrintsALongStringOfAPage(t *testing.T) {
	long := strings.Repeat("a", 10<<10)
	for name, tc := range map[string]struct{ ref, want string }{
		"another host":     {"https://fonts.example.com/" + long, "loads from another host"},
		"another scheme":   {"http://fonts.example.com/" + long, "loads over http"},
		"a long scheme":    {long + ":x", "loads over a"},
		"never asked for":  {"/" + long, "was never asked for"},
		"does not parse":   {"%zz" + long, "does not parse"},
		"a relative chunk": {"../" + long, "was never asked for"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, secrets := writeGoodLab(t)
			mutation{"../private/dashboards/panel.css", "url(../media/dana.woff2)", "url(" + tc.ref + ")"}.apply(t, dir)
			found := false
			for _, p := range judgeLab(dir, secrets) {
				if len(p) > 400 {
					t.Errorf("a message of %d bytes", len(p))
				}
				found = found || strings.Contains(p, tc.want)
			}
			if !found {
				t.Errorf("no message says %q", tc.want)
			}
		})
	}
}

// step_dashboards keeps the page and its stylesheets out of the log directory, which is published, and writes them where the
// judge is pointed.
//
// Mutation: html or css back into the loop that ends in out_put.
func TestStepDashboardsKeepsThePagesOutOfTheLogs(t *testing.T) {
	_, work, outDir := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/basesteps.sh"
PANEL_HOST=panel.lab.test ADMIN_HOST=admin.lab.test RD=/r
declare -A IP4=([panel]=10.77.0.10)
vm() { case $2 in 'cat '*) printf 'content of %s\n' "${2##*/}" ;; *) cat >/dev/null ;; esac; }
step_dashboards
`)
	for _, h := range dashboardHosts {
		for _, f := range []struct{ dir, name, want string }{
			{outDir, "dashboards/" + h.name + ".headers", "content of page.headers\n"},
			{outDir, "dashboards/" + h.name + ".tsv", "content of refs.tsv\n"},
			{work, "private/dashboards/" + h.name + ".html", "content of page.html\n"},
			{work, "private/dashboards/" + h.name + ".css", "content of page.css\n"},
		} {
			if b, err := os.ReadFile(filepath.Join(f.dir, filepath.FromSlash(f.name))); err != nil || string(b) != f.want {
				t.Errorf("%s: %q (%v), want %q", f.name, b, err, f.want)
			}
		}
	}
	err := filepath.WalkDir(outDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if x := filepath.Ext(p); x == ".html" || x == ".css" {
			t.Errorf("%s is in the log directory", filepath.ToSlash(p))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// panel_dump's file is published: a long line of a dashboard's log goes whole, and of any other service it is cut.
//
// Mutation: the dashboards cut like the others, or no cut at all.
func TestPanelDumpKeepsLongLinesOutOfTheLogs(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.ToSlash(filepath.Join(tmp, "bin"))
	writeExec(t, bin+"/docker", `#!/bin/sh
case $1 in
  ps) case " $* " in *' -aq '*) echo web-panel; echo web-admin; echo api ;; *) echo 'three containers' ;; esac ;;
  inspect)
    case $3 in
      *Labels*) echo "$4" ;;
      *OOMKilled*) echo "/ctrlz-$4-1 exited exit=137 restarts=3 oom=true health=none" ;;
      *) echo "/ctrlz-$4-1 exited exit=137 restarts=3 health=none" ;;
    esac ;;
  logs) printf 'short line of %s\n' "$4"; printf 'CHUNK%0990d\n' 0; printf '%0300d\n' 7 ;;
esac
`)
	_, _, outDir := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
: >"$WORK/secrets.list"
eval "$(sed -n '/^panel_dump() {$/,/^}$/p' "$LABDIR/steps.sh")"
vms() { bash -s; }
panel_dump x
`, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	b, err := os.ReadFile(filepath.Join(outDir, "health", "x.txt"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	parts := strings.Split(got, "== ")
	if len(parts) != 4 {
		t.Fatalf("want three containers, got:\n%s", got)
	}
	for i, svc := range []string{"web-panel", "web-admin", "api"} {
		p := parts[i+1]
		for _, want := range []string{"/ctrlz-" + svc + "-1 exited exit=137 restarts=3 oom=true health=none\n", "short line of " + svc + "\n",
			strings.Repeat("0", 299) + "7\n"} {
			if !strings.Contains(p, want) {
				t.Errorf("%s: %.80q is missing in:\n%s", svc, want, p)
			}
		}
		web := svc != "api"
		if left := strings.Contains(p, "[line of 995 characters left out]\n"); left != web {
			t.Errorf("%s: the long line left out: %v, want %v", svc, left, web)
		}
		if cut := strings.Contains(p, "CHUNK"+strings.Repeat("0", 295)+"\n"); cut == web {
			t.Errorf("%s: the first 300 characters of the long line kept: %v, want %v", svc, cut, !web)
		}
		if strings.Contains(p, strings.Repeat("0", 301)) {
			t.Errorf("%s: a line longer than 300 characters is in the file", svc)
		}
	}
}
