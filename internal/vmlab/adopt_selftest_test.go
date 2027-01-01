package vmlab

// Self tests of the scenario `adopt`: its judge over a written run and over the same run broken in one place, and the shell
// guards of steps-adopt.sh and adopt-guest.sh over stubs.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// adoptGood writes the files of one case as a healthy run would.
func adoptGood(c adoptCase) map[string]string {
	rows := ""
	for _, t := range []string{"users", "sessions", "webauthn_credentials", "api_tokens", "profiles", "endpoints"} {
		rows += "count a " + t + " 1\ncount b " + t + " 1\n"
	}
	rows += "count all tenants 2\ncount all nodes 3\nch a 100\nch b 100\n"
	digest := strings.Repeat("d", 64)
	rows += "certrows 1\nschema 121\nviews 5\nsecret kek_root " + digest + "\nsecret kek_user_totp " + digest + "\n"
	rows += "cert panel " + strings.Repeat("A:", 32) + "\ncert admin " + strings.Repeat("B:", 32) + "\n"
	rows += "volume artifacts " + digest + "\nvolume caddy_data " + digest + "\n"
	table := func(name string) string {
		r := "rule " + name + " table inet " + name + " {\n"
		r += "rule " + name + " type filter hook input priority -5; policy drop;\n"
		r += "rule " + name + " elements = { 10.77.0.11, 10.77.0.12 }\n"
		return r + "rule " + name + " type filter hook forward priority -5; policy drop;\n"
	}
	snap := func(adopted bool) string {
		s := rows + table("ctrlz_panel")
		if !adopted {
			s += table("ctrlz")
		}
		for _, svc := range adoptServices {
			image := "ctrlz/" + svc + ":dev sha256:old-" + svc
			if adopted {
				image = "ctrlz/" + svc + ":1.0 sha256:new-" + svc
			}
			s += "container " + svc + " id-" + svc + " " + image + " running healthy\n"
		}
		s += "backunit disabled\n"
		s += "nft inet ctrlz_panel\nunit ctrlz-firewall.timer active\nunit ctrlz-acme-renew.timer active\nunit ctrlz-adopt-back.timer inactive\n"
		s += "unit docker.service active\nunit docker.socket active\n"
		s += "timer ctrlz-firewall.timer\n"
		if adopted {
			for _, timer := range adoptTimers {
				s += "timer " + timer + "\n"
			}
			s += "unit ctrlz-firewall.path active\nfile nodefile present\nfile bootrule absent\nfile srvsecrets present\nfile composeenv present\n"
			return s + "current /opt/ctrlz/releases/1.0\n"
		}
		s += "unit ctrlz-firewall.path inactive\nfile nodefile absent\nfile bootrule absent\nfile srvsecrets absent\nfile composeenv absent\n"
		return s + "nft inet ctrlz\nunit ctrlz-firewall.service active\ncurrent none\n"
	}
	facts := ""
	for k, v := range c.facts {
		facts += k + "=" + v + "\n"
	}
	facts += "hub_client=closed\nhub_node=open\nnew_secrets_listed=40\n"
	facts += "peers=10.77.0.11 10.77.0.12 \ndocker_failed_at_boot=1\n"
	probe, result := "1\told\n2\tnone\n3\told\n", "reverted"
	if c.adopted {
		probe, result = "1\told\n2\tnone\n60\tnew\n", "adopted"
		switch {
		case c.name == "clean":
		case c.reboot:
			probe = "2\tnone\n60\tnew\n"
		default:
			probe = "2\tnew\n3\tnew\n"
		}
	}
	files := map[string]string{
		"facts.txt": facts, "before.txt": snap(c.adopted && c.name != "clean"), "after.txt": snap(c.adopted), "probe.tsv": probe,
		"adopt.json": `{"result":"` + result + `","code":"` + c.code + `","step":` + strconv.Itoa(c.step) + `,"finished_at":"2026-12-25T00:00:00Z"}`,
	}
	// Both nodes answer every stream every five seconds, past the last row of any probe above.
	dns, ch := "", ""
	for seq := range 14 {
		for _, node := range adoptNodeNames {
			for _, proto := range adoptProtos {
				for kind, answer := range map[string]string{"blk": adoptBlocked, "ok": adoptAllowed} {
					name := "q" + strconv.Itoa(seq) + "-" + node + "-" + proto + "-" + c.name + "." + kind + ".vmlab-faults.com"
					dns += strconv.Itoa(1+5*seq) + ".250\t" + node + "\t" + proto + "\t" + kind + "\t" + name + "\tNOERROR\t" + answer + "\n"
					ch += name + "\t00000000-0000-7000-8000-000000001111\t1\n"
				}
			}
		}
	}
	files["dns.tsv"] = dns
	if adoptAfter[c.name] {
		files["ch.tsv"] = ch
		files["login.tsv"] = "session_before\t200\t900\npassword\t200\tmfa_required\ntotp\t200\tauthenticated\nadmin\t200\tok\n"
		for _, node := range adoptNodeNames {
			files["policy.tsv"] += node + "\tbefore\tNOERROR\t" + adoptAllowed + "\t0\n" + node + "\tafter\tNOERROR\t" + adoptBlocked + "\t12\n"
			// As chrony 4.5 prints them with -c, the node's name before and tabs for its commas.
			files["time.tsv"] += node + "\tsource\t^\t*\t" + adoptPanel + "\t10\t6\t17\t3\t0.000012\t0.000015\t0.000120\n" +
				node + "\tauth\t" + adoptPanel + "\tNTS\t1\t15\t256\t4\t0\t0\t8\t100\n"
		}
	}
	return files
}

// dropLines takes out the lines of a file that hold every one of the words, after the first keep of them.
func dropLines(t *testing.T, file string, keep int, words ...string) func(map[string]string) {
	return func(f map[string]string) {
		var out []string
		found := 0
		for _, l := range strings.Split(f[file], "\n") {
			all := true
			for _, w := range words {
				all = all && strings.Contains(l, w)
			}
			if all {
				if found++; found > keep {
					continue
				}
			}
			out = append(out, l)
		}
		if found <= keep {
			t.Fatalf("%s holds no line with %v to drop", file, words)
		}
		f[file] = strings.Join(out, "\n")
	}
}

func TestAdoptJudge(t *testing.T) {
	judge := func(edit func(files map[string]string)) []string {
		files := map[string]string{}
		for _, c := range adoptCases() {
			for name, body := range adoptGood(c) {
				files["adopt/"+c.name+"/"+name] = body
			}
		}
		if edit != nil {
			edit(files)
		}
		d := &labDir{root: adoptTree(t, files)}
		m := meta{"ADDR_node1": "10.77.0.11,x", "ADDR_node2": "10.77.0.12,y"}
		return append(judgeAdopt(&labRun{d: d, m: m}), d.p...)
	}
	if got := judge(nil); len(got) != 0 {
		t.Fatalf("a healthy run is judged red: %v", got)
	}
	replace := func(file, old, new string) func(map[string]string) {
		return func(f map[string]string) {
			if !strings.Contains(f[file], old) {
				t.Fatalf("%s holds no %q to break", file, old)
			}
			f[file] = strings.Replace(f[file], old, new, 1)
		}
	}
	for name, c := range map[string]struct {
		edit func(map[string]string)
		want string
	}{
		"the new panel was reachable during a cut": {replace("adopt/cut-step10/probe.tsv", "2\tnone", "2\tnew"), "not the old panel"},
		"the window never closed":                  {replace("adopt/cut-step5/probe.tsv", "2\tnone", "2\told"), "never closed"},
		"a row is lost":                            {replace("adopt/clean/after.txt", "ch a 100", "ch a 99"), "counts changed"},
		"a fault that never came":                  {replace("adopt/cut-step5/facts.txt", "held=yes", "held=no"), `held is "no"`},
		"the gate is left":                         {replace("adopt/reboot-adopted/after.txt", "nft inet ctrlz_panel", "nft inet ctrlz_panel\nnft inet ctrlz_gate"), "gate is still loaded"},
		"a held timer runs after a way back":       {replace("adopt/reboot-reverted/after.txt", "current none", "timer ctrlz-backup.timer\ncurrent none"), "running timers"},
		"the second start made new containers":     {replace("adopt/second-start/after.txt", "id-api", "id-new"), "second start changed"},
		"a node lost after the reboot":             {replace("adopt/reboot-adopted/facts.txt", "10.77.0.12 ", ""), "no connection from"},
		"Docker started over a broken gate":        {replace("adopt/cut-step8/facts.txt", "docker_failed_at_boot=1", "docker_failed_at_boot=0"), "did not fail"},
		"another word ended the run":               {replace("adopt/node-moved/adopt.json", "node_source_lost", "interrupted"), "want step 10"},
		// The firewall by its rules, not its names.
		"an empty table":       {replace("adopt/reboot-reverted/after.txt", "rule ctrlz type filter hook input priority -5; policy drop;\n", ""), "has no chain at the hook input"},
		"a chain that accepts": {replace("adopt/reboot-adopted/after.txt", "hook forward priority -5; policy drop", "hook forward priority -5; policy accept"), "does not drop by policy"},
		"an old rule changed":  {replace("adopt/cut-step5/after.txt", "rule ctrlz elements = { 10.77.0.11, 10.77.0.12 }", "rule ctrlz elements = { 10.77.0.11 }"), "not the ones of before"},
		"a node set lost":      {replace("adopt/clean/after.txt", "10.77.0.11, ", ""), "does not list the node"},
		"9443 open to anybody": {replace("adopt/path-unit/facts.txt", "hub_client=closed", "hub_client=open"), "hub_client is"},
		"the client not asked": {replace("adopt/cut-step8/facts.txt", "hub_client=closed", "hub_client="), "hub_client is"},
		"nothing serves 9443":  {replace("adopt/clean/facts.txt", "hub_node=open", "hub_node=closed"), "hub_node is"},
		// Data that no row count sees.
		"a secret is another one": {replace("adopt/clean/after.txt", "secret kek_user_totp d", "secret kek_user_totp e"), "kek_user_totp is another one"},
		"a secret is gone":        {replace("adopt/cut-step10/after.txt", "secret kek_user_totp", "no kek_user_totp"), "kek_user_totp is another one"},
		"a secret out of nowhere": {replace("adopt/migrate-fails/after.txt", "certrows 1", "certrows 1\nsecret clickhouse_backup_password x"), "only after the case"},
		"another certificate":     {replace("adopt/clean/after.txt", "cert panel A:", "cert panel C:"), "certificate of the panel page"},
		"no certificate was read": {replace("adopt/cut-step5/before.txt", "cert admin "+strings.Repeat("B:", 32), "cert admin unread"), "certificate of the admin page"},
		"the artifacts are gone":  {replace("adopt/clean/after.txt", "volume artifacts "+strings.Repeat("d", 64), "volume artifacts gone"), "volume artifacts"},
		"the old schema is newer": {replace("adopt/migrate-fails/after.txt", "schema 121", "schema 122"), "on the old panel"},
		"a view is not back":      {replace("adopt/app-unhealthy/after.txt", "views 5", "views 4"), "views was 5"},
		"a certificate row lost":  {replace("adopt/clean/after.txt", "certrows 1", "certrows 0"), "certrows fell"},
		"a 502 in the window":     {replace("adopt/cut-step10/probe.tsv", "2\tnone", "2\tnone\n2\terr"), "through the gate"},
		// One stack and no leftovers.
		"a second container":                {replace("adopt/migrate-fails/after.txt", "backunit disabled", "container api id2 ctrlz/api:1.0 sha256:new running healthy\nbackunit disabled"), "api has 2 containers"},
		"a container of the release left":   {replace("adopt/cut-step10/after.txt", "backunit disabled", "container extra id2 ctrlz/extra:1.0 sha256:new running -\nbackunit disabled"), "extra runs"},
		"a tag moved under the old panel":   {replace("adopt/cut-step10/after.txt", "sha256:old-api", "sha256:new-api"), "after the way back, it ran"},
		"a one-shot not made again":         {replace("adopt/cut-step5/before.txt", "backunit disabled", "container migrate id2 ctrlz/panel:dev sha256:old running -\nbackunit disabled"), "has none after the way back"},
		"the conversion never took place":   {replace("adopt/clean/after.txt", "ctrlz/api:1.0", "ctrlz/api:dev"), "not an image of the release"},
		"the node file of the release left": {replace("adopt/app-unhealthy/after.txt", "file nodefile absent", "file nodefile present"), "file nodefile"},
		"the boot rule left":                {replace("adopt/clean/after.txt", "file bootrule absent", "file bootrule present"), "file bootrule"},
		"the way back left enabled":         {replace("adopt/cut-step8/after.txt", "backunit disabled", "backunit enabled"), "want it not enabled"},
		"the path unit left":                {replace("adopt/node-moved/after.txt", "path inactive", "path active"), "ctrlz-firewall.path is"},
		"a backup timer never started":      {replace("adopt/clean/after.txt", "timer ctrlz-backup-wal.timer\n", ""), "ctrlz-backup-wal.timer of the release"},
		"a timer not back after the reboot": {replace("adopt/reboot-adopted/before.txt", "current ", "timer ctrlz-adopt-cleanup.timer\ncurrent "), "running timers"},
		"a count that is not there":         {replace("adopt/clean/before.txt", "ch a 100", "ch a "), "proves nothing"},
		"a probe that missed a reboot":      {replace("adopt/reboot-reverted/probe.tsv", "2\tnone", "2\told"), "never closed"},
		"an adopted reboot unseen":          {replace("adopt/reboot-adopted/probe.tsv", "2\tnone", "2\tnew"), "did not see the reboot"},
		"a cut that did not cut":            {replace("adopt/cut-step5/facts.txt", "power_cut=yes", "power_cut=no"), "power_cut is"},
		"the new secrets not listed":        {replace("adopt/clean/facts.txt", "new_secrets_listed=40", "new_secrets_listed=0"), "not listed for the sweep"},
		"a case that did not run":           {func(f map[string]string) { delete(f, "adopt/path-unit/facts.txt") }, "facts.txt cannot be read"},
		// What the owner's users and nodes see.
		"an answer lost":          {replace("adopt/cut-step10/dns.tsv", "NOERROR\t"+adoptBlocked, "FAIL\t-"), "lost or changed"},
		"a blocked name answered": {replace("adopt/clean/dns.tsv", "NOERROR\t"+adoptBlocked, "NOERROR\t"+adoptAllowed), "lost or changed"},
		"an allowed name refused": {replace("adopt/node-moved/dns.tsv", "NOERROR\t"+adoptAllowed, "REFUSED\t-"), "lost or changed"},
		"a protocol never asked":  {dropLines(t, "adopt/clean/dns.tsv", 0, "\tnode2\tdot\tok\t"), "node2 dot ok was never asked"},
		"DoH never asked":         {dropLines(t, "adopt/clean/dns.tsv", 0, "\tnode1\tdoh\tblk\t"), "node1 doh blk was never asked"},
		"DoH no longer answered": {func(f map[string]string) {
			lines := strings.Split(f["adopt/clean/dns.tsv"], "\n")
			for i, l := range lines {
				if strings.Contains(l, "\tnode2\tdoh\t") {
					lines[i] = l[:strings.Index(l, "NOERROR")] + "FAIL\t-"
				}
			}
			f["adopt/clean/dns.tsv"] = strings.Join(lines, "\n")
		}, "the first node2 doh"},
		"a stream that stopped": {dropLines(t, "adopt/clean/dns.tsv", 3, "\tnode1\tplain\tblk\t"), "node1 plain blk was asked from"},
		"a stream that stood still": {func(f map[string]string) {
			for _, q := range []string{"q3-node1-dot-", "q4-node1-dot-"} {
				dropLines(t, "adopt/clean/dns.tsv", 0, "\tok\t"+q)(f)
			}
		}, "node1 dot ok was not asked for"},
		"no names asked":             {func(f map[string]string) { delete(f, "adopt/path-unit/dns.tsv") }, "dns.tsv cannot be read"},
		"a window over the limit":    {replace("adopt/cut-step8/probe.tsv", "3\told", "1400\told"), "closed for 1399 s"},
		"a reboot over ten minutes":  {replace("adopt/reboot-adopted/probe.tsv", "60\tnew", "700\tnew"), "closed for 698 s"},
		"an adopted panel closed":    {replace("adopt/second-start/probe.tsv", "3\tnew", "40\tnew"), "closed for 38 s"},
		"a unit left failed":         {replace("adopt/clean/after.txt", "backunit disabled", "failed ctrlz-adopt-job.service\nbackunit disabled"), "as failed"},
		"docker.socket left failed":  {replace("adopt/cut-step8/after.txt", "docker.socket active", "docker.socket failed"), "docker.socket is"},
		"the release secret unread":  {replace("adopt/migrate-fails/facts.txt", "release_secret=listed", "release_secret=missing"), "release_secret is"},
		"the old session ended":      {replace("adopt/clean/login.tsv", "session_before\t200", "session_before\t401"), "from before the case"},
		"a session too old to judge": {replace("adopt/clean/login.tsv", "\t900\n", "\t9000\n"), "s old"},
		"the old password refused":   {replace("adopt/app-unhealthy/login.tsv", "password\t200\tmfa_required", "password\t401\t-"), "sign-in step password"},
		"TOTP no longer asked":       {replace("adopt/clean/login.tsv", "mfa_required", "authenticated"), "sign-in step password"},
		"the old TOTP refused":       {replace("adopt/clean/login.tsv", "totp\t200\tauthenticated", "totp\t401\t-"), "sign-in step totp"},
		"the admin locked out":       {replace("adopt/clean/login.tsv", "admin\t200\tok", "admin\t401\tfail"), "sign-in step admin"},
		"a query never stored":       {dropLines(t, "adopt/clean/ch.tsv", 0, "q3-node2-plain-clean.ok"), "never reached ClickHouse"},
		"a query stored twice":       {replace("adopt/app-unhealthy/ch.tsv", "1111\t1", "1111\t2"), "counted twice"},
		"another tenant's row":       {replace("adopt/clean/ch.tsv", "000000001111\t1", "000000002222\t1"), "stored for the tenants"},
		"the rows of a seeded tenant": {func(f map[string]string) {
			f["adopt/clean/ch.tsv"] = strings.ReplaceAll(f["adopt/clean/ch.tsv"], "00000000-0000-7000-8000-000000001111", adoptSeeded[0])
		}, "stored for the tenants"},
		"the way back not looked at": {func(f map[string]string) { delete(f, "adopt/app-unhealthy/login.tsv") }, "login.tsv cannot be read"},
		"a node without the rule":    {replace("adopt/clean/policy.tsv", "after\tNOERROR\t"+adoptBlocked, "after\tNOERROR\t"+adoptAllowed), "did not take the new rule"},
		"a rule slow to arrive":      {replace("adopt/app-unhealthy/policy.tsv", "\t12\n", "\t200\n"), "answer by the new rule"},
		"a rule already there":       {replace("adopt/clean/policy.tsv", "before\tNOERROR\t"+adoptAllowed, "before\tNOERROR\t"+adoptBlocked), "proves nothing about the change"},
		"a node with no time source": {dropLines(t, "adopt/clean/time.tsv", 0, "node2\tsource"), "node2 does not take its time"},
		"a source not selected":      {replace("adopt/clean/time.tsv", "^\t*", "^\t?"), "node1 does not take its time"},
		"a source never reached":     {replace("adopt/app-unhealthy/time.tsv", "\t6\t17\t", "\t6\t0\t"), "node1 does not take its time"},
		"another time source":        {replace("adopt/clean/time.tsv", "*\t"+adoptPanel, "*\t10.77.0.99"), "node1 does not take its time"},
		"a second time source": {func(f map[string]string) {
			f["adopt/clean/time.tsv"] += "node1\tsource\t^\t+\t10.77.0.99\t10\t6\t17\t3\t0\t0\t0\n"
		}, "node1 does not take its time"},
		"time not authenticated": {replace("adopt/clean/time.tsv", "\tNTS\t", "\t-\t"), "node1 does not authenticate"},
		"no key exchange":        {replace("adopt/clean/time.tsv", "\tNTS\t1\t", "\tNTS\t0\t"), "node1 made no new key exchange"},
		"an old key exchange":    {replace("adopt/app-unhealthy/time.tsv", "\t256\t4\t", "\t256\t4000\t"), "node1 made no new key exchange"},
		"no cookie left":         {replace("adopt/clean/time.tsv", "\t8\t100", "\t0\t100"), "node1 made no new key exchange"},
	} {
		if got := strings.Join(judge(c.edit), "\n"); !strings.Contains(got, c.want) {
			t.Errorf("%s: the judge does not say %q:\n%s", name, c.want, got)
		}
	}
}

const adoptSource = `set -Eeuo pipefail
SCENARIO=adopt
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-adopt.sh"
`

// A power cut is made only while the run stands at the armed step: with no hold the case fails and the machine is left alone,
// for a cut at a random point would be judged as the step's.
func TestAdoptNoPowerCutWithoutTheHold(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
for f in adopt_begin adopt_prepare adopt_tool adopt_wait adopt_end adopt_fact wait_ssh vm_start; do eval "$f() { :; }"; done
vm_kill() { echo CUT; }
ag() { [ "$2" != wait-held ]; }
rc=0; adopt_power_cut cut-step5 cp 5 "" || rc=$?
echo "rc=$rc"
ag() { :; }; vm() { echo 1; }
adopt_power_cut cut-step5 cp 5 ""
`)
	if before, after, ok := strings.Cut(out, "rc=1"); !ok || strings.Contains(before, "CUT") || !strings.Contains(after, "CUT") {
		t.Errorf("want no cut and a failed case without the hold, and a cut with it:\n%s", out)
	}
}

func TestAdoptProbeNamesWhoAnswered(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
date() { echo 7; }
for answer in $'adoptlab stand-in\n\n200' $'<html>\n200' $'bad\n502' $'\n000' ''; do
  ( curl() { printf '%s' "$answer"; [ -n "$answer" ]; }
    sleep() { exit 0; }
    script=$(probe_script)
    set -- panel.localhost 10.77.0.10
    eval "$script" )
done
echo "full=$(image_full somedb:18.7@sha256:ab) $(image_full vendor/cache:8@sha256:cd)"
`)
	want := "7\told\n7\tnew\n7\terr\n7\tnone\n7\tnone\nfull=docker.io/library/somedb@sha256:ab docker.io/vendor/cache@sha256:cd"
	if got := strings.TrimSpace(strings.ReplaceAll(out, "\r", "")); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The boot id says whether the power was cut, the secrets of both directories reach the sweep's list and no log, and a layout that
// failed still lists them.
func TestAdoptPowerCutAndSecrets(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
for f in adopt_begin adopt_prepare adopt_tool adopt_wait adopt_end adopt_settle wait_ssh vm_start vm_kill sleep put_guest vm_put; do eval "$f() { :; }"; done
adopt_fact() { echo "fact $1=$2"; }
ag() { case $2 in secrets) echo "a-secret-value-of-${3##*ctrlz/}-$3" ;; old-layout) return 7 ;; esac; }
vm() { cat >/dev/null 2>&1 </dev/null; echo same; }
: >"$WORK/secrets.list"
adopt_power_cut cut-step5 cp 5 ""
vm() { n=$((${n:-0} + 1)); echo "$n" >>"$WORK/ids"; wc -l <"$WORK/ids"; }
adopt_power_cut cut-step5 cp 5 ""
ag() { case $2 in secrets) echo "the-old-secret-of-the-panel" ;; old-layout) return 7 ;; esac; }
vm() { :; }
REL="$WORK"; mkdir -p "$WORK/inputs/debs"
rc=0; adopt_old_layout >/dev/null 2>&1 || rc=$?
echo "layout=$rc"
echo "listed=$(wc -l <"$WORK/secrets.list" | tr -d ' ')"
`)
	out = strings.ReplaceAll(out, "\r", "")
	for _, want := range []string{"fact power_cut=no", "fact power_cut=yes", "layout=7", "listed=2"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "secret-value") || strings.Contains(out, "secret-of-the") {
		t.Errorf("a secret value is printed:\n%s", out)
	}
}

// The guest's wait for a hold ends when the run has ended, and the old tree has one commit hash wherever it is made: the runner
// labels the images with it and the panel machine looks for that label.
func TestAdoptGuest(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
ADOPT_GUEST_SOURCE=yes
. "$LABDIR/adopt-guest.sh"
RUN="$WORK/run"; mkdir -p "$RUN" "$WORK/tree"
sleep() { :; }
echo a >"$WORK/tree/f"
echo "one=$(old_commit "$WORK/tree" "$WORK/r1")"
command sleep 1
echo "two=$(old_commit "$WORK/tree" "$WORK/r2")"
echo "files=$(git -C "$WORK/r1" ls-tree --name-only old)"
rc=0; cmd_wait_held 100 || rc=$?; echo "ended=$rc"
: >"$RUN/holding"; rc=0; cmd_wait_held 100 || rc=$?; echo "held=$rc"
`)
	var one, two string
	for _, l := range strings.Fields(out) {
		if v, ok := strings.CutPrefix(l, "one="); ok {
			one = v
		}
		if v, ok := strings.CutPrefix(l, "two="); ok {
			two = v
		}
	}
	if len(one) != 40 || one != two {
		t.Errorf("the old commit is %q and then %q", one, two)
	}
	if !strings.Contains(out, "files=f") {
		t.Errorf("the old commit does not hold the tree:\n%s", out)
	}
	if !strings.Contains(out, "ended=1") || !strings.Contains(out, "held=0") {
		t.Errorf("the wait for a hold:\n%s", out)
	}
}

// The guest stops with its reason when a loaded image cannot be found by the compose file's name, and its wait for health ends
// only when every service is healthy and the way back stood down.
func TestAdoptGuestImagesAndSettle(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
ADOPT_GUEST_SOURCE=yes
. "$LABDIR/adopt-guest.sh"
P="$WORK/pack"
pack() { mkdir -p "$P/images"; : >"$P/built.tar"; echo "pg:1@sha256:ab docker.io/library/pg@sha256:ab" >"$P/images/1.ref"; printf cut >"$P/images/1.tar"; }
store=overlay2 found=1 broken=0
docker() {
  case "$1 $2" in
    "info --format") echo "$store" ;;
    "image inspect") [ "$found" = 1 ] ;;
    "ps -q") echo c1 ;;
    "inspect --format") echo "running $health" ;;
  esac
}
ctr() { case "$*" in *"images ls"*) echo other-name ;; *) echo "ctr $*" >>"$WORK/ctr"; [ "$broken" = 0 ] ;; esac; }
load() { pack; rc=0; (set -e; load_images "$P") 2>&1 || rc=$?; echo "$1=$rc"; }
load classic
store=io.containerd.snapshotter.v1; load named
grep -c -- '--digests --base-name docker.io/library/pg ' "$WORK/ctr"
found=0; load missed
found=1 broken=1; load unimported
broken=0
systemctl() { echo "$back"; }
sleep() { SECONDS=$((SECONDS + 100)); }
for c in "healthy disabled" "starting disabled" "healthy enabled"; do
  read -r health back <<<"$c"
  rc=0; cmd_settle 300 2>&1 || rc=$?; echo "settle-$health-$back=$rc"
done
`)
	out = strings.ReplaceAll(out, "\r", "")
	for _, want := range []string{"containerd image store", "classic=1", "named=0", "\n1\n", "pg:1@sha256:ab does not resolve", "other-name", "missed=1",
		"the import of pg:1@sha256:ab failed; its archive holds 3 bytes, last entries: ", "unimported=1",
		"settle-healthy-disabled=0", "settle-starting-disabled=1", "settle-healthy-enabled=1"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

func adoptTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// An image archive is checked where it is made: a cut or empty one is written again, at most three times and never silently,
// and then the run stops with the reference, the size and the last entries, which is where the cut shows. Catches: an archive
// that only fails on the panel machine as "unrecognized image format", a repeat nobody hears of, a fourth try, and an archive
// that lists well and lacks what an import needs.
func TestAdoptImageExportIsChecked(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
# Relative paths: GNU tar reads a drive letter as a host name.
cd "$WORK"
mkdir -p img/blobs
head -c 4096 /dev/zero >img/blobs/b
: >img/index.json; : >img/manifest.json; : >img/oci-layout
tar -C img -cf whole.tar blobs index.json manifest.json oci-layout
tar -C img -cf short.tar blobs index.json
head -c 3000 whole.tar >cut.tar
: >empty.tar
for f in whole short cut empty none; do rc=0; adopt_tar_whole $f.tar || rc=$?; echo "$f=$rc"; done
# The exporter writes what the list says, one archive a call.
ctr() { local a=("$@") next; next=$(head -n 1 plan); sed -i 1d plan; cp "$next.tar" "${a[-2]}"; }
try() { rc=0; (adopt_export out.tar docker.io/library/pg@sha256:ab) 2>&1 || rc=$?; echo "$1=$rc left=$(wc -l <plan)"; }
printf 'whole\n' >plan; try first
printf 'cut\nwhole\n' >plan; try second
printf 'empty\nshort\ncut\nwhole\n' >plan; try never
`)
	out = strings.ReplaceAll(out, "\r", "")
	for _, want := range []string{"whole=0\n", "short=1\n", "cut=1\n", "empty=1\n", "none=1\n",
		"first=0 left=0", "docker.io/library/pg@sha256:ab is not a whole archive (try 1 of 3): 3000 bytes, last entries: ", "second=0 left=0",
		"(try 3 of 3): 3000 bytes", "docker.io/library/pg@sha256:ab was never a whole archive: 3000 bytes", "never=1 left=1"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "is not a whole archive"); n != 4 {
		t.Errorf("%d repeats are logged, want the one of the second export and the three of the last:\n%s", n, out)
	}
}
