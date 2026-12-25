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
	snap := func(adopted bool) string {
		s := rows
		for _, svc := range adoptServices {
			image := "ctrlz/" + svc + ":dev"
			if adopted {
				image = "ctrlz/" + svc + ":1.0"
			}
			s += "container " + svc + " id-" + svc + " " + image + " running healthy\n"
		}
		s += "nft inet ctrlz_panel\nunit ctrlz-firewall.timer active\nunit ctrlz-acme-renew.timer active\nunit ctrlz-adopt-back.timer inactive\n"
		if adopted {
			return s + "current /opt/ctrlz/releases/1.0\n"
		}
		return s + "nft inet ctrlz\nunit ctrlz-firewall.service active\ntimer ctrlz-firewall.timer\ncurrent none\n"
	}
	facts := ""
	for k, v := range c.facts {
		facts += k + "=" + v + "\n"
	}
	facts += "peers=10.77.0.11 10.77.0.12 \ndocker_failed_at_boot=1\n"
	probe, result := "1\told\n2\tnone\n3\told\n", "reverted"
	if c.adopted {
		probe, result = "1\told\n2\tnone\n60\tnew\n", "adopted"
		if c.name != "clean" {
			probe = "2\tnone\n60\tnew\n"
		}
	}
	return map[string]string{
		"facts.txt": facts, "before.txt": snap(c.adopted && c.name != "clean"), "after.txt": snap(c.adopted), "probe.tsv": probe,
		"adopt.json": `{"result":"` + result + `","code":"` + c.code + `","step":` + strconv.Itoa(c.step) + `,"finished_at":"2026-12-25T00:00:00Z"}`,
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
		"a case that did not run":                  {func(f map[string]string) { delete(f, "adopt/path-unit/facts.txt") }, "facts.txt cannot be read"},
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
echo "full=$(image_full postgres:18.7@sha256:ab) $(image_full valkey/valkey:8@sha256:cd)"
`)
	want := "7\told\n7\tnew\n7\terr\n7\tnone\n7\tnone\nfull=docker.io/library/postgres@sha256:ab docker.io/valkey/valkey@sha256:cd"
	if got := strings.TrimSpace(strings.ReplaceAll(out, "\r", "")); got != want {
		t.Errorf("got %q, want %q", got, want)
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
