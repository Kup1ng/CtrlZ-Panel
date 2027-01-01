package vmlab

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const fcSource = `set -Eeuo pipefail
SCENARIO=firstcat
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-firstcat.sh"
`

var (
	// The three ways the scenario types a line with the words of the night: the line is quoted, or one bare word.
	reFcLine = regexp.MustCompile(`(?:\bfc_panel|\bfc_word (?:"[^"]*"|[a-z0-9_-]+)|\bfc_node (?:"\$r"|node[12]|"\$1")) ("[^"]*"|[a-z_]+)`)
	reFcWord = regexp.MustCompile(`(?m)^([a-z_]+)\(\)`)
)

// Every command the lab types on a server comes from the words file, and every word of that file is typed by the lab: a word
// the lab never types was never rehearsed, and a line of its own beside the words is a command the night does not have.
//
// Mutations that fail it: a step that names a word that is not there (`night_verfy`), a word of the night that no step types,
// and a command of the night written into the lab's scripts by hand.
func TestFirstCatTypesExactlyTheWordsOfTheNight(t *testing.T) {
	own := code(readScript(t, "steps-firstcat.sh") + "\n" + readScript(t, "firstcatlib.sh"))
	var words []string
	for _, m := range reFcWord.FindAllStringSubmatch(nightWords(t), -1) {
		words = append(words, m[1])
	}
	typed := map[string]bool{}
	for _, m := range reFcLine.FindAllStringSubmatch(own, -1) {
		for _, piece := range regexp.MustCompile(`;|&&`).Split(strings.Trim(m[1], `"`), -1) {
			f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(piece), "typed_run "))
			// A variable is the whole line FC_PANEL_STATE; dig and sha256sum only look.
			if len(f) == 0 || strings.HasPrefix(f[0], "$") || f[0] == "dig" || f[0] == "sha256sum" {
				continue
			}
			if !slices.Contains(words, f[0]) {
				t.Errorf("the lab types %q, which is no word of the night", f[0])
			}
			typed[f[0]] = true
		}
	}
	for _, w := range words {
		if w != "db" && !typed[w] {
			t.Errorf("the lab never types %s, so the night would type it unrehearsed", w)
		}
	}
	for _, by := range []string{"ctrlz bundle", "ctrlz doctor", "backup run base", "/root/firstcat-aside", "chown 65532", "chmod 0700 /srv/ctrlz/inbox",
		"chmod 0750", "systemctl restart ctrlz-agent", "systemctl restart ctrlz-dns", "nohup timeout"} {
		if strings.Contains(own, by) {
			t.Errorf("a command of the night is written into the lab's scripts by hand: %q", by)
		}
	}
}

// A line goes to the panel with the words in the shell and the lab's addresses and names, as the night's shell has them.
//
// Mutations: D1 and D2 swapped or not exported, the names split, the words file not sourced, typed_run not carried, and a
// reading of the panel's state that is not shell.
func TestFirstCatTypesALineWithTheWordsInTheShell(t *testing.T) {
	out, _, _ := runBash(t, fcSource+`
vms() { shift; bash -s -- "$@"; }
RD=$WORK
cp "$LABDIR/../night/firstcat.sh" "$WORK/firstcat.sh"
DNS_IP[node1]=192.0.2.1 DNS_IP[node2]=192.0.2.2
fc_panel 'printf "d=%s,%s\nnames=%s\n" "$D1" "$D2" "$NAMES"; type -t names probe_start reading_stop aside_drop; typed_run true && echo typed'
bash -n <<<"$FC_PANEL_STATE" && echo state=shell
`)
	want := "d=192.0.2.1,192.0.2.2\nnames=x.blk.vmlab-faults.com ok.vmlab-faults.com svc.vmlab-faults.com gov.vmlab-faults.com red.vmlab-faults.com\n" +
		"function\nfunction\nfunction\nfunction\ntyped\nstate=shell\n"
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// A case begins only in the state it needs: every fact of that state is wanted, and each one wrong or missing ends the step.
//
// Mutations: a fact that fc_begin no longer holds, and a comparison that takes a missing fact for the wanted one.
func TestFirstCatBeginsACaseOnlyInItsState(t *testing.T) {
	out, _, _ := runBash(t, fcSource+`
fc_case() { ADOPT_CASE=$1; mkdir -p "$OUT/adopt/$1"; : >"$OUT/adopt/$1/facts.txt"; }
fc_state() { cat "$WORK/state.facts" >>"$OUT/adopt/$ADOPT_CASE/facts.txt"; }
{
  printf 'start_%s\n' current=- inbox_files=0 'hold_inbox=root:65532 750' hold_rights=0 hold_classes_on=0
  for r in node1 node2; do printf 'start_%s_version=-\nstart_%s_answers=%s\n' "$r" "$r" "$(fc_want before)"; done
} >"$WORK/good.facts"
# The step runs as run_step runs it, with errexit and outside any condition, which bash would drop it in.
begins() { set +e; (set -e; fc_begin night - before) 2>/dev/null; rc=$?; set -e; }
cp "$WORK/good.facts" "$WORK/state.facts"
begins
echo good=$rc
n=$(wc -l <"$WORK/good.facts")
for i in $(seq "$n"); do
  sed "${i}s/=.*/=other/" "$WORK/good.facts" >"$WORK/state.facts"
  begins
  [ "$rc" != 0 ] || echo "wrong line $i passed"
  sed "${i}d" "$WORK/good.facts" >"$WORK/state.facts"
  begins
  [ "$rc" != 0 ] || echo "missing line $i passed"
done
echo lines=$n
`)
	if out != "good=0\nlines=9\n" {
		t.Errorf("got:\n%s", out)
	}
}

// The states a node answers in, and the round with no catalogue that the series starts after.
//
// Mutations: a kind left out of a state or given the other state's answer, a lost answer read as an address, and a round of
// fewer than the thirty streams taken for a whole one.
func TestFirstCatReadsWhatTheNodesAnswer(t *testing.T) {
	out, _, _ := runBash(t, fcSource+`
for s in before after added; do echo "$s=$(fc_want $s)"; done
adopt_ask() {
  case $2 in
    *.blk.* | *.svc.*) printf 'NOERROR\t0.0.0.0' ;;
    *.ok.*) printf 'NOERROR\t11.78.0.1' ;;
    *.gov.*) printf 'FAIL\t-' ;;
    *.red.*) printf 'NOERROR\t192.0.2.10' ;;
  esac
}
echo "answers=$(fc_answers node1)"
round() {
  local n p k a
  for n in node1 node2; do
    for p in plain dot doh; do
      for k in blk ok svc gov red; do
        a=11.78.0.1
        [ $k != blk ] || a=0.0.0.0
        printf '1\t%s\t%s\t%s\tname\tNOERROR\t%s\n' $n $p $k $a
      done
    done
  done
}
round | fc_dns_right && echo round=right
round | sed '30s/11.78.0.1/0.0.0.0/' | fc_dns_right || echo one-wrong=refused
round | head -n 29 | fc_dns_right || echo short=refused
`)
	want := "before=blk:0.0.0.0,ok:11.78.0.1,svc:11.78.0.1,gov:11.78.0.1,red:11.78.0.1\n" +
		"after=blk:0.0.0.0,ok:11.78.0.1,svc:0.0.0.0,gov:0.0.0.0,red:192.0.2.10\n" +
		"added=blk:0.0.0.0,ok:11.78.0.1,svc:0.0.0.0,gov:0.0.0.0,red:11.78.0.1\n" +
		"answers=blk:0.0.0.0,ok:11.78.0.1,svc:0.0.0.0,gov:FAIL,red:192.0.2.10\n" +
		"round=right\none-wrong=refused\nshort=refused\n"
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// The time between the nodes is read from the rows of the panel: from the first that shows the fallback on the version to the
// first that shows the primary on it, and no number when one of them never did.
//
// Mutations: the last row instead of the first, the two the other way round, and a node never seen read as zero.
func TestFirstCatTimesTheNodesApart(t *testing.T) {
	out, _, _ := runBash(t, fcSource+`
ADOPT_CASE=night
mkdir -p "$OUT/adopt/night"
printf '%s\n' '90|node1|-|80|1|f' '100|node2|7|99|1|f' '165|node1|7|160|1|f' '170|node2|7|169|1|f' '200|node1|7|199|1|f' >"$OUT/adopt/night/rollout.tsv"
echo "gap=$(fc_gap 7)"
echo "other=$(fc_gap 8)"
`)
	if out != "gap=65\nother=-\n" {
		t.Errorf("got:\n%s", out)
	}
}

// The wait for a new version gives back only one that is settled and is not the one before, and fails the step when none comes.
//
// Mutations: the old version or `-` taken for new, and a wait that succeeds when its time is out.
func TestFirstCatWaitsForANewSettledVersion(t *testing.T) {
	out, _, _ := runBash(t, fcSource+`
sleep() { :; }
fc_settled() { local v; v=$(head -n 1 "$WORK/reads"); sed -i 1d "$WORK/reads"; printf '%s' "${v:-4}"; }
printf '%s\n' 4 - 4 5 >"$WORK/reads"
echo "new=$(fc_wait_new 4 60)"
: >"$WORK/reads"
rc=0
fc_wait_new 4 0 >/dev/null 2>&1 || rc=$?
echo "none=$rc"
`)
	if out != "new=5\nnone=1\n" {
		t.Errorf("got:\n%s", out)
	}
}

// The step accepts the drift hash only for the list the judge holds it to: the two are one list, read from the report of
// `adopt prepare` as it is printed.
//
// Mutations: a column missing from fc_hold_drift or from fcHoldDrift, the report's indent or its carriage return kept, the
// lines after the hash read as rights, and a comparison that passes a list with one right more or one less.
func TestFirstCatStepReadsTheDriftListOfTheHold(t *testing.T) {
	report := "rights a clean database gives and the live one lacks (role | object | column | right):\r\n  " +
		strings.Join(fcHoldDrift, "\r\n  ") + "\r\ndrift sha256: " + fcTestSHA("9") + "\r\n  refused: drift_unaccepted\n"
	extra := strings.Replace(report, "drift sha256", "  ctrlz_worker | TABLE ctrlz.tenants | - | SELECT\ndrift sha256", 1)
	less := strings.Replace(report, "  "+fcHoldDrift[0]+"\r\n", "", 1)
	script := fcSource
	for name, text := range map[string]string{"good": report, "extra": extra, "less": less} {
		script += "cat >\"$WORK/" + name + "\" <<'EOT'\n" + text + "EOT\n"
	}
	script += `for n in good extra less; do
  if [ "$(fc_listed_drift "$WORK/$n")" = "$(fc_hold_drift)" ]; then echo "$n=same"; else echo "$n=differs"; fi
done
`
	out, _, _ := runBash(t, script)
	if want := "good=same\nextra=differs\nless=differs\n"; out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// "A file already in the inbox" (the night's word inbox_files), run by sh as at night over a made inbox: a release's copy is
// named only for a plain file of a bundle's name, a name the glob would skip is still listed, and no byte of a name that a
// terminal would obey is printed.
//
// Mutations: the name printed before the verdict or raw, the hex or length test of the name dropped, and the dot names left
// out of the loop.
func TestNightWordInboxFilesNamesOnlyAReleaseCopy(t *testing.T) {
	a, b := fcTestSHA("a"), fcTestSHA("b")
	out, work, _ := runBash(t, `set -eu
mkdir -p "$WORK/inbox" "$WORK/releases/1/bundles"
printf release >"$WORK/releases/1/bundles/node-1.ctrlz"
printf release >"$WORK/inbox/`+a+`.ctrlz"
printf other >"$WORK/inbox/`+b+`.ctrlz"
printf release >"$WORK/inbox/release.ctrlz"
: >"$WORK/inbox/$(printf '.planted\033[8m')"
sed -e "s,/srv/ctrlz/inbox,$WORK/inbox,g" -e "s,/opt/ctrlz/releases,$WORK/releases,g" "$LABDIR/../night/firstcat.sh" >"$WORK/words.sh"
sh -c '. "$1"; inbox_files' sh "$WORK/words.sh"
`)
	want := work + "/releases/1/bundles/node-1.ctrlz " + a + ".ctrlz\nUNKNOWN " + b + ".ctrlz\nUNKNOWN release.ctrlz\nUNKNOWN " + fcPlantedShown + "\n"
	if out != want {
		t.Errorf("got:\n%q\nwant:\n%q", out, want)
	}
}

// A listing of the inbox that did not happen is no empty inbox, and a log that could not be read holds no refusal. Each
// read is broken as a lost session or a container that is gone breaks it.
//
// Mutations: the exit status of the listing dropped (`[ -z "$(fc_panel inbox_empty)" ]`, `| wc -w`, `ls -A | wc -l`), and
// the worker's log piped into grep, whose `|| true` takes its failure too.
func TestFirstCatTakesNoFailedReadForAnEmptyOne(t *testing.T) {
	out, _, _ := runBash(t, fcSource+`
read_inbox() {
  echo "count=$(fc_inbox_count)"
  if fc_inbox_empty; then echo empty=yes; else echo empty=no; fi
}
fc_panel() { return 255; }
read_inbox
fc_panel() { :; }
read_inbox
fc_panel() { printf 'a.ctrlz\nb.ctrlz\n'; }
read_inbox
docker() { :; }
db() { :; }
ls() { return 2; }
eval "$FC_PANEL_STATE" 2>/dev/null | grep '^inbox_files='
ls() { :; }
eval "$FC_PANEL_STATE" 2>/dev/null | grep '^inbox_files='
unset -f ls
vms() { shift; bash -s -- "$@"; }
REL=$WORK
mkdir -p "$REL/firstcat"
: >"$REL/firstcat/expired.ctrlz"
docker() { case $1 in ps) echo c ;; logs) return 1 ;; esac; }
export -f docker
if fc_refusals 0 expired >/dev/null 2>&1; then echo log=read; else echo log=unread; fi
docker() { case $1 in ps) echo c ;; logs) echo other ;; esac; }
export -f docker
if fc_refusals 0 expired >/dev/null 2>&1; then echo log=read; else echo log=unread; fi
`)
	want := "count=unread\nempty=no\ncount=0\nempty=yes\ncount=2\nempty=no\ninbox_files=unread\ninbox_files=0\nlog=unread\nlog=read\n"
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// The panel's address joins the Endpoint by the claim link's own call, made on the panel from that address: Plain DNS is
// identified by claims alone (D82), so an address that is only authorized gets REFUSED from every node, which is what the
// first run of the lab saw.
//
// Mutations that fail it: the address given by /authorized-ips; the call made from another machine or without the claimed
// address as its source; the link on a command line or missing from secrets.list; a refused claim taken as one that holds.
func TestFirstCatClaimsThePanelsAddress(t *testing.T) {
	stub := fcSource + `
nf_customer() { printf '%s\n' "$*" >>"$WORK/calls"; echo '{"url":"https://verify.lab.test/c/claimlinktokenvalue"}'; }
jq() { sed -n 's/.*"url":"\([^"]*\)".*/\1/p'; }
vm() { printf '%s\n' "$*" >>"$WORK/argv"; cat >>"$WORK/stdin"; printf %s "$CODE"; }
if fc_claim ep1; then echo claimed; else echo refused; fi
`
	for code, want := range map[string]string{"204": "claimed", "403": "refused", "000": "refused"} {
		out, work, _ := runBash(t, "CODE="+code+"\n"+stub)
		if !strings.Contains(out, want) {
			t.Errorf("an answer %s: want %q in:\n%s", code, want, out)
		}
		read := func(name string) string {
			b, err := os.ReadFile(filepath.Join(work, name))
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		if got := read("calls"); got != "POST /endpoints/ep1/claim-link:rotate {}\n" {
			t.Errorf("the customer's calls are %q", got)
		}
		argv := read("argv")
		if !strings.HasPrefix(argv, "panel curl ") || !strings.Contains(argv, "--interface 11.77.0.50 ") {
			t.Errorf("the claim is not made on the panel from the claimed address: %s", argv)
		}
		if strings.Contains(argv, "claimlinktokenvalue") || read("stdin") != `{"link":"claimlinktokenvalue","confirm":true}` {
			t.Errorf("the link does not go on standard input alone: argv %s, stdin %s", argv, read("stdin"))
		}
		if !strings.Contains("\n"+read("secrets.list"), "\nclaimlinktokenvalue\n") {
			t.Error("the link is not on secrets.list")
		}
	}
	if strings.Contains(code(readScript(t, "steps-firstcat.sh")), "authorized-ips") {
		t.Error("the scenario authorizes an address, which identifies nobody on Plain DNS")
	}
}

// The panel is away only when its containers are gone. `stop` runs what ctrlz-panel.service runs at its stop, counts what is
// left while Docker still answers, and only then stops Docker; the case goes on only if the hub answered a node before and
// answers none after. `start` restarts the unit, which is active after an earlier one.
//
// Mutations: Docker stopped and nothing else (live-restore leaves every container running), the count asked after the daemon
// is gone or taken from what compose printed, a proof that is written and not held, and `start` of a unit that is active.
func TestFirstCatPanelIsAwayOnlyWithEveryContainerStopped(t *testing.T) {
	const stub = fcSource + `
ADOPT_CASE=x; mkdir -p "$OUT/adopt/x"
vms() { shift; bash -s -- "$@"; }
sh() { echo "sh $*" >>"$WORK/calls"; echo "Container ctrlz-hub-1 Stopped"; }
docker() { echo "docker $*" >>"$WORK/calls"; [ "${DOCKER_FAILS:-}" != 1 ] || return 1; for c in $LEFT; do echo "$c"; done; }
systemctl() { echo "systemctl $*" >>"$WORK/calls"; }
export -f sh docker systemctl
hub_port() { if grep -q '^systemctl stop' "$WORK/calls" 2>/dev/null; then echo "$AFTER"; else echo "$BEFORE"; fi; }
nf_client_time() { echo 100; }
`
	const away = stub + `
export WORK LEFT DOCKER_FAILS
set +e; (set -e; fc_panel_away) >/dev/null 2>&1; rc=$?; set -e
[ "$rc" = 0 ] && echo away || echo refused
cat "$OUT/adopt/x/facts.txt" 2>/dev/null || true
`
	const calls = "sh /opt/ctrlz/current/scripts/host-compose.sh stop\n" +
		"docker ps -q --filter label=com.docker.compose.project=ctrlz\n" +
		"systemctl stop docker.socket docker.service\n"
	facts := func(before, running, after string) string {
		return "away_hub_before=" + before + "\naway_running=" + running + "\naway_hub=" + after + "\naway_at=100\n"
	}
	for _, tc := range []struct{ name, env, want string }{
		{"every container stopped", "LEFT=; BEFORE=open; AFTER=closed", "away\n" + facts("open", "0", "closed")},
		{"two containers left running", "LEFT='a b'; BEFORE=open; AFTER=closed", "refused\n" + facts("open", "2", "closed")},
		{"the hub still answers", "LEFT=; BEFORE=open; AFTER=open", "refused\n" + facts("open", "0", "open")},
		{"a port that never answered", "LEFT=; BEFORE=closed; AFTER=closed", "refused\n" + facts("closed", "0", "closed")},
	} {
		out, work, _ := runBash(t, tc.env+"\n"+away)
		if out != tc.want {
			t.Errorf("%s: got:\n%s\nwant:\n%s", tc.name, out, tc.want)
		}
		b, err := os.ReadFile(filepath.Join(work, "calls"))
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != calls {
			t.Errorf("%s: the panel was stopped by:\n%s", tc.name, b)
		}
	}
	// A count that cannot be asked is not a count of none.
	out, _, _ := runBash(t, "LEFT=; BEFORE=open; AFTER=closed; DOCKER_FAILS=1\n"+away)
	if strings.HasPrefix(out, "away\n") || strings.Contains(out, "away_running=0") {
		t.Errorf("a docker that did not answer reads as no container:\n%s", out)
	}
	_, work, _ := runBash(t, stub+"export WORK\nfc_docker start\n")
	b, err := os.ReadFile(filepath.Join(work, "calls"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "systemctl start docker.socket docker.service\nsystemctl restart ctrlz-panel.service\n" {
		t.Errorf("the panel was brought back by:\n%s", b)
	}
}

// A case restarts a node only with the panel proven away, and its trap brings the panel back only when the step fails: a second
// start after a step that passed would restart the stack behind the state it has written, and the next case would see another
// worker.
//
// Mutations: the restart before the proof, the trap that runs on every exit, and a failed step that leaves the panel off.
func TestFirstCatRestartsANodeOnlyWithThePanelAway(t *testing.T) {
	const stub = fcSource + `
SC_NODES="node1 node2"
say() { echo "$*" >>"$WORK/calls"; }
state_get() { echo 1; }
fc_begin() { say begin; }
fc_put_words() { :; }
fc_panel_away() { say away; }
adopt_fact() { :; }
nf_client_time() { echo 100; }
nf_reboot() { say "reboot $1"; [ "${FAIL:-}" != 1 ]; }
fc_node() { say "node $1 $2"; [ "${FAIL:-}" != 1 ]; }
fc_wait_answers() { :; }
fc_word() { :; }
fc_panel_back() { say back; }
fc_state() { say "state $1"; }
fc_docker() { say "docker $1"; }
run() { set +e; (set -Eeuo pipefail; "$1") >/dev/null 2>&1; echo "rc=$?"; set -e; cat "$WORK/calls"; rm "$WORK/calls"; }
`
	for _, tc := range []struct{ name, env, step, want string }{
		{"restart-dns", "", "step_fc_restart_dns", "rc=0\nbegin\naway\nnode node2 dns_restart\nnode node1 dns_restart\nback\nstate end\n"},
		{"restart-node", "", "step_fc_restart_node", "rc=0\nbegin\naway\nreboot node2\nback\nstate end\n"},
		{"restart-dns failed", "FAIL=1", "step_fc_restart_dns", "rc=1\nbegin\naway\nnode node2 dns_restart\ndocker start\n"},
		{"restart-node failed", "FAIL=1", "step_fc_restart_node", "rc=1\nbegin\naway\nreboot node2\ndocker start\n"},
	} {
		out, _, _ := runBash(t, tc.env+"\n"+stub+"run "+tc.step+"\n")
		if out != tc.want {
			t.Errorf("%s: got:\n%s\nwant:\n%s", tc.name, out, tc.want)
		}
	}
}

// The case of the catalogue set aside reads the panel before anything is done, waits for the panel to show node2 without a
// catalogue, and names an open lag alert; both cases wait for the panel to name the version again before they read their end,
// and a row whose Heartbeat is from before the way back does not end that wait.
//
// Mutations: the first read dropped or made after the aside, a node already withdrawn taken as a start, the end read before
// the panel names the version, a row taken whatever its Heartbeat (or one of the very second of the way back), a wait that
// writes no seconds, and an alert that is not asked or not written.
func TestFirstCatReadsThePanelAroundTheAside(t *testing.T) {
	const stub = fcSource + `
say() { echo "$*" >>"$WORK/calls"; }
state_get() { echo 7; }
fc_begin() { ADOPT_CASE=$1; mkdir -p "$OUT/adopt/$1"; : >"$OUT/adopt/$1/facts.txt"; }
fc_put_words() { :; }
fc_node() { say "node $2"; }
fc_wait_answers() { :; }
fc_answers() { echo answers; }
fc_word() { :; }
fc_poll() { local i; shift; for i in 1 2 3 4; do "$@" && return 0; done; return 1; }
sleep() { :; }
fc_panel_time() { echo 50; }
fc_node_rows() {
  local v=7 hb=60
  if grep -q '^node aside$' "$WORK/calls" && ! grep -q '^node aside_end$' "$WORK/calls"; then v=-; fi
  # The first STALE reads after the way back find the row that was written before it.
  if grep -q '^node aside_end$' "$WORK/calls" && [ "$(grep -c '^panel 7 node2$' "$WORK/calls")" -le "${STALE:-0}" ]; then hb=50; fi
  printf '1|node1|7|%s|3|f\n1|node2|%s|%s|3|%s\n' "$hb" "$v" "$hb" "$WITHDRAWN"
}
eval "real_$(declare -f fc_nodes_name)"
fc_nodes_name() { say "panel $*"; real_fc_nodes_name "$@"; }
fc_alerts_of() { echo "$ALERTS"; }
adopt_session_before() { :; }
adopt_policy() { :; }
nf_client_time() { echo 100; }
nf_serving() { :; }
fc_damage() { echo 3; }
fc_state() { say "state $1"; }
run() { set +e; (set -Eeuo pipefail; "$1") >/dev/null 2>"$WORK/err"; echo "rc=$?"; set -e; cat "$WORK/calls"; rm "$WORK/calls"; }
`
	const aside = "panel 7 node1 node2\nnode aside\npanel - node2\npanel - node2\npanel - node2\npanel - node2\n" +
		"node aside_end\nnode aside_drop\npanel 7 node2\nstate end\n"
	const report = `grep -E '^(panel_named_s|node_lag_alert)=' "$OUT/adopt/$1/facts.txt" || true` + "\n"
	for _, tc := range []struct{ name, env, want string }{
		{"a good aside", "WITHDRAWN=f; ALERTS=0", "rc=0\n" + aside + "panel_named_s=0\n"},
		{"the lag alert open", "WITHDRAWN=f; ALERTS=1", "rc=0\n" + aside + "node_lag_alert=1\nnode_lag_alert=1\nnode_lag_alert=1\npanel_named_s=0\n"},
		// The trap of a failed step restarts the agent, which undoes nothing here.
		{"a node withdrawn before", "WITHDRAWN=t; ALERTS=0", "rc=1\npanel 7 node1 node2\nnode aside_end\n"},
		{"an old row at first", "WITHDRAWN=f; ALERTS=0; STALE=2",
			"rc=0\n" + strings.Replace(aside, "panel 7 node2\n", strings.Repeat("panel 7 node2\n", 3), 1) + "panel_named_s=0\n"},
	} {
		out, _, _ := runBash(t, tc.env+"\n"+stub+"run step_fc_aside\nset -- aside\n"+report)
		if out != tc.want {
			t.Errorf("%s: got:\n%s\nwant:\n%s", tc.name, out, tc.want)
		}
	}
	out, _, _ := runBash(t, "WITHDRAWN=f; ALERTS=0\n"+stub+"run step_fc_aside_damaged\nset -- aside-damaged\n"+report)
	want := "rc=0\nnode dns_restart\nnode node_log\nnode aside\nnode aside_end\nnode aside_drop\npanel 7 node2\nstate end\npanel_named_s=0\n"
	if out != want {
		t.Errorf("damaged tables: got:\n%s\nwant:\n%s", out, want)
	}
	// This case is short enough that the row still names the version from before the damage.
	out, _, _ = runBash(t, "WITHDRAWN=f; ALERTS=0; STALE=9\n"+stub+"run step_fc_aside_damaged\nset -- aside-damaged\n"+report)
	if !strings.HasPrefix(out, "rc=1\n") || strings.Contains(out, "state end") || strings.Contains(out, "panel_named_s") {
		t.Errorf("only an old row after the damaged tables: got:\n%s", out)
	}
}
