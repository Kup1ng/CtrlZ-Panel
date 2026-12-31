package vmlab

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The step files of the three-node scenarios over stubs: what only a machine or the panel can do is answered here, and the
// marks, facts and series the judge reads must all come out. It says nothing about times: the judge's own tests do.

// clusterStubs sources the scripts of one scenario and answers for its machines. The waits on the cluster are answered at
// once; the functions that record are the real ones.
func clusterStubs(word string) string {
	return `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-` + word + `.sh"
state_set fault_host_1 aaaaaaaaaaaaaaaaaaaaaaaaaa.dns.lab.test
state_set fault_host_2 bbbbbbbbbbbbbbbbbbbbbbbbbb.dns.lab.test
state_set fault_path_1 /tokenone
state_set fault_path_2 /tokentwo
state_set fault_profile_1 p1
state_set node_id_node1 n1
state_set node_id_node2 n2
state_set node_id_node3 n3
sleep() { :; }
next() { local n; n=$(( $(state_get "seq_$1") + 1 )); state_set "seq_$1" "$n"; echo "$n"; }
vm() {
  case "$*" in
    *"nft -f"*) cat >/dev/null ;;
    *"nft list table"*) echo 1 ;;
    *"is-active ctrlz-unbound"*) echo inactive ;;
    *"is-active"*) echo active ;;
    *"faulttool addrs"*) printf '198.41.0.4\n2001:503:ba3e::2:30\n' ;;
    *"cat $RD/series-"*) printf '1700000001.000\tnew\tdoh\t10.77.0.111\tblocked\tNOERROR\t0.0.0.0\t1\n' ;;
  esac
}
vms() { cat >/dev/null; }
vm_kill() { state_set panel_off 1; }
vm_start() { state_set panel_off 0; }
panel_healthy() { [ "$(state_get panel_off)" = 1 ] && echo 0 || echo 1; }
wait_ssh() { :; }
admin_relogin() { :; }
admin_fresh() { :; }
api() { echo 200 >"$WORK/api.code"; echo '{}'; }
api_ok() { echo '{}'; }
# A jq that reads what is piped to it: one that ends without reading fails the pipeline under pipefail by chance.
jq() {
  case "$1" in -cnR) cat >/dev/null ;; -*n*) ;; *) [ -f "${@: -1}" ] || cat >/dev/null ;; esac
  next jq
}
ev_offset() { ev_fact "$1" "$2" "offset_$3" 0.001; }
fault_field() {
  case $2 in
    *applied_seq*) next seq ;;
    *config_head*) echo 1 ;;
    *dns_flap_until*) echo - ;;
    *) echo false ;;
  esac
}
fault_heartbeat() { :; }
fault_force_back() { :; }
fault_wait_zone() { :; }
fault_wait_field() { :; }
fault_flap_wait() { echo "flap_wait $1" >>"$WORK/calls"; }
`
}

// runClusterSteps runs the step functions of a scenario and holds what they wrote to the table of its cases: every mark, every
// fact and every series that a clause names. It returns the directory the run wrote to.
func runClusterSteps(t *testing.T, s scenario, stubs string, steps map[string]string) {
	t.Helper()
	script := stubs
	for _, name := range s.Steps {
		if fn := steps[name]; fn != "" {
			script += fmt.Sprintf("run_step %s soft %s\n", name, fn)
		}
	}
	for _, c := range s.Cases {
		if steps[c.Name] == "" {
			t.Fatalf("the case %s has no step in this test", c.Name)
		}
	}
	_, _, outDir := runBash(t, script)
	read := func(rel string) string {
		b, _ := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		return string(b)
	}
	for _, r := range tsvRows(read("steps.tsv")) {
		if len(r) < 2 || r[1] != "ok" {
			t.Errorf("the step %s ended %s:\n%s", r[0], r[1], read("steps/"+r[0]+".log"))
		}
	}
	marks, p := parseMarks(read(fileMarks))
	if len(p) != 0 {
		t.Errorf("the marks: %v", p)
	}
	facts, p := parseFacts(read(fileFacts))
	if len(p) != 0 {
		t.Errorf("the facts: %v", p)
	}
	for _, c := range s.Cases {
		if slices.ContainsFunc(c.Clauses, func(cl clause) bool { return cl.onSeries() }) && read(seriesFile(c.Name)) == "" {
			t.Errorf("%s: no series was fetched", c.Name)
		}
		for run := 1; run <= c.Runs; run++ {
			k := evidenceKey{c.Name, run}
			for _, m := range c.Machines {
				if len(facts[k]["offset_"+m]) == 0 {
					t.Errorf("%s run %d: no clock offset of %s", c.Name, run, m)
				}
			}
			for _, cl := range c.Clauses {
				for _, m := range []string{cl.From, cl.To} {
					if _, ok := marks[k][m]; m != "" && !ok {
						t.Errorf("%s run %d, %s: no step marks %s", c.Name, run, cl.Name, m)
					}
				}
				if cl.Fact == "" {
					continue
				}
				rs := facts[k][cl.Fact]
				if len(rs) == 0 || slices.ContainsFunc(rs, func(r reading) bool { return r.Value == unread }) {
					t.Errorf("%s run %d, %s: the fact %s was read as %v", c.Name, run, cl.Name, cl.Fact, rs)
				}
				if cl.Kind == changes && (len(rs) < 2 || rs[0].At >= marks[k][cl.From] || rs[len(rs)-1].At < marks[k][cl.From]) {
					t.Errorf("%s run %d, %s: %s is not read both before and after %s", c.Name, run, cl.Name, cl.Fact, cl.From)
				}
			}
		}
	}
}

type clusterPlanStream struct {
	Client, Question, Proto, Server, Name, SNI, Path string
	Resolve, Held, Slow                              bool
}

func readHostPlan(t *testing.T, word string) (ns []string, streams []clusterPlanStream) {
	t.Helper()
	_, _, outDir := runBash(t, clusterStubs(word)+`fault_hostplan $'-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----' >"$OUT/hosts.json"`)
	b, err := os.ReadFile(filepath.Join(outDir, "hosts.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		CA      string
		NS      []string
		Streams []clusterPlanStream
	}
	if err := json.Unmarshal(b, &plan); err != nil {
		t.Fatalf("the plan is no JSON: %v\n%s", err, b)
	}
	return plan.NS, plan.Streams
}

// judgedStreams holds every series clause of a scenario to a stream of the plan.
func judgedStreams(t *testing.T, cases []evidenceCase, streams []clusterPlanStream) {
	t.Helper()
	for _, c := range cases {
		for _, cl := range c.Clauses {
			if !cl.onSeries() {
				continue
			}
			if !slices.ContainsFunc(streams, func(s clusterPlanStream) bool {
				a := cl.Ask
				a.Server = "" // the server of a resolved stream is what the clause judges
				return a.picks(question{Client: s.Client, Proto: s.Proto, Name: s.Question})
			}) {
				t.Errorf("%s/%s judges %+v, which no stream of the plan asks", c.Name, cl.Name, cl.Ask)
			}
		}
	}
}

// Catches: a clause about a stream the hostname clients never ask, a plan the client tool refuses, the two customers asking
// the same names, and a zone stream that asks another node than the clause says.
func TestHostPlanAsksEveryStreamTheClusterTablesJudge(t *testing.T) {
	ns, streams := readHostPlan(t, "failover")
	if want := []string{clusterNode1, clusterNode2, clusterNode3}; !slices.Equal(ns, want) {
		t.Errorf("the name servers are %v, want %v", ns, want)
	}
	names := map[string]string{}
	held, slow := 0, []string{}
	for i, s := range streams {
		if s.Client == "zone" {
			if s.Resolve || s.Server != map[string]string{"n1": clusterNode1, "n2": clusterNode2, "n3": clusterNode3}[s.Question] {
				t.Errorf("stream %d does not ask its node: %+v", i, s)
			}
			continue
		}
		if !s.Resolve || s.Server != "" || !strings.HasSuffix(s.SNI, ".dns.lab.test") || (s.Proto == "doh") != strings.HasPrefix(s.Path, "/token") ||
			s.Held != (s.Client == "held" || s.Client == "slow") || s.Slow != (s.Client == "slow") || (s.Slow && s.Proto == "dot") {
			t.Errorf("stream %d: %+v", i, s)
		}
		if s.Client == "held" {
			held++
		}
		if s.Slow {
			slow = append(slow, s.Proto)
		}
		names[s.Client+" "+s.Question] = s.Name
	}
	if held != 6 || !slices.Equal(slow, []string{"doh", "doq"}) {
		t.Errorf("%d held streams and the slow ones %v, want DoH, DoT and DoQ for two names and slow DoH and DoQ", held, slow)
	}
	if names["new blocked"] != names["other allowed"] || names["new allowed"] != names["other blocked"] || names["new blocked"] == names["new allowed"] ||
		names["slow allowed"] != names["new allowed"] {
		t.Errorf("the names of the two customers: %v", names)
	}
	judgedStreams(t, failoverCases(), streams)
}

var failoverSteps = map[string]string{
	"dies-inside-s": "step_fo_dies_inside", "primary-off": "step_fo_primary_off", "dies-flapping": "step_fo_dies_flapping",
	"dies-held": "step_fo_dies_held", "unbound-stopped": "step_fo_unbound", "upstream-blocked": "step_fo_upstream",
	"path-cut": "step_fo_path", "both-cut": "step_fo_both", "panel-ports": "step_fo_panel_ports", "panel-cut": "step_fo_panel_cut",
	"dns-stopped": "step_fo_dns_stopped", "split-brain": "step_fo_split", "clock-ahead": "step_fo_clock",
	"panel-off-kill": "step_fo_panel_off_kill", "flooded-kill": "step_fo_flood",
}

// Catches: a mark, a fact or a series the judge of `failover` reads and no step writes, a case of ten runs that writes fewer,
// and a step that ends in a shell error before its case is over.
func TestFailoverStepsWriteWhatTheTableReads(t *testing.T) {
	s, ok := scenarios["failover"]
	if !ok {
		t.Fatal("failover is not registered")
	}
	stubs := clusterStubs("failover") + `FO_RUNS=10
fault_flapped() { echo no; }
fo_healthy() { if [ "$(next healthy)" = 1 ]; then echo true; else echo false; fi; }
fo_push() { echo 0123; }
fo_flood() { echo sent=1 failed=0; }
fo_udp_in() { echo $(( $(next udp) * 100000 )); }
`
	runClusterSteps(t, s, stubs, failoverSteps)
}

// Catches: a `down` mark read from the resolver page, which lags the node by up to 30 s, or made by an alert that was there
// before the cut; and held connections that a hold left on node1, so that no held clause of dies-held has a question to
// judge.
func TestFailoverDownIsTheHubsAlertAndAHoldReopensTheClients(t *testing.T) {
	for alerts, down := range map[string]bool{"2": true, "1": false} {
		steps := "step_fo_upstream\n"
		if down {
			steps += "step_fo_dies_held\n" // once is enough: it takes a minute on Windows
		}
		_, work, _ := runBash(t, clusterStubs("failover")+`
fo_healthy() { echo true; } # the resolver page has not caught up, all through
ev_mark() { echo "mark $1 $3" >>"$WORK/calls"; }
fault_start() { :; }
fault_collect() { :; }
fault_clients() { echo "clients $1" >>"$WORK/calls"; }
fault_request() { echo "$1 $2" >>"$WORK/calls"; }
fault_alerts() {
  if [ "$1" = node_cannot_resolve ] && grep -q '^mark upstream-blocked cut$' "$WORK/calls"; then echo `+alerts+`; else echo 1; fi
}
: >"$WORK/calls"
`+steps)
		calls := readCalls(work)
		if got := slices.Contains(calls, "mark upstream-blocked down"); got != down {
			t.Errorf("with %s alerts after the cut the mark down was made: %v", alerts, got)
		}
		hold, ready := slices.Index(calls, "hold node1"), slices.Index(calls, "mark dies-held ready")
		if down && (hold < 0 || ready < hold || !slices.Contains(calls[hold:ready], "clients dies-held")) {
			t.Errorf("no new clients between the hold and ready: %q", calls)
		}
	}
}

// Catches: a mark, a fact or a series the judge of `failback` reads and no step writes, and a step that ends in a shell error.
func TestFailbackStepsWriteWhatTheTableReads(t *testing.T) {
	s, ok := scenarios["failback"]
	if !ok {
		t.Fatal("failback is not registered")
	}
	_, streams := readHostPlan(t, "failback")
	judgedStreams(t, failbackCases(), streams)
	stubs := clusterStubs("failback") + `fault_flapped() { echo no; }
fault_hold() { :; } # TestFailbackHoldWaitsOutTheTransfersConnection
fault_behind() { echo yes; }
`
	runClusterSteps(t, s, stubs, map[string]string{"flapping": "step_fb_flapping", "drain": "step_fb_drain",
		"rollout-kill": "step_fb_rollout_kill", "replace": "step_fb_replace", "planned": "step_fb_planned", "switch": "step_fb_switch"})
}

// fakeClockStubs run the step files on a clock that only the stubs move: a sleep takes its length, a TOTP code 30 s (the
// longest wait for one) and a login two codes. The hub acts 2 s after a request is posted, refuses the first F6 after the
// second hold as not fit, and ends a drain 5 s after the node is advertised again. Sourcing the failover steps brings their
// functions and the real ones of faultlib.sh back; what needs a machine is then stubbed again.
const fakeClockStubs = `
. "$LABDIR/steps-failover.sh"
# Shell variables, and not state files: a step is one shell, its readings are subshells that inherit them, and a process for
# each reading would take minutes on Windows.
CLOCK=1800000000 OFF= ON= HELD=0 HOLDS=0 REFUSED=
now() { echo "$CLOCK"; }
sleep() { CLOCK=$((CLOCK + $1)); }
date() { case "$*" in +%s.%N) echo "$CLOCK.000000000" ;; +%s) echo "$CLOCK" ;; *) command date "$@" ;; esac; }
admin_fresh() { sleep 30; }
admin_relogin() { sleep 30; admin_fresh; }
jq() { if [ "$1" = -cn ]; then printf '{"kind":"%s"}\n' "$4"; else cat >/dev/null; echo x; fi; }
api_ok() { # METHOD PATH [BODY]; c is the case of the step that asks
  local kind=$1
  case "${3-}" in
    *'"hold"'*) kind=hold OFF=$((CLOCK + 2)) ON= HELD=1 HOLDS=$((HOLDS + 1)) ;;
    *'"release"'*) kind=release HELD=0 ;;
    *'"force_failback"'*)
      kind=force_failback
      if [ "$HOLDS" = 2 ] && [ -z "$REFUSED" ]; then REFUSED=1; else HELD=0 ON=$((CLOCK + 2)); fi ;;
  esac
  printf '%s\t%s\t%s\n' "${c-}" "$kind" "$CLOCK" >>"$OUT/requests.tsv"
  echo '{}'
}
fault_field() {
  local w=false d=none
  if [ -n "$OFF" ] && [ "$CLOCK" -ge "$OFF" ]; then
    if [ -z "$ON" ] || [ "$CLOCK" -lt "$ON" ]; then
      w=true d=draining
      [ $((CLOCK - OFF)) -lt 360 ] || d=done
    elif [ $((CLOCK - ON)) -lt 5 ]; then d=draining
    fi
  fi
  case $2 in
    *pair_peer_id*) echo n2 ;;
    *dns_withdrawn*) echo "$w" ;;
    *dns_hold*) if [ "$HELD" = 1 ]; then echo true; else echo false; fi ;;
    *drain_state*) echo "$d" ;;
  esac
}
fault_start() { :; }
fault_collect() { :; }
fault_clients() { :; }
fault_clients_clear() { :; }
fault_hold() { :; }
fault_behind_watch() { :; }
fault_caught_up() { :; }
fault_change() { :; }
fault_alerts() { echo 0; }
fault_wait_zone() { :; }
fault_node_off() { :; }
fault_node_on() { :; }
`

// The wait for a TOTP code may come before a request, never between a request and the mark that stands for it, nor between
// the last F6 of the drain test and the first reading after it. Catches: a mark stamped before its request (30 s of waiting
// counted into its bound), `back2` stamped before fault_force_back (over two minutes, so the drain "did not end in time" on a
// healthy panel), and a F6 the hub refused that is not asked again.
func TestNoTOTPWaitIsCountedIntoABoundOfTheHubsRequests(t *testing.T) {
	// The pair each case starts from is TestFailbackEveryCaseStartsFromItsOwnPair's: here a change of it would be counted
	// among the requests of the case.
	_, _, outDir := runBash(t, clusterStubs("failback")+fakeClockStubs+`fb_want_pair() { :; }
run_step planned soft step_fb_planned
run_step replace soft step_fb_replace
run_step drain soft step_fb_drain
run_step clock-ahead soft step_fo_clock
`)
	read := func(rel string) string {
		b, _ := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		return string(b)
	}
	steps := tsvRows(read("steps.tsv"))
	if len(steps) != 4 {
		t.Fatalf("the steps: %v", steps)
	}
	for _, r := range steps {
		if r[1] != "ok" {
			t.Fatalf("the step %s ended %s:\n%s", r[0], r[1], read("steps/"+r[0]+".log"))
		}
	}
	marks, p := parseMarks(read(fileMarks))
	if len(p) != 0 {
		t.Fatal(p)
	}
	posted := map[string][]float64{}
	for _, r := range tsvRows(read("requests.tsv")) {
		at, ok := parseTime(r[2])
		if !ok {
			t.Fatalf("a request without a time: %v", r)
		}
		posted[r[0]+" "+r[1]] = append(posted[r[0]+" "+r[1]], at)
	}
	for _, w := range []struct {
		c, mark, request string
		n                int     // which request of that kind, from 0; -1 is the last
		effect           float64 // how long after it the hub acted, where the mark must wait for that
	}{
		{"planned", "planned", "PUT", 0, 0},
		{"replace", "replace", "PUT", 0, 0},
		{"drain", "hold", "hold", 0, 0},
		{"drain", "hold2", "hold", 1, 0},
		{"drain", "back2", "force_failback", -1, 2},
		{"clock-ahead", "hold", "hold", 0, 0},
	} {
		at := posted[w.c+" "+w.request]
		n := w.n
		if n < 0 {
			n = len(at) - 1
		}
		m, ok := marks[evidenceKey{w.c, 1}][w.mark]
		if !ok || n < 0 || n >= len(at) {
			t.Errorf("%s: no mark %s, or no request %s: %v", w.c, w.mark, w.request, at)
			continue
		}
		if m < at[n]+w.effect {
			t.Errorf("%s: the mark %s is %.0f s before what it stands for", w.c, w.mark, at[n]+w.effect-m)
		}
	}

	facts, p := parseFacts(read(fileFacts))
	if len(p) != 0 {
		t.Fatal(p)
	}
	drain := evidenceKey{"drain", 1}
	judged := 0
	for _, c := range failbackCases() {
		for _, cl := range c.Clauses {
			if c.Name != drain.Case || cl.onSeries() {
				continue
			}
			judged++
			for _, problem := range judgeClause(c.Name, cl, marks[drain], facts[drain], nil) {
				t.Error(problem)
			}
		}
	}
	if judged != 4 {
		t.Errorf("%d clauses of the drain case read the node page, want the 4 this test was written for", judged)
	}
}
