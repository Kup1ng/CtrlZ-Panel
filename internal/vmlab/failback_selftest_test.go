package vmlab

import (
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
)

// What the first run of `failback` that reached its end showed wrong in the steps themselves (GitHub run 52783373328): each
// test here is one of those faults, over stubs for the panel and the machines.

// heldStubs bring the real functions of faultlib.sh back over a clock that only a sleep moves.
func heldStubs() string {
	return clusterStubs("failback") + `. "$LABDIR/faultlib.sh"
CLOCK=1800000000 CUT= CHANGE=0
now() { echo "$CLOCK"; }
sleep() { CLOCK=$((CLOCK + $1)); }
`
}

// The hub writes a node's row once in 30 s, so right after a change the row still holds a Heartbeat that came before. Three
// nodes here: 1 has lost its Control stream, so one more write and then silence; 2 takes the entry 10 s after the change;
// 3 is held.
//
// Mutations caught: the hold believed on a fresh row and a lag (it took the Control stream in that run, so F3 had no peer's
// view and node1 never took the answer), believed on the first write after the change, or on two writes of any distance.
func TestFailbackHoldIsBelievedOnlyOnALaterHeartbeat(t *testing.T) {
	out, _, _ := runBash(t, heldStubs()+`fault_field() {
  local seen=$((CHANGE - 20)) lag=1
  if [ "$CLOCK" -ge $((CHANGE + 3)) ]; then
    seen=$((CHANGE + 1))
    [ "$CUT" = 1 ] || seen=$((seen + 30 * ((CLOCK - CHANGE - 1) / 30)))
  fi
  [ "$CUT" != 2 ] || [ "$seen" -lt $((CHANGE + 10)) ] || lag=0
  case $2 in *last_heartbeat_at*) echo "@$seen" ;; *applied_seq_lag*) echo "$lag" ;; esac
}
for CUT in 1 2 3; do
  CHANGE=$CLOCK
  if fault_held node2; then echo "node $CUT: held"; else echo "node $CUT: no"; fi
done
`)
	for _, want := range []string{
		"node 1: no", "node 2: no", "node 3: held",
		// What a hold that failed saw: every row it read.
		"node2: the row was written: Heartbeat @1800000001, lag 1",
		"no Heartbeat came",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output has no %q:\n%s", want, out)
		}
	}
}

// hubModel is a node's three connections to the hub as `fault_hold` sees them, over the real helper: 40001 carries Control,
// 40002 the uploads, and 40003 the transfers, which the hub closes 60 s after their last stream ended (BUSY is the end of
// the fetch in hand). The node takes a change when it holds the transfers' connection or may dial one.
func hubModel() string {
	return heldStubs() + `UPLOADS=1 SYN=pass LAG=0 BUSY=$((CLOCK - 5))
open() { [ "$CLOCK" -lt $((BUSY + 60)) ]; }
vm() {
  case "$*" in
    *"ss -Htnpoi"*) echo "socket details of $1" ;;
    *"ss -Htn "*)
      printf '0 0 10.77.0.12:40001 10.77.0.10:9443\n'
      [ "$UPLOADS" = 0 ] || printf '0 0 10.77.0.12:40002 10.77.0.10:9443\n'
      ! open || printf '0 0 [::ffff:10.77.0.12]:40003 [::ffff:10.77.0.10]:9443\n' ;;
  esac
}
fault_drop() { shift; printf 'drop %s\n' "$@" >>"$WORK/calls"; SYN=dropped; }
fault_heal() { SYN=pass LAG=0 UPLOADS=1; }
fault_change() {
  local t=closed
  ! open || t=open
  echo "change, transfers' connection $t" >>"$WORK/calls"
  if [ "$SYN" = dropped ] && [ "$t" = closed ]; then LAG=1; else LAG=0 BUSY=$CLOCK; fi
}
fault_field() {
  case $2 in
    *last_heartbeat_at*) echo "@$((CLOCK - CLOCK % 30))" ;;
    *applied_seq_lag*) echo "$LAG" ;;
  esac
}
`
}

// Only new connections are dropped, and the change is made once the transfers' connection is gone, whichever way it stayed:
// used a moment ago, in a long fetch, or with the uploads' connection down, when two connections say nothing.
//
// Mutations caught: the packets of one listed port dropped instead (run 52858312551 took Control and then the uploads'), a
// change made while the transfers' connection is open, a wait on the count alone, and a wait on the time alone.
func TestFailbackHoldWaitsOutTheTransfersConnection(t *testing.T) {
	for name, state := range map[string]string{
		"used a moment ago": "",
		"in a long fetch":   "BUSY=$((CLOCK + 120))\n",
		"uploads down":      "UPLOADS=0\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, work, outDir := runBash(t, hubModel()+state+"hold() { fault_hold node2; }\nrun_step hold soft hold\n")
			want := []string{"drop output tcp dport 9443 tcp flags & (syn | ack) == syn", "change, transfers' connection closed"}
			if got := readCalls(work); !slices.Equal(got, want) {
				t.Errorf("the hold went %q, want %q\n%s", got, want, out)
			}
			if log := mustRead(t, filepath.Join(outDir, "steps", "hold.log")); !strings.Contains(log, "node2 is held on the old entry") {
				t.Errorf("the step's log:\n%s", log)
			}
		})
	}
}

// A hold that does not hold says in the step's log what each try saw: the ports, the rows and their lag, and the agent's own
// connections. A node that is behind before anything is dropped is not on the old entry by this helper's doing.
//
// Mutations caught: the failure said in one line alone, and a hold tried, and believed, on a node that was behind already.
func TestFailbackHoldSaysWhatEachTrySaw(t *testing.T) {
	_, work, outDir := runBash(t, hubModel()+`fault_change() { echo change >>"$WORK/calls"; }
hold() { fault_hold node2; }
run_step hold soft hold
LAG=1
fault_heal() { :; }
run_step behind soft hold
`)
	if got := readCalls(work); len(got) != 6 {
		t.Errorf("three tries of the first hold and none of the second: %q", got)
	}
	log := mustRead(t, filepath.Join(outDir, "steps", "hold.log"))
	for want, n := range map[string]int{
		"new connections are dropped, and it is connected from ports 40001 40002": 3,
		"socket details of node2": 6,
		", lag 0":                 6,
		"node2 could not be held so that it fell behind while it sent Heartbeats": 1,
	} {
		if got := strings.Count(log, want); got < n {
			t.Errorf("%q is %d times in the step's log, want %d:\n%s", want, got, n, log)
		}
	}
	if log := mustRead(t, filepath.Join(outDir, "steps", "behind.log")); !strings.Contains(log, ".applied_seq_lag of node2 did not become 0") {
		t.Errorf("a node behind already:\n%s", log)
	}
	for _, r := range tsvRows(mustRead(t, filepath.Join(outDir, "steps.tsv"))) {
		if r[1] != "fail" {
			t.Errorf("the step %s ended %s", r[0], r[1])
		}
	}
}

// The wait for the transfers' connection is that of the hub that closes it.
//
// Mutation caught: the hub's idle time raised past what the lab waits, which would make a change leak past every hold.
func TestFailbackHoldWaitsLongerThanTheHubKeepsAnIdleConnection(t *testing.T) {
	out, _, _ := runBash(t, `. "$LABDIR/faultlib.sh"
echo "$FAULT_QUIET_SECONDS $FAULT_CLOSE_SECONDS"
`)
	var quiet, most int
	if _, err := fmt.Sscan(out, &quiet, &most); err != nil {
		t.Fatalf("%q: %v", out, err)
	}
	idle := hubnet.NewServer(http.NotFoundHandler(), nil, slog.Default()).IdleTimeout
	if idle <= 0 || time.Duration(quiet)*time.Second <= idle || most <= quiet {
		t.Errorf("the lab waits %d s, at most %d s, for a connection the hub closes after %v", quiet, most, idle)
	}
}

// Every case starts from its own pair, before anything else it does.
//
// Mutation caught: a case that starts on what an earlier one left (run 52858312551: `replace` waited 600 s for a node3 that
// `planned` had not made the primary).
func TestFailbackEveryCaseStartsFromItsOwnPair(t *testing.T) {
	for fn, want := range map[string]string{
		"step_fb_planned": "want node1 node2", "step_fb_replace": "want node3 node2", "step_fb_flapping": "want node1 node2",
		"step_fb_drain": "want node1 node2", "step_fb_rollout_kill": "want node1 node2", "step_fb_switch": "want node1 node2",
	} {
		t.Run(fn, func(t *testing.T) {
			_, work, _ := runBash(t, clusterStubs("failback")+`fb_want_pair() { echo "want $1 $2" >>"$WORK/calls"; return 1; }
for f in fault_home fault_start fault_clients fault_clients_clear fault_wait_zone fault_flap_wait fault_hold; do
  eval "$f() { echo $f >>\"\$WORK/calls\"; }"
done
run_step case soft `+fn+"\n")
			if got := readCalls(work); !slices.Equal(got, []string{want}) {
				t.Errorf("%s did %q, want %q alone", fn, got, want)
			}
		})
	}
}

// `planned` fails at its hold, before it changes the pair. `replace` then makes the pair it starts from itself, on machines
// that are up with no cut left, and its own result is its own.
//
// Mutations caught: the pair left as it was found, changed with a cut still in place, or changed when it is already right.
func TestFailbackAFailedCaseDoesNotDecideTheNext(t *testing.T) {
	_, work, outDir := runBash(t, clusterStubs("failback")+`state_set pair "n1 n2"
fb_global_pair() { state_get pair; }
fb_pair() {
  state_set pair "$(state_get "node_id_$1") $(state_get "node_id_$2")"
  echo "pair $1 $2" >>"$WORK/calls"
}
fault_heal() { [ "$1" != node2 ] || echo "heal $1" >>"$WORK/calls"; }
fault_wait_zone() {
  [ "$1 $2" != "node3 node3" ] || [ "$(state_get pair)" = "n3 n2" ] || { log "node3 is not the primary"; return 1; }
}
fault_hold() {
  [ -e "$WORK/held" ] || { : >"$WORK/held"; return 1; }
}
fault_behind_watch() { :; }
run_step planned soft step_fb_planned
: >"$WORK/calls"
run_step replace soft step_fb_replace
`)
	ended := map[string]string{}
	for _, r := range tsvRows(mustRead(t, filepath.Join(outDir, "steps.tsv"))) {
		ended[r[0]] = r[1]
	}
	if ended["planned"] != "fail" || ended["replace"] != "ok" {
		t.Fatalf("the steps ended %v:\n%s", ended, mustRead(t, filepath.Join(outDir, "steps", "replace.log")))
	}
	calls := readCalls(work)
	healed, made := slices.Index(calls, "heal node2"), slices.Index(calls, "pair node3 node2")
	if healed < 0 || made < healed || !slices.Contains(calls, "pair node1 node2") {
		t.Errorf("the calls of replace: %q", calls)
	}
	if log := mustRead(t, filepath.Join(outDir, "steps", "replace.log")); !strings.Contains(log, "the global pair is not (node3, node2)") {
		t.Errorf("the log does not say that the pair was changed:\n%s", log)
	}
	// The pair is right: nothing is changed.
	_, work, _ = runBash(t, clusterStubs("failback")+`fb_global_pair() { echo "n1 n2"; }
fb_pair() { echo "pair $1 $2" >>"$WORK/calls"; }
: >"$WORK/calls"
fb_want_pair node1 node2
`)
	if got := readCalls(work); !slices.Equal(got, []string{""}) {
		t.Errorf("a pair that was right: %q", got)
	}
}

// The compiler appends the pair's entry some seconds after the request, so right after it every node reports a lag of 0
// against the old head. Here the entry is in the log 8 s after the change and node3 applies it 40 s after.
//
// Mutations caught: the pair believed on a lag of 0 alone, on the head of one node only, a node that never takes the entry
// passed over, and the pair changed when the head before it is not known.
func TestFailbackPairIsInForceOnlyPastTheOldHead(t *testing.T) {
	model := heldStubs() + `fault_machines() { :; }
fb_global_pair() { echo "n1 n2"; }
PUT= APPLY3=40 READ=ok
fb_pair() { PUT=$CLOCK; echo "pair $1 $2" >>"$WORK/calls"; }
fault_field() {
  local head=41 applied=41 after=20 old
  [ "$1" != node3 ] || after=$APPLY3
  if [ -n "$PUT" ]; then
    [ "$CLOCK" -lt $((PUT + 8)) ] || head=42
    [ "$CLOCK" -lt $((PUT + after)) ] || applied=42
  fi
  case $2 in
    '.config_head // empty') [ "$READ" != ok ] || echo "$head" ;;
    .applied_seq_lag) echo $((head - applied)) ;;
    '.config_head > '*' and .applied_seq_lag == 0')
      old=${2#'.config_head > '}
      if [ "$head" -gt "${old%% *}" ] && [ "$applied" = "$head" ]; then echo true; else echo false; fi ;;
  esac
}
`
	out, work, _ := runBash(t, model+`if fb_want_pair node3 node2; then echo "in force after $((CLOCK - PUT)) s"; fi`+"\n")
	m := regexp.MustCompile(`in force after (\d+) s`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("the pair was not put in force:\n%s", out)
	}
	if after, _ := strconv.Atoi(m[1]); after < 40 || after > 60 {
		t.Errorf("returned %d s after the change, node3 applies it after 40 s", after)
	}
	if got := readCalls(work); !slices.Contains(got, "pair node3 node2") {
		t.Errorf("the calls: %q", got)
	}
	out, _, _ = runBash(t, model+`APPLY3=100000; if fb_want_pair node3 node2; then echo passed; else echo refused; fi`+"\n")
	if !strings.Contains(out, "refused") {
		t.Errorf("a node that never took the pair:\n%s", out)
	}
	out, work, _ = runBash(t, model+`: >"$WORK/calls"; READ=no; if fb_want_pair node3 node2; then echo passed; else echo refused; fi`+"\n")
	if got := readCalls(work); !strings.Contains(out, "refused") || !slices.Equal(got, []string{""}) {
		t.Errorf("without the head before the change: %q\n%s", got, out)
	}
}

// The old primary's drain is over 360 s after it began, and the judge holds the first `done` to 460 s. Here each round of the
// held node takes 25 s, as on a slow runner.
//
// Mutation caught: the drain read once, after the last round, which was then 700 s after the change on a drain that had ended
// in time.
func TestFailbackPlannedReadsTheDrainWhileItRuns(t *testing.T) {
	_, _, outDir := runBash(t, clusterStubs("failback")+fakeClockStubs+`CHANGED=
fb_want_pair() { :; }
api_ok() { [ "$1" != PUT ] || CHANGED=$CLOCK; echo '{}'; }
fault_behind_watch() { sleep $((25 * $3)); }
fault_field() {
  case $2 in
    *drain_state*) if [ -n "$CHANGED" ] && [ $((CLOCK - CHANGED)) -ge 362 ]; then echo done; else echo draining; fi ;;
  esac
}
run_step planned soft step_fb_planned
`)
	marks, p := parseMarks(mustRead(t, filepath.Join(outDir, "fault", "marks.tsv")))
	facts, fp := parseFacts(mustRead(t, filepath.Join(outDir, "fault", "facts.tsv")))
	if len(p) != 0 || len(fp) != 0 {
		t.Fatal(p, fp)
	}
	key := evidenceKey{"planned", 1}
	judged := false
	for _, c := range failbackCases() {
		for _, cl := range c.Clauses {
			if c.Name != key.Case || cl.Fact != "old_drain" {
				continue
			}
			judged = true
			for _, problem := range judgeClause(c.Name, cl, marks[key], facts[key], nil) {
				t.Error(problem)
			}
		}
	}
	if !judged {
		t.Fatal("planned has no clause over old_drain")
	}
}

// A held node's row is up to 40 s old between two writes, and a node whose Control stream is gone stays older.
//
// Mutations caught: an age of 20 s (the facts `behind` then read `no` every other time of a node that was held all through),
// no limit on the age, and a node that has taken every entry read as behind.
func TestFailbackBehindReadsTheRowAtItsPace(t *testing.T) {
	out, _, _ := runBash(t, heldStubs()+`fault_field() { case $2 in *last_heartbeat_at*) echo "@$((CLOCK - AGE))" ;; *applied_seq_lag*) echo "$LAG" ;; esac; }
for v in "1 1" "40 1" "60 1" "5 0"; do
  read -r AGE LAG <<<"$v"
  printf '%s:%s ' "$AGE" "$(fault_behind node2)"
done
`)
	if want := "1:yes 40:yes 60:no 5:no "; !strings.Contains(out, want) {
		t.Errorf("behind read %q, want %q", out, want)
	}
}

// A second withdrawal would be made while the dns of node1 is down, and a clause that says there was none needs readings from
// the start of that outage on.
//
// Mutation caught: the outage waited out before the first reading, which left 30.8 s with no fact in that run.
func TestFailbackThirdOutageIsReadWhileItRuns(t *testing.T) {
	_, work, _ := runBash(t, clusterStubs("failback")+`fault_flapped() { echo no; }
fault_alert_new() { ev_fact "$1" "$2" "$3" no; [ "$3" != second_withdrawal ] || : >"$WORK/read"; }
fb_dns_down() {
  local i
  tail -n 1 "$OUT/fault/marks.tsv" | grep -q "$(printf '\tdown3\t')" || return 0
  for ((i = 0; i < 100; i++)); do
    [ ! -e "$WORK/read" ] || { echo "read during the outage" >"$WORK/calls"; return 0; }
    command sleep 0.1
  done
  echo "read only after the outage" >"$WORK/calls"
}
step_fb_flapping
`)
	if got := readCalls(work); !slices.Equal(got, []string{"read during the outage"}) {
		t.Errorf("the third outage: %q", got)
	}
}

// `replace` judges every new client from the pair change on. They hold the dead node3's address until the answer they cached
// has expired, so the change waits for that after the zone has moved; the hold that follows may take any time.
//
// Mutation caught: the pair changed 10 s after the hold, when clients still asked the dead node (new DoQ, 0.9 s after).
func TestFailbackReplaceChangesThePairAfterTheClientsMoved(t *testing.T) {
	_, work, outDir := runBash(t, clusterStubs("failback")+fakeClockStubs+`admin_fresh() { :; }
fb_want_pair() { :; }
fault_wait_zone() { [ "$1 $2" != "node1 node2" ] || echo "$CLOCK" >"$WORK/calls"; }
run_step replace soft step_fb_replace
`)
	marks, p := parseMarks(mustRead(t, filepath.Join(outDir, "fault", "marks.tsv")))
	changed, ok := marks[evidenceKey{"replace", 1}]["replace"]
	calls := readCalls(work)
	if len(p) != 0 || !ok || len(calls) != 1 {
		t.Fatalf("no mark or no wait: %v %v %q", marks, p, calls)
	}
	moved, err := strconv.ParseFloat(calls[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	// The TTL and one query of a client that was asked just before it ran out.
	if want := float64(zone.HostTTL + 10); changed-moved < want {
		t.Errorf("the pair changed %.0f s after the zone had moved, want at least %.0f", changed-moved, want)
	}
}

// A machine that runs no node takes its clock from the emulated CMOS clock, in whole seconds, and nothing in the lab corrects
// it. Here it is 30 s behind the host, far more than the round trips of a loaded Windows machine can hide.
//
// Mutations caught: the clock not set, set by the offset with the wrong sign, and a time source of the machine left on.
func TestScriptClockOfTheClientIsSetToTheHosts(t *testing.T) {
	_, work, outDir := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
export SKEW="$WORK/skew"
echo -30 >"$SKEW"
cat >"$WORK/machine.sh" <<'EOF'
date() {
  if [ "$1" = -s ]; then
    awk -v to="${2#@}" -v now="$(command date +%s.%N)" 'BEGIN { printf "%.6f\n", to - now }' >"$SKEW"
    return
  fi
  command date +%s.%N | awk -v s="$(cat "$SKEW")" '{ printf "%.6f\n", $1 + s }'
}
timedatectl() { echo "$*" >>"$SKEW.ntp"; }
EOF
vm() { shift; bash -c ". '$WORK/machine.sh'; $1"; }
vms() { shift; { cat "$WORK/machine.sh"; cat; } | bash -s -- "$@"; }
clock_sync client
ev_offset kill 1 client
`)
	facts, p := parseFacts(mustRead(t, filepath.Join(outDir, "fault", "facts.tsv")))
	rs := facts[evidenceKey{"kill", 1}]["offset_client"]
	if len(p) != 0 || len(rs) != 1 {
		t.Fatalf("the offset after the step: %v %v", rs, p)
	}
	v, err := strconv.ParseFloat(rs[0].Value, 64)
	if err != nil || v < -5 || v > 5 {
		t.Errorf("the client is %q s from the host after the step, it was -30", rs[0].Value)
	}
	if got := mustRead(t, filepath.Join(work, "skew.ntp")); strings.TrimSpace(got) != "set-ntp false" {
		t.Errorf("the client's own time source: %q", got)
	}
}

// The panel's API can fail to answer the first reading. Here the connection cut is the Control stream: the row still holds its
// old write, takes one last write of a Heartbeat sent before the cut, and then nothing. A node whose row cannot be read at all
// is not held either.
//
// Mutations caught: the row read once before the wait, so that the old row counts as the first write after the change and the
// last one as the second, and a hold believed with no reading to compare with.
func TestFailbackHoldNeedsTheRowAsItStoodBefore(t *testing.T) {
	out, _, _ := runBash(t, heldStubs()+`CHANGE=$CLOCK
fault_field() {
  case $2 in
    *last_heartbeat_at*)
      if [ ! -e "$WORK/failed" ]; then : >"$WORK/failed"; return 0; fi
      if [ "$CLOCK" -ge $((CHANGE + 10)) ]; then echo "@$CHANGE"; else echo "@$((CHANGE - 30))"; fi ;;
    *) echo 1 ;;
  esac
}
if fault_held node2; then echo first-read-lost:held; else echo first-read-lost:no; fi
fault_field() { case $2 in *applied_seq_lag*) echo 1 ;; esac; }
if fault_held node2; then echo never-read:held; else echo never-read:no; fi
`)
	for _, want := range []string{"first-read-lost:no", "never-read:no"} {
		if !strings.Contains(out, want) {
			t.Errorf("the hold read %q, want %q", out, want)
		}
	}
}
