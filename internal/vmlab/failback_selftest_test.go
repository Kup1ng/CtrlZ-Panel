package vmlab

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/zone"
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

// The hub writes a node's row once in 30 s, so right after a connection is cut the row still holds a Heartbeat that came
// before, whatever was cut. Here 40001 carries the Control stream, 40002 the uploads and 40003 the transfers: the first leaves
// one more write and then silence, the second lets the node take the entry 10 s after the change, the third holds it.
//
// Mutations caught: the hold believed on a fresh row and a lag (it took the Control stream in that run, so F3 had no peer's
// view and node1 never took the answer), believed on the first write after the change, or on two writes of any distance.
func TestFailbackHoldIsBelievedOnlyOnALaterHeartbeat(t *testing.T) {
	_, work, _ := runBash(t, heldStubs()+`fault_ports() { echo 40001 40002 40003; }
fault_drop() { read -r _ _ _ CUT _ <<<"$2"; echo "cut $CUT" >>"$WORK/calls"; }
fault_heal() { CUT=; }
fault_change() { CHANGE=$CLOCK; }
fault_field() {
  local seen=$((CHANGE - 20)) lag=1
  if [ "$CLOCK" -ge $((CHANGE + 3)) ]; then
    seen=$((CHANGE + 1))
    [ "$CUT" = 40001 ] || seen=$((seen + 30 * ((CLOCK - CHANGE - 1) / 30)))
  fi
  [ "$CUT" != 40002 ] || [ "$seen" -lt $((CHANGE + 10)) ] || lag=0
  case $2 in *last_heartbeat_at*) echo "@$seen" ;; *applied_seq_lag*) echo "$lag" ;; esac
}
fault_hold node2
echo "held $CUT" >>"$WORK/calls"
`)
	want := []string{"cut 40001", "cut 40002", "cut 40003", "held 40003"}
	if got := readCalls(work); !slices.Equal(got, want) {
		t.Errorf("the hold went %q, want %q", got, want)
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
