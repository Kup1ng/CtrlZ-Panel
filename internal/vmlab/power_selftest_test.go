package vmlab

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/zone"
)

// powerStubs runs step_power_off_primary of steps.sh over a hub whose flag of node1 is the file $WORK/flag. node2 cut off by
// the table makes node1 advertised, as F1 of node2 does, and a cut of node1's power withdraws it 20 s later.
const powerStubs = `set -Eeuo pipefail
SCENARIO=base
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
echo 1800000000 >"$WORK/clock"
now() { cat "$WORK/clock"; }
sleep() { local t; t=$(cat "$WORK/clock"); echo "$(( t + ${1%.*} ))" >"$WORK/clock"; }
log() { :; }
admin_relogin() { :; }
power_probe_loop() { :; }
wait_ssh() { :; }
state_set node_id_node1 n1
echo true >"$WORK/flag"
api() { cat "$WORK/flag"; }
jq() { cat; }
vms() {
  if grep -q 'policy accept; tcp dport' ; then
    echo "cut $1" >>"$WORK/calls"
    echo false >"$WORK/flag"
  else
    echo "heal $1" >>"$WORK/calls"
  fi
}
vm_kill() { echo "kill $1 $(cat "$WORK/flag")" >>"$WORK/calls"; echo true >"$WORK/flag"; }
vm_start() { echo "start $1" >>"$WORK/calls"; }
mkdir -p "$OUT/power"
step_power_off_primary
`

// TestPowerOffPrimaryCutsAnAdvertisedNode: a primary that F0 left withdrawn is brought into the answer by cutting its peer off,
// the peer is let back before the primary's power goes, and the file says what the flag was at the cut. Catches: a cut of a
// node that is already out of the answer, a peer left cut off (F1 of the primary then has no ready peer), and a flag read
// after the cut.
func TestPowerOffPrimaryCutsAnAdvertisedNode(t *testing.T) {
	_, work, outDir := runBash(t, powerStubs)
	want := []string{"cut node2", "heal node2", "kill node1 false", "start node1"}
	if got := readCalls(work); !slices.Equal(got, want) {
		t.Errorf("the step did %q, want %q", got, want)
	}
	b, err := os.ReadFile(filepath.Join(outDir, "power", "primary.f1"))
	if err != nil {
		t.Fatal(err)
	}
	f1 := strings.ReplaceAll(string(b), "\r\n", "\n")
	if !strings.HasPrefix(f1, "before\tfalse\nwithdrawn\t") {
		t.Errorf("primary.f1 reads %q", f1)
	}
}

// The counts of failover_flapping that judgeBaseAlerts accepts come here from the hub's own evaluator over the script's acts,
// not from the fake hub above, which has no flap rule: the new primary starts withdrawn (F0), node2's ports are shut until
// node1 is back, node1's power is cut within the flap window and comes back, and node2 is restarted. Both nodes report
// Isolated with no healthy path all the time, as in `base`.
//
// Mutations caught: a judge that refuses the flap alert or wants exactly one of them, and a change of the flap rule or of the
// rows under which the script's own failback no longer counts as one.
func TestBaseJudgeAcceptsTheAlertsTheHubRaisesOverTheScript(t *testing.T) {
	const up, shut, off = 0, 1, 2
	ids := [2]zone.NodeID{{1}, {2}}
	var build zone.BuildInput
	for i, id := range ids {
		build.Nodes = append(build.Nodes, zone.BuildNode{ID: slices.Clone(id[:]), DNSIP: []byte{93, 184, 216, byte(10 + i)}, Slot: uint32(i + 1)})
	}
	pair := zone.PairID{9}
	build.Global = pair[:]
	build.Pairs = []zone.BuildPair{{ID: pair[:], Primary: ids[0][:], Fallback: ids[1][:]}}
	table, err := zone.Build(build)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name          string
		reboot, flaps int // seconds node2 is off in the step reboot
	}{{"node2 seen dead in its reboot", 60, 2}, {"node2 back before the hub saw it dead", 5, 1}} {
		now := time.Unix(1_800_000_000, 0)
		hub, err := zone.NewEvaluator(now, table, &zone.Table{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var state [2]int
		flaps, withdrawnAlerted := 0, map[zone.NodeID]bool{}
		note := func(outs []zone.Output, err error) {
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range outs {
				for _, a := range o.Event.Alerts {
					switch a.Kind {
					case zone.AlertFlapping:
						flaps++ // no params.key: one row each, never merged (store.HubAlert)
					case zone.AlertWithdrawal:
						withdrawnAlerted[a.Node] = true
					}
				}
			}
		}
		note(hub.Start(now, nil))
		second := func() {
			now = now.Add(time.Second)
			if now.Unix()%5 == 0 {
				for i, id := range ids {
					peer := ids[1-i]
					if state[i] != off {
						hub.Heartbeat(now, id, zone.Report{Isolated: true, Paths: []bool{false},
							Peers: []zone.PeerEntry{{Node: peer, Known: true, Down: state[1-i] != up}}})
					}
					hub.ProbeRound(now, id, state[i] == up, state[i] == up)
				}
			}
			note(hub.Tick(now, nil, nil))
		}
		run := func(seconds int) {
			for range seconds {
				second()
			}
		}
		until := func(what string, i int, withdrawn bool) {
			for range 120 {
				if hub.Columns(ids[i]).Withdrawn == withdrawn {
					return
				}
				second()
			}
			t.Fatalf("%s: %s did not happen", c.name, what)
		}
		run(60)
		if !hub.Columns(ids[0]).Withdrawn {
			t.Fatalf("%s: the new primary is not withdrawn, so the script would have nothing to bring back", c.name)
		}
		state[1] = shut // advertise_primary
		until("node1 back in the answer", 0, false)
		state[1] = up
		run(60)
		state[0] = off // power_case
		until("the withdrawal of node1", 0, true)
		run(150)
		state[0] = up
		run(300)
		state[1] = off // step_reboot
		run(c.reboot)
		state[1] = up
		run(120)
		open := 0
		for id := range withdrawnAlerted {
			if hub.Columns(id).Withdrawn { // the alert of a node ends with its withdrawal (hubfail withdrawals)
				open++
			}
		}
		if flaps != c.flaps {
			t.Errorf("%s: the hub raised failover_flapping %d times, want %d", c.name, flaps, c.flaps)
		}
		rows := [][]string{{"failover_flapping", strconv.Itoa(flaps)}, {"failover_withdrawal", strconv.Itoa(open)}, {"node_cannot_resolve", "2"}}
		if p := judgeBaseAlerts(rows, 2); len(p) != 0 {
			t.Errorf("%s: the judge refuses the hub's own alerts %q: %v", c.name, rows, p)
		}
	}
}
