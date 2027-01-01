package vmlab

import "time"

// The judge of the scenario `failback` (p6-ops 11.6.1): the failback test with flapping, the drain test and the membership
// rollout of SC 8a.10 over what scripts/vmlab/steps-failback.sh wrote.

// within is movesTo with the earliest moment a move may be seen.
func within(cl []clause, min time.Duration) []clause {
	for i := range cl {
		cl[i].Min = min
	}
	return cl
}

func failbackCases() []evidenceCase {
	const (
		back  = "SC 8a.10 failback and flapping"
		drain = "SC 8a.10 drain"
		l12   = "SC 8a.10 membership rollout (L12)"
	)
	client := []string{roleClient}
	s30, s32, s60, s75 := 30*time.Second, 32*time.Second, time.Minute, 75*time.Second
	held := window{"gone", "settled"}
	return []evidenceCase{
		// The new primary node3 takes the answer only by F3, and node1, which leaves, drains. The held node2 keeps its old
		// pair and answers node1 until the push withdraws it, then itself.
		{Name: "planned", Runs: 1, Machines: client, Clauses: clauses(
			stays(l12, window{"planned", "end"}, "behind_node2", "yes", 40*time.Second),
			zoneHolds(l12, window{"ready", "planned"}, "n2", noerror(clusterNode1)),
			zoneTurns(l12, window{"planned", "end"}, "n2", clusterNode2, 0, s32),
			zoneTurns(l12, window{"planned", "end"}, "n3", clusterNode3, 300*time.Second, 500*time.Second),
			zoneHolds(l12, window{"drained", "end"}, "n3", noerror(clusterNode3), noerror(clusterNode2)),
			becomes(l12, "old_drain", "done", "planned", 460*time.Second),
			clientsRight(l12, window{"planned", "end"}, "new"),
			clientsRight(l12, window{"planned", "end"}, "held"),
			// node1 leaves the pair and drains in this window.
			slowRight(l12, window{"planned", "end"}),
		)},
		{Name: "replace", Runs: 1, Machines: client, Clauses: clauses(
			stays(l12, window{"replace", "end"}, "behind_node2", "yes", 40*time.Second),
			// The held node keeps the fallback; the new primary node1 takes the answer only by F3 and keeps it.
			zoneHolds(l12, window{"ready", "end"}, "n2", noerror(clusterNode2)),
			zoneTurns(l12, window{"replace", "end"}, "n1", clusterNode1, 300*time.Second, 430*time.Second),
			clientsRight(l12, window{"replace", "end"}, "new"),
		)},
		{Name: "flapping", Runs: 1, Machines: client, Clauses: clauses(
			onServer(back, window{"ready", "blip"}, "new", clusterNode1),
			onServer(back, window{"ready", "blip"}, "held", clusterNode1),
			// 5 s: nothing happens.
			zoneHolds(back, window{"blip", "blip_end"}, "n2", noerror(clusterNode1)),
			stays(back, window{"blip", "blip_end"}, "blip_withdrawal", "no", 20*time.Second),
			zoneTurns(back, window{"kill", "gone"}, "n2", clusterNode2, 0, s32),
			// No failback before 300 s of eligibility, and no client query fails while the other node drains.
			zoneTurns(back, window{"up", "settled"}, "n2", clusterNode1, 300*time.Second, 420*time.Second),
			zoneTurns(back, window{"up", "settled"}, "n3", clusterNode1, 300*time.Second, 420*time.Second),
			clientsRight(back, held, "new"),
			clientsRight(back, held, "held"),
			within(movesTo(back, window{"up", "settled"}, "held", clusterNode1, 800*time.Second), 300*time.Second),
			becomes(back, "flapped_before", "no", "settled", s60),
			// Down 30 s within the hour: withdrawn once, flapping, and no failback although it is up for 600 s.
			zoneTurns(back, window{"down2", "down3"}, "n2", clusterNode2, 0, 40*time.Second),
			becomes(back, "withdrawn_again", "yes", "up2", s60),
			becomes(back, "flapping_alert", "yes", "up2", s60),
			becomes(back, "flapped_after", "yes", "up2", s60),
			// Down 30 s again: no second withdrawal, and S of 1800 s starts again.
			stays(back, window{"down3", "watched"}, "second_withdrawal", "no", 20*time.Second),
			zoneTurns(back, window{"up3", "end"}, "n2", clusterNode1, 1800*time.Second, 1930*time.Second),
			// The last failback drains node2 too: no client loses a question in it.
			clientsRight(back, window{"up3", "end"}, "new"),
			clientsRight(back, window{"up3", "end"}, "held"),
		)},
		{Name: "drain", Runs: 1, Machines: client, Clauses: clauses(
			onServer(drain, window{"ready", "hold"}, "new", clusterNode1),
			onServer(drain, window{"ready", "hold"}, "held", clusterNode1),
			zoneTurns(drain, window{"hold", "drained"}, "n2", clusterNode2, 0, s30),
			movesTo(drain, window{"hold", "drained"}, "new", clusterNode2, s75),
			// The held connections are closed from 60 s after the node applied the hold, over 300 s.
			within(movesTo(drain, window{"hold", "drained"}, "held", clusterNode2, 420*time.Second), s60),
			clientsRight(drain, window{"ready", "drained"}, "new"),
			clientsRight(drain, window{"ready", "drained"}, "held"),
			clause{Name: "the-page-says-draining", Spec: drain, Kind: reaches, From: "hold", Fact: "drain_state", Want: "draining", Max: s75},
			clause{Name: "the-page-says-done-at-360", Spec: drain, Kind: reaches, From: "hold", Fact: "drain_state", Want: "done", Min: 350 * time.Second, Max: 420 * time.Second},
			// A drain pending when the node is advertised again is cancelled.
			clause{Name: "the-second-drain-began", Spec: drain, Kind: reaches, From: "hold2", Fact: "drain_state", Want: "draining", Max: s75},
			clause{Name: "the-second-drain-ends", Spec: drain, Kind: reaches, From: "back2", Fact: "drain_state", Want: "none", Max: 90 * time.Second},
			clientsRight(drain, window{"hold2", "end"}, "held"),
			// The forced failback in between, and every drain of the case with a question open on the connections.
			clientsRight(drain, window{"drained", "hold2"}, "new"),
			clientsRight(drain, window{"drained", "hold2"}, "held"),
			slowRight(drain, window{"ready", "end"}),
		)},
		// The global pair turns around and no peer moves, so nothing is signed: the nodes move by the log entry, and only that entry
		// can tell the node page of node1's drain.
		{Name: "switch", Runs: 1, Machines: client, Clauses: clauses(
			zoneHolds(drain, window{"ready", "switch"}, "n2", noerror(clusterNode1)),
			zoneTurns(drain, window{"switch", "switched"}, "n2", clusterNode2, 0, s60),
			movesTo(drain, window{"switch", "switched"}, "new", clusterNode2, 90*time.Second),
			within(movesTo(drain, window{"switch", "switched"}, "held", clusterNode2, 420*time.Second), s60),
			clause{Name: "the-switch-page-says-draining", Spec: drain, Kind: reaches, From: "switch", Fact: "drain_state", Want: "draining", Max: s75},
			clause{Name: "the-switch-page-says-done-at-360", Spec: drain, Kind: reaches, From: "switch", Fact: "drain_state", Want: "done", Min: 350 * time.Second, Max: 420 * time.Second},
			zoneTurns(drain, window{"back", "end"}, "n2", clusterNode1, 0, s60),
			clause{Name: "the-switch-back-ends-the-drain", Spec: drain, Kind: reaches, From: "back", Fact: "drain_state", Want: "none", Max: 90 * time.Second},
			clientsRight(drain, window{"ready", "end"}, "new"),
			clientsRight(drain, window{"ready", "end"}, "held"),
			slowRight(drain, window{"ready", "end"}),
		)},
		{Name: "rollout-kill", Runs: 1, Machines: client, Clauses: clauses(
			zoneHolds(l12, window{"ready", "kill"}, "n2", noerror(clusterNode1)),
			zoneHolds(l12, window{"ready", "kill"}, "n3", noerror(clusterNode1)),
			stays(l12, window{"kill", "restart"}, "behind_node3", "yes", 30*time.Second),
			// Every node, the held one included, within the bounds of the first test.
			zoneTurns(l12, window{"kill", "restart"}, "n2", clusterNode2, 0, s32),
			zoneTurns(l12, window{"kill", "restart"}, "n3", clusterNode2, 0, s32),
			movesTo(l12, window{"kill", "restart"}, "new", clusterNode2, s75),
			movesTo(l12, window{"kill", "restart"}, "held", clusterNode2, 80*time.Second),
		)},
	}
}

func init() {
	registerScenario(scenario{
		Word: "failback",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "authority", "hosts", "planned", "replace",
			"flapping", "drain", "switch", "rollout-kill", "canary-end"},
		// The flap window of an hour is waited out once, before `flapping`.
		Budget: 285 * time.Minute,
		Nodes:  []string{roleNode1, roleNode2, roleNode3},
		Cases:  failbackCases(),
	})
}
