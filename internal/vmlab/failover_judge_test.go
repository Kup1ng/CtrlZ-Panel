package vmlab

import "time"

// The judge of the scenario `failover` (p6-ops 11.6.1): row T-540 and the fault tests of SC 8a.10 over what
// scripts/vmlab/steps-failover.sh wrote. Figures with a source in SC 8a.10 name it; the others are set here and confirmed or
// changed by the first green run (D31).

func failoverCases() []evidenceCase {
	const (
		first = "SC 8a.10 primary off"
		dies  = "SC 8a.10 fallback dies"
		f2    = "SC 8a.10 F2"
		cuts  = "SC 8a.10 one-sided cuts"
		split = "SC 8a.10 split brain"
		clock = "SC 8a.10 clock"
		flood = "SC 8a.10 query flood without overload"
		// A primary killed while the panel is off is moved off by the nodes' own view (SC 8a.10: "about two minutes"; 8a.5:
		// 90 s plus HostTTL). From the terms of the contract and the node: a node probes every 5 s and a round of a dead peer
		// fails after its 2 s timeout, so the first failed round ends at most 7 s after the kill; PeerDown wants 90 s of failed
		// rounds without a break, counted between the ends of rounds, which may take 5 s more: 102 s; the agent gives dns its
		// view once a second: 103 s; the zone stream asks once a second and an answer is taken within 1 s of it: 105 s. Nothing
		// may move sooner than the 90 s, less 2 s between the clocks of the host and the client.
		// A client has on top what SC 8a.10's first test allows after the table is applied: 75 s less 32 for a new
		// connection, 80 less 32 for a held one, of which HostTTL (30 s) is the resolver's copy of the old address.
		local = "SC 8a.10 primary killed in local mode"
	)
	var (
		s28, s30, s32 = 28 * time.Second, 30 * time.Second, 32 * time.Second
		s75, s80      = 75 * time.Second, 80 * time.Second
		earliest      = 88 * time.Second
		detected      = 105 * time.Second
		newClient     = detected + s75 - s32
		heldClient    = detected + s80 - s32
		toKill        = window{"ready", "kill"}
		dead          = window{"kill", "restart"}
		client        = []string{roleClient}
	)
	// The fallback dies: the case starts with node1 back and every client still on node2.
	fallbackDies := func(name, flapped string) evidenceCase {
		return evidenceCase{Name: name, Runs: 1, Machines: client, Clauses: clauses(
			zoneHolds(dies, toKill, "n3", noerror(clusterNode2)),
			onServer(dies, toKill, "held", clusterNode2),
			stays(dies, toKill, "primary_flapped", flapped, 30*time.Second),
			zoneTurns(dies, dead, "n3", clusterNode1, 0, s32),
			movesTo(dies, dead, "new", clusterNode1, s75),
			movesTo(dies, dead, "held", clusterNode1, s80),
		)}
	}
	panelOff := evidenceCase{Name: "panel-off-kill", Runs: 1, Machines: client, Clauses: clauses(
		zoneHolds(local, toKill, "n2", noerror(clusterNode1)),
		zoneHolds(local, toKill, "n3", noerror(clusterNode1)),
		onServer(local, toKill, "new", clusterNode1),
		onServer(local, toKill, "held", clusterNode1),
		zoneTurns(local, dead, "n2", clusterNode2, earliest, detected),
		zoneTurns(local, dead, "n3", clusterNode2, earliest, detected),
		movesTo(local, dead, "new", clusterNode2, newClient),
		movesTo(local, dead, "held", clusterNode2, heldClient),
		movesTo(local, dead, "other", clusterNode2, newClient),
		// Nothing is signed while the panel is off: each node left holds the push it held before the kill.
		stays(local, dead, "push_node2", "same", 40*time.Second),
		stays(local, dead, "push_node3", "same", 40*time.Second),
		// node1 is back and answers its own address, or refuses while it starts; the others keep PeerDown until its rounds
		// have passed for 300 s, so only the panel's push moves them, which must come sooner.
		zoneHolds(local, window{"restart", "end"}, "n1", append([]reply{noerror(clusterNode1)}, refusing...)...),
		zoneHolds(local, window{"restart", "panel-on"}, "n2", noerror(clusterNode2)),
		zoneHolds(local, window{"restart", "panel-on"}, "n3", noerror(clusterNode2)),
		clause{Name: "the-panel-is-back-before-peer-down-clears", Spec: local, Kind: elapsed, From: "restart", To: "panel-back", Max: 250 * time.Second},
		// One push brings every node to the hub's table, its stream's backoff included, and the hub withdrew nobody.
		zoneTurns(local, window{"panel-back", "end"}, "n2", clusterNode1, 0, 90*time.Second),
		zoneTurns(local, window{"panel-back", "end"}, "n3", clusterNode1, 0, 90*time.Second),
		becomes(local, "withdrawn_node1", "false", "panel-back", 5*time.Minute),
		clientsRight(local, window{"restart", "end"}, "new"),
		clientsRight(local, window{"restart", "end"}, "held"),
		clientsRight(local, window{"restart", "end"}, "other"),
		// Also the slow held streams, which stay on node2: local mode moved the answer and no table did (node1 was never
		// withdrawn), so node2 does not drain (SC 8a.6 reads the table and not the node's own view) and they are only answered
		// all through. Drains are judged by `planned` and `drain` of `failback`.
		slowRight(local, window{"restart", "end"}),
	)}
	cases := []evidenceCase{
		panelOff,
		{Name: "flooded-kill", Runs: 1, Machines: client, Clauses: clauses(
			// The flood reached node2, which went on answering with the primary.
			becomes(flood, "flood_hit", "yes", "flood", 5*time.Minute),
			zoneHolds(flood, window{"flood", "kill"}, "n2", noerror(clusterNode1)),
			onServer(flood, window{"flood", "kill"}, "new", clusterNode1),
			onServer(flood, window{"flood", "kill"}, "held", clusterNode1),
			// The bounds of the first test hold under it.
			zoneTurns(flood, dead, "n2", clusterNode2, 0, s32),
			zoneTurns(flood, dead, "n3", clusterNode2, 0, s32),
			movesTo(flood, dead, "new", clusterNode2, s75),
			movesTo(flood, dead, "held", clusterNode2, s80),
			movesTo(flood, dead, "other", clusterNode2, s75),
		)},
		fallbackDies("dies-inside-s", "no"),
		{Name: "primary-off", Runs: 10, Machines: client, Clauses: clauses(
			zoneHolds(first, toKill, "n2", noerror(clusterNode1)),
			zoneHolds(first, toKill, "n3", noerror(clusterNode1)),
			onServer(first, toKill, "new", clusterNode1),
			onServer(first, toKill, "held", clusterNode1),
			// The detection part, recorded apart: the table is applied on every node that is left.
			zoneTurns(first, dead, "n2", clusterNode2, 0, s32),
			zoneTurns(first, dead, "n3", clusterNode2, 0, s32),
			movesTo(first, dead, "new", clusterNode2, s75),
			movesTo(first, dead, "held", clusterNode2, s80),
			movesTo(first, dead, "other", clusterNode2, s75),
			// A node that starts again answers from no old table: REFUSED until it has one, then the fallback.
			zoneHolds("SC 8a.10 reboot", window{"restart", "f6"}, "n1", append([]reply{noerror(clusterNode2)}, refusing...)...),
		)},
		fallbackDies("dies-flapping", "yes"),
		{Name: "dies-held", Runs: 1, Machines: client, Clauses: clauses(
			stays(dies, toKill, "primary_held", "true", 30*time.Second),
			zoneHolds(dies, toKill, "n3", noerror(clusterNode2)),
			onServer(dies, toKill, "new", clusterNode2),
			onServer(dies, toKill, "held", clusterNode2),
			zoneTurns(dies, dead, "n3", clusterNode1, 0, s32),
			movesTo(dies, dead, "new", clusterNode1, s75),
			movesTo(dies, dead, "held", clusterNode1, s80),
			becomes(dies, "hold_cleared", "yes", "kill", 40*time.Second),
			becomes(dies, "held_after", "false", "kill", 40*time.Second),
		)},
		{Name: "unbound-stopped", Runs: 1, Machines: client, Clauses: clauses(
			onServer(f2, window{"ready", "stop"}, "new", clusterNode1),
			zoneHolds(f2, window{"ready", "stop"}, "n2", noerror(clusterNode1)),
			stays(f2, window{"stop", "restore"}, "unbound_state", "inactive", 15*time.Second),
			zoneTurns(f2, window{"stop", "restore"}, "n2", clusterNode2, 0, 55*time.Second),
			zoneTurns(f2, window{"stop", "restore"}, "n3", clusterNode2, 0, 55*time.Second),
			movesTo(f2, window{"stop", "restore"}, "new", clusterNode2, 85*time.Second),
			becomes(f2, "resolve_alert", "yes", "stop", time.Minute),
		)},
		{Name: "upstream-blocked", Runs: 1, Machines: client, Clauses: clauses(
			onServer(f2, window{"ready", "cut"}, "new", clusterNode1),
			zoneHolds(f2, window{"ready", "cut"}, "n2", noerror(clusterNode1)),
			// Three failed checks five seconds apart, and the Heartbeat that carries them; `down` is the hub's alert of that
			// Heartbeat (steps-failover.sh step_fo_upstream).
			clause{Name: "the-node-reports-it", Spec: f2, Kind: elapsed, From: "cut", To: "down", Max: 45 * time.Second},
			zoneTurns(f2, window{"down", "restore"}, "n2", clusterNode2, 0, 38*time.Second),
			zoneTurns(f2, window{"down", "restore"}, "n3", clusterNode2, 0, 38*time.Second),
			movesTo(f2, window{"down", "restore"}, "new", clusterNode2, 68*time.Second),
			becomes(f2, "cut_hit", "yes", "cut", 4*time.Minute),
			becomes(f2, "resolve_alert", "yes", "cut", 100*time.Second),
			// The resolver page too says the upstream failed, its write pace of 30 s after the node's report.
			becomes(f2, "upstream_healthy", "false", "cut", 100*time.Second),
		)},
		{Name: "path-cut", Runs: 1, Machines: client, Clauses: clauses(
			onServer(f2, window{"ready", "cut"}, "new", clusterNode1),
			zoneHolds(f2, window{"ready", "cut"}, "n2", noerror(clusterNode1)),
			// The cache answers the names asked all along; the fresh names of the health check fail.
			zoneTurns(f2, window{"cut", "restore"}, "n2", clusterNode2, 0, 55*time.Second),
			zoneTurns(f2, window{"cut", "restore"}, "n3", clusterNode2, 0, 55*time.Second),
			movesTo(f2, window{"cut", "restore"}, "new", clusterNode2, 85*time.Second),
			becomes(f2, "cut_hit", "yes", "cut", 4*time.Minute),
			becomes(f2, "resolve_alert", "yes", "cut", 90*time.Second),
		)},
		{Name: "both-cut", Runs: 1, Machines: client, Clauses: clauses(
			zoneHolds(f2, window{"cut", "restore"}, "n1", noerror(clusterNode1)),
			zoneHolds(f2, window{"cut", "restore"}, "n2", noerror(clusterNode1)),
			becomes(f2, "alert_node1", "yes", "cut", 25*time.Second),
			becomes(f2, "alert_node2", "yes", "cut", 25*time.Second),
			becomes(f2, "cut_hit_node1", "yes", "cut", 5*time.Minute),
			becomes(f2, "cut_hit_node2", "yes", "cut", 5*time.Minute),
		)},
		{Name: "panel-ports", Runs: 1, Machines: client, Clauses: clauses(
			zoneHolds(cuts, window{"cut", "heal"}, "n1", noerror(clusterNode1)),
			zoneHolds(cuts, window{"cut", "heal"}, "n2", noerror(clusterNode1)),
			zoneHolds(cuts, window{"cut", "heal"}, "n3", noerror(clusterNode1)),
			becomes(cuts, "cut_hit", "yes", "cut", 4*time.Minute),
		)},
		{Name: "panel-cut", Runs: 1, Machines: client, Clauses: clauses(
			zoneHolds(cuts, window{"cut", "heal"}, "n1", noerror(clusterNode1)),
			zoneHolds(cuts, window{"cut", "heal"}, "n2", noerror(clusterNode1)),
			zoneHolds(cuts, window{"cut", "heal"}, "n3", noerror(clusterNode1)),
			clientsRight(cuts, window{"cut", "heal"}, "new"),
			becomes(cuts, "cut_hit", "yes", "cut", 12*time.Minute),
		)},
		{Name: "dns-stopped", Runs: 1, Machines: client, Clauses: clauses(
			onServer(cuts, window{"ready", "stop"}, "new", clusterNode1),
			onServer(cuts, window{"ready", "stop"}, "held", clusterNode1),
			becomes(cuts, "agent_state", "active", "stop", 4*time.Minute),
			// F1 by 28 s, and the table applied by 30.
			zoneTurns(cuts, window{"stop", "restore"}, "n2", clusterNode2, 0, s30),
			zoneTurns(cuts, window{"stop", "restore"}, "n3", clusterNode2, 0, s30),
			movesTo(cuts, window{"stop", "restore"}, "new", clusterNode2, s75),
			movesTo(cuts, window{"stop", "restore"}, "held", clusterNode2, s80),
		)},
		{Name: "split-brain", Runs: 1, Machines: client, Clauses: clauses(
			// Every answer is an address of the pair, never empty and never refused, and each customer keeps its own policy.
			// node1 keeps itself; node2, which cannot reach node1, answers itself once its own view has had the time of a primary
			// killed in local mode (PROOF-3: either address all along would pass a node with no local mode); node3, which reaches
			// both, keeps node1.
			zoneHolds(split, window{"cut", "heal"}, "n1", noerror(clusterNode1)),
			zoneHolds(split, window{"cut", "heal"}, "n2", noerror(clusterNode1), noerror(clusterNode2)),
			zoneTurns(split, window{"cut", "heal"}, "n2", clusterNode2, 0, detected),
			zoneHolds(split, window{"cut", "heal"}, "n3", noerror(clusterNode1)),
			clientsRight(split, window{"cut", "heal"}, "new"),
			clientsRight(split, window{"cut", "heal"}, "held"),
			clientsRight(split, window{"cut", "heal"}, "other"),
			becomes(split, "cut_hit_node1", "yes", "cut", 7*time.Minute),
			becomes(split, "cut_hit_node2", "yes", "cut", 7*time.Minute),
			// Every node is on the hub's table again within one push of the panel's return, its stream's backoff included.
			zoneTurns(split, window{"panel-back", "end"}, "n2", clusterNode1, 0, 90*time.Second),
		)},
		{Name: "clock-ahead", Runs: 1, OwnClock: true, Clauses: clauses(
			clause{Name: "a-push-is-applied", Spec: clock, Kind: changes, From: "change", Fact: "applied", Max: time.Minute},
			becomes(clock, "skew_alert", "yes", "ahead", 2*time.Minute),
			zoneTurns(clock, window{"hold", "release"}, "n1", clusterNode2, 0, s28+2*time.Second),
			zoneTurns(clock, window{"hold", "release"}, "n3", clusterNode2, 0, s30),
		)},
	}
	return cases
}

func init() {
	registerScenario(scenario{
		Word: "failover",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "authority", "hosts", "panel-ports",
			"panel-cut", "both-cut", "panel-off-kill", "dies-inside-s", "primary-off", "flooded-kill", "dies-flapping",
			"dies-held", "unbound-stopped", "upstream-blocked", "path-cut", "dns-stopped", "split-brain", "clock-ahead",
			"canary-end"},
		Budget: 285 * time.Minute,
		Nodes:  []string{roleNode1, roleNode2, roleNode3},
		Cases:  failoverCases(),
	})
}
