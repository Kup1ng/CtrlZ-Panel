package vmlab

import (
	"slices"
	"strings"
	"testing"
)

// Modelled runs of the cases that show local mode and of the drain clauses: a healthy run passes, and each way the product
// could be broken is red by the name of the clause that sees it. The generic walk (TestEveryClauseFailsWithoutItsEvidence) shows that each
// clause can fail; this one shows that the failures a clause was written for are the ones it sees.

// panelOffRun is what a healthy run of panel-off-kill writes, in seconds from `ready`.
type panelOffRun struct {
	turn2, turn3 float64 // when node2 and node3 begin to answer node2
	clients      float64 // when the clients get their first answer from node2
	clear        float64 // when node2 and node3 go back to node1
	push2        string  // node2's push from 100 s on
	cutAt        float64 // when a slow stream gets a CUT row, or 0
}

const (
	pkReady, pkCut, pkKill, pkRestart, pkPanelOn, pkPanelBack, pkEnd = 0.0, 15.0, 60.0, 260.0, 310.0, 345.0, 465.0
)

func healthyPanelOff() panelOffRun {
	return panelOffRun{turn2: pkKill + 97, turn3: pkKill + 99, clients: pkKill + 130, clear: pkPanelBack + 20, push2: "same"}
}

func (r panelOffRun) judge(t *testing.T) []string {
	t.Helper()
	const t0 = 1000.0
	marks := map[string]float64{"ready": t0 + pkReady, "cut": t0 + pkCut, "kill": t0 + pkKill, "restart": t0 + pkRestart,
		"panel-on": t0 + pkPanelOn, "panel-back": t0 + pkPanelBack, "end": t0 + pkEnd}
	facts := map[string][]reading{"withdrawn_node1": {{Value: "false", At: t0 + pkEnd}}}
	for at := pkKill + 2; at < pkRestart; at += 10 {
		push := "same"
		if at > 100 {
			push = r.push2
		}
		facts["push_node2"] = append(facts["push_node2"], reading{Value: push, At: t0 + at})
		facts["push_node3"] = append(facts["push_node3"], reading{Value: "same", At: t0 + at})
	}
	var series []question
	add := func(at float64, client, proto, server, name, outcome, answer string) {
		series = append(series, question{At: t0 + at, Client: client, Proto: proto, Server: server, Name: name, Outcome: outcome, Answer: answer})
	}
	for at := 0.5; at < pkEnd; at++ {
		// node1 is gone from the kill until 40 s after its restart.
		if down := at >= pkKill && at < pkRestart+40; down {
			add(at, "zone", "udp", clusterNode1, "n1", "TIMEOUT", "-")
		} else {
			add(at, "zone", "udp", clusterNode1, "n1", "NOERROR", clusterNode1)
		}
		for _, n := range []struct {
			asked, server string
			turn          float64
		}{{"n2", clusterNode2, r.turn2}, {"n3", clusterNode3, r.turn3}} {
			answer := clusterNode1
			if at >= n.turn && at < r.clear {
				answer = clusterNode2
			}
			add(at, "zone", "udp", n.server, n.asked, "NOERROR", answer)
		}
		for _, client := range []string{"new", "held", "other", "slow"} {
			// A client that asks on a new connection follows the table back to node1. A held one stays on the node it moved to:
			// node2 keeps its connections, for it has no drain after a move by local mode.
			server, held := clusterNode1, client == "held" || client == "slow"
			switch {
			case at >= r.clients && (at < r.clear || held):
				server = clusterNode2
			case at >= pkKill && at < r.clients:
				server = "-"
			}
			for _, q := range clusterQuestions {
				for _, p := range clusterProtos {
					if (client == "other" && p != "doh") || (client == "slow" && (p == "dot" || q.question != "allowed")) {
						continue
					}
					switch {
					case client == "slow" && r.cutAt > 0 && at-0.5 == r.cutAt && p == "doq":
						add(at, client, p, clusterNode2, q.question, "CUT", "-")
					case server == "-":
						add(at, client, p, clusterNode1, q.question, "TIMEOUT", "-")
					default:
						add(at, client, p, server, q.question, q.right.Outcome, q.right.Answer)
					}
				}
			}
		}
	}
	i := slices.IndexFunc(failoverCases(), func(c evidenceCase) bool { return c.Name == "panel-off-kill" })
	var out []string
	for _, cl := range failoverCases()[i].Clauses {
		out = append(out, judgeClause("run 1", cl, marks, facts, series)...)
	}
	return out
}

// Catches: a lab case that stays green on a node with no local mode, one that moves too soon or too late, one whose others
// forget a dead node the moment it starts again, a push signed while the panel is off, a held question cut once the panel is
// back.
func TestPanelOffKillSeesLocalMode(t *testing.T) {
	if got := healthyPanelOff().judge(t); len(got) != 0 {
		t.Fatalf("a healthy run is red:\n%s", strings.Join(got, "\n"))
	}
	for name, tc := range map[string]struct {
		break_ func(*panelOffRun)
		want   string
	}{
		"no local mode": {func(r *panelOffRun) { r.turn2, r.turn3, r.clients = pkEnd, pkEnd, pkEnd }, "zone-n2-turns-kill"},
		"no local mode on a node outside the pair": {func(r *panelOffRun) { r.turn3 = pkEnd }, "zone-n3-turns-kill"},
		"moved after three rounds, not 90 s":       {func(r *panelOffRun) { r.turn2 = pkKill + 22 }, "zone-n2-turns-kill"},
		"moved too late":                           {func(r *panelOffRun) { r.turn2 = pkKill + 130 }, "zone-n2-turns-kill"},
		"clients too late":                         {func(r *panelOffRun) { r.clients = pkKill + 170 }, "new-allowed-doh-moves-kill"},
		"the peer forgotten at its restart":        {func(r *panelOffRun) { r.clear = pkRestart + 45 }, "zone-n2-holds-restart"},
		"never back after the panel":               {func(r *panelOffRun) { r.clear = pkEnd }, "zone-n2-turns-panel-back"},
		"a push while the panel is off":            {func(r *panelOffRun) { r.push2 = "changed" }, "push_node2-stays-same"},
		"a held question cut after the panel":      {func(r *panelOffRun) { r.cutAt = pkPanelBack + 90 }, "slow-allowed-doq-right-restart"},
	} {
		r := healthyPanelOff()
		tc.break_(&r)
		got := r.judge(t)
		if !slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, tc.want+":") }) {
			t.Errorf("%s: no failure of %s in:\n%s", name, tc.want, strings.Join(got, "\n"))
		}
	}
}

// Catches: a split-brain judge that either address satisfies for the whole cut, which a node with no local mode passes
// (PROOF-3).
func TestSplitBrainSeesLocalMode(t *testing.T) {
	i := slices.IndexFunc(failoverCases(), func(c evidenceCase) bool { return c.Name == "split-brain" })
	judge := func(turn float64) []string {
		marks := map[string]float64{"cut": 1000, "heal": 1300, "panel-back": 1340, "end": 1460}
		var series []question
		for at := 1000.5; at < 1460; at++ {
			for n, a := range []string{clusterNode1, clusterNode2, clusterNode3} {
				asked, answer := []string{"n1", "n2", "n3"}[n], clusterNode1
				if n == 1 && at >= 1000+turn && at < 1350 {
					answer = clusterNode2
				}
				series = append(series, question{At: at, Client: "zone", Proto: "udp", Server: a, Name: asked, Outcome: "NOERROR", Answer: answer})
			}
		}
		var out []string
		for _, cl := range failoverCases()[i].Clauses {
			if strings.HasPrefix(cl.Name, "zone-") {
				out = append(out, judgeClause("run 1", cl, marks, nil, series)...)
			}
		}
		return out
	}
	if got := judge(95); len(got) != 0 {
		t.Fatalf("a healthy run is red:\n%s", strings.Join(got, "\n"))
	}
	for name, turn := range map[string]float64{"no local mode": 1000, "local mode after 150 s": 150} {
		got := judge(turn)
		if len(got) != 1 || !strings.Contains(got[0], "zone-n2-turns-cut:") {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Catches: a failback judge that stays green when a drain loses a question of a client after the flapping or in the forced
// failback, or cuts a held question that was open (PROOF-4).
func TestFailbackSeesAQuestionLostInADrain(t *testing.T) {
	want := map[string][]string{
		"flapping": {"new-allowed-doh-right-up3", "held-blocked-doq-right-up3"},
		"drain": {"new-allowed-dot-right-drained", "held-blocked-doh-right-drained", "slow-allowed-doh-right-ready",
			"slow-allowed-doq-right-ready"},
		"planned": {"slow-allowed-doh-right-planned"},
		"switch":  {"new-allowed-doh-right-ready", "held-blocked-dot-right-ready", "slow-allowed-doq-right-ready"},
	}
	for _, c := range failbackCases() {
		for _, name := range want[c.Name] {
			i := slices.IndexFunc(c.Clauses, func(cl clause) bool { return cl.Name == name })
			if i < 0 {
				t.Errorf("%s: no clause %s", c.Name, name)
				continue
			}
			cl := c.Clauses[i]
			marks := map[string]float64{cl.From: 1000, cl.To: 1100}
			var series []question
			for at := 1000.5; at < 1100; at++ {
				series = append(series, question{At: at, Client: cl.Ask.Client, Proto: cl.Ask.Proto, Name: cl.Ask.Question,
					Outcome: cl.Right[0].Outcome, Answer: cl.Right[0].Answer})
			}
			if got := judgeClause("run 1", cl, marks, nil, series); len(got) != 0 {
				t.Errorf("%s/%s: a healthy stream is red: %v", c.Name, name, got)
			}
			series[50].Outcome, series[50].Answer = "CUT", "-"
			if got := judgeClause("run 1", cl, marks, nil, series); len(got) == 0 {
				t.Errorf("%s/%s: a question cut by a drain passes", c.Name, name)
			}
		}
	}
}
