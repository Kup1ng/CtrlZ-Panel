package vmlab

import (
	"strconv"
	"time"
)

// ---- the scenario `upgrade` (11.6.1) -----------------------------------------------------------------------------------

// upgradeBudget: the install of `base`, the lab's authority, then one panel upgrade, two cut runs and an upgrade while the
// outside is cut, about two hours in all.
const upgradeBudget = 180 * time.Minute

func init() {
	registerScenario(scenario{
		Word: "upgrade",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "authority", "nodes-ready", "panel-upgrade",
			"upgrade-cut", "upgrade-isolated", "alerts", "canary-end"},
		Budget: upgradeBudget,
		Nodes:  []string{roleNode1, roleNode2},
		Files: []requiredFile{{Path: fileUpReleases}, {Path: fileUpPanel}, {Path: fileUpProbes}, {Path: fileUpCut},
			{Path: fileUpCutProbes}, {Path: fileUpIso}, {Path: fileUpIsoProbes}, {Path: fileUpIsoMoves}, {Path: fileAlerts},
			{Path: fileUpPairMoves}},
		Judge: judgeUpgrade,
	})
}

// judgeUpgrade holds the alerts to the plain table plus one kind (judgeUpgradeAlerts): the nodes reach the lab's authority
// here, so no node_cannot_resolve may be open, and no name may have moved, neither still (alerts.tsv) nor and back
// (judgePairMoves). The `fail` case ends an upgrade on purpose; the later runs end with 0, which ends upgrade_failed.
func judgeUpgrade(l *labRun) []string {
	d := l.d
	releases := d.rows(fileUpReleases)
	out := judgePanelUpgrade(releases, d.rows(fileUpPanel), d.rows(fileUpProbes))
	out = append(out, judgeUpgradeCut(releases, d.rows(fileUpCut), d.rows(fileUpCutProbes))...)
	out = append(out, judgeUpgradeIsolated(releases, d.rows(fileUpIso), d.rows(fileUpIsoProbes), d.rows(fileUpIsoMoves))...)
	out = append(out, judgeUpgradeAlerts(d.rows(fileAlerts), 2, d.rows(fileUpIsoMoves))...)
	return append(out, judgePairMoves(d.rows(fileUpPairMoves))...)
}

// judgePairMoves reads upgrade/pair-moves.tsv (kind, node, opened, closed): the movements of a name after nodes-ready that
// are over by the end. None is part of an upgrade: it holds no node (p7-admin-ops 10.3), DNS is served throughout (10.4), and
// a node is withdrawn only after it was seen dead or unable to resolve (SC 8a.6 F1, F2), which a restart must not last long
// enough for.
func judgePairMoves(rows [][]string) []string {
	var p problems
	for _, r := range rows {
		if len(r) != 4 {
			p.add("alerts", "a row of pair-moves.tsv has %d fields, want 4", len(r))
			continue
		}
		p.add("alerts", "the pair moved during the upgrades: %s of node %s, opened %s and closed %s", r[0], r[1], r[2], r[3])
	}
	return p
}

// judgeUpgradeAlerts is judgeAlerts for a run with the lab's authority. The trust anchor file the authority step leaves on a
// node holds one DS of a lab name and none of the root, so after that step's reboot the node's stored root zone no longer
// proves itself, and the hub holds root_zone_refused open for it (p6-ops 8.3, 11.6.1). It is wanted for every node: a missing
// one means the node took a zone it could not check, or that an upgrade put the real anchor back.
//
// F2 under the cut may also raise failover_flapping, which stays open until an admin acknowledges it (8a.4 Admin): nodes-ready
// waits for the node that F0 withdrew to be failed back, so a withdrawal of that node within the hour is a flap (8a.6). So
// there may be as many as the cut made moves in isolated, the rows of isolated-moves.tsv, and none without one.
func judgeUpgradeAlerts(rows [][]string, nodes int, isolated [][]string) []string {
	var rest [][]string
	refused, flapping := "0", ""
	for _, r := range rows {
		if len(r) == 2 && r[0] == "root_zone_refused" {
			refused = r[1]
			continue
		}
		if len(r) == 2 && r[0] == "failover_flapping" {
			flapping = r[1]
			continue
		}
		rest = append(rest, r)
	}
	p := problems(judgeAlerts(rest))
	cut := 0
	for _, r := range isolated {
		if len(r) == 4 && r[0] == "failover_withdrawal_resolve" {
			cut++
		}
	}
	if n, err := strconv.Atoi(flapping); flapping != "" && (err != nil || n > cut) {
		p.add("alerts", "%s alert(s) of the kind failover_flapping are open, and the cut moved a name %d time(s)", flapping, cut)
	}
	if refused != strconv.Itoa(nodes) {
		p.add("alerts", "%s alert(s) of the kind root_zone_refused are open, want one for each of the %d nodes: none holds an anchor of the root", refused, nodes)
	}
	return p
}

// ---- the upgrades of 11.6 and 11.6.1 -----------------------------------------------------------------------------------

// judgeUnboundProcs reads upgrade/unbound-procs.tsv rows (phase, unit, package version, main pid, exe). The upgrade changed
// the package and restarted both resolvers on it; the forced failure left the upgraded package and restarted them again.
func judgeUnboundProcs(rows [][]string) []string {
	var p problems
	type proc struct{ version, pid, exe string }
	got := map[string]proc{}
	for _, r := range rows {
		if len(r) != 5 {
			p.add("unbound", "a process row has %d fields, want 5", len(r))
			continue
		}
		got[r[0]+" "+r[1]] = proc{r[2], r[3], r[4]}
	}
	for _, unit := range []string{"ctrlz-unbound", "ctrlz-unbound-free"} {
		var phases [3]proc
		missing := false
		for i, phase := range []string{"before", "upgrade", "rollback"} {
			v, ok := got[phase+" "+unit]
			if !ok || v.exe != "ok" || v.version == "none" {
				p.add("unbound", "%s of the phase %s does not run the installed binary (%+v)", unit, phase, v)
				missing = true
			}
			phases[i] = v
		}
		if missing {
			continue
		}
		before, up, back := phases[0], phases[1], phases[2]
		if up.version == before.version {
			p.add("unbound", "the upgrade left the package of %s at %s", unit, before.version)
		}
		if up.pid == before.pid {
			p.add("unbound", "%s was not restarted by the upgrade", unit)
		}
		if back.version != up.version {
			p.add("unbound", "after the forced failure the package of %s is %s, it was %s", unit, back.version, up.version)
		}
		if back.pid == up.pid {
			p.add("unbound", "%s was not restarted by the forced failure", unit)
		}
	}
	return p
}

// judgePanelUpgrade reads upgrade/releases.tsv (release, next, node: what the two lab releases carry), upgrade/panel.tsv rows
// (case, exit code, release in use, bundle of node1, bundle of node2, panel healthy) and upgrade/probes.tsv rows (time,
// rcode of node1, rcode of node2).
func judgePanelUpgrade(releases, rows, probes [][]string) []string {
	var p problems
	want := map[string]string{}
	for _, r := range releases {
		if len(r) == 2 {
			want[r[0]] = r[1]
		}
	}
	v1, v2, nv := want["release"], want["next"], want["node"]
	if v1 == "" || v2 == "" || v1 == v2 || nv == "" {
		p.add("panel-upgrade", "upgrade/releases.tsv does not name two releases and a node bundle (%v)", want)
		return p
	}
	got := map[string][]string{}
	for _, r := range rows {
		if len(r) != 6 {
			p.add("panel-upgrade", "a row has %d fields, want 6", len(r))
			continue
		}
		got[r[0]] = r
	}
	for _, c := range []string{"before", "fail", "go", "rollback"} {
		if got[c] == nil {
			p.add("panel-upgrade", "the case %s was not run", c)
			return p
		}
		if got[c][5] != "1" {
			p.add("panel-upgrade", "%s: the panel does not answer", c)
		}
	}
	before, fail, up, back := got["before"], got["fail"], got["go"], got["rollback"]
	is := func(c string, r []string, what string, i int, value string) {
		if r[i] != value {
			p.add("panel-upgrade", "%s: %s is %s, want %s", c, what, r[i], value)
		}
	}
	is("before", before, "the release", 2, v1)
	if before[3] == nv || before[4] == nv {
		p.add("panel-upgrade", "a node ran the bundle of release 2 before the upgrade, so it could not fail on it")
	}
	// Exit 6 is "stopped at a node" (p7-admin-ops 10.9).
	is("fail", fail, "the exit code", 1, "6")
	is("fail", fail, "the release", 2, v1)
	is("fail", fail, "the bundle of node1, which refuses it,", 3, before[3])
	is("fail", fail, "the bundle of node2", 4, nv)
	is("go", up, "the exit code", 1, "0")
	is("go", up, "the release", 2, v2)
	is("go", up, "the bundle of node1", 3, nv)
	is("go", up, "the bundle of node2", 4, nv)
	is("rollback", back, "the exit code", 1, "0")
	is("rollback", back, "the release", 2, v1)
	is("rollback", back, "the bundle of node1", 3, nv)
	is("rollback", back, "the bundle of node2", 4, nv)

	// The pair: a node restarts during its upgrade, and the other one answers meanwhile.
	if len(probes) < 20 {
		p.add("panel-upgrade", "only %d probes during the upgrade, want 20", len(probes))
	}
	for _, r := range probes {
		if len(r) != 3 {
			p.add("panel-upgrade", "a probe row has %d fields, want 3", len(r))
		} else if r[1] != "NOERROR" && r[2] != "NOERROR" {
			p.add("panel-upgrade", "no node answered at %s (%s, %s)", r[0], r[1], r[2])
		}
	}
	return p
}

// judgeUpgradeCut reads upgrade/releases.tsv, upgrade/cut.tsv rows (case, exit code, release in use, how often the unit took the run
// up or "-", what `systemctl is-enabled` says of the unit, panel healthy) and upgrade/cut-probes.tsv rows (time, rcode of node1, rcode
// of node2). The cases kill and power are the upgrade whose run was cut: nobody typed anything but the status, and it is at the new
// release. That it was taken up a second time says the cut happened: a run that was over before it would pass every other line. A unit
// that stays enabled after the end would start at every boot.
func judgeUpgradeCut(releases, rows, probes [][]string) []string {
	var p problems
	want := map[string]string{}
	for _, r := range releases {
		if len(r) == 2 {
			want[r[0]] = r[1]
		}
	}
	got := map[string][]string{}
	for _, r := range rows {
		if len(r) != 6 {
			p.add("upgrade-cut", "a row has %d fields, want 6", len(r))
			continue
		}
		got[r[0]] = r
	}
	for _, c := range []struct{ name, release string }{
		{"kill", want["next"]}, {"kill-back", want["release"]}, {"power", want["next"]}, {"power-back", want["release"]},
	} {
		r := got[c.name]
		if r == nil {
			p.add("upgrade-cut", "the case %s was not run", c.name)
			continue
		}
		if r[1] != "0" {
			p.add("upgrade-cut", "%s: the exit code is %s, want 0", c.name, r[1])
		}
		if c.release == "" || r[2] != c.release {
			p.add("upgrade-cut", "%s: the release is %s, want %s", c.name, r[2], c.release)
		}
		if r[4] != "disabled" {
			p.add("upgrade-cut", "%s: the unit of the run is %s after its end, want disabled", c.name, r[4])
		}
		if r[5] != "1" {
			p.add("upgrade-cut", "%s: the panel does not answer", c.name)
		}
		if c.name == "kill" || c.name == "power" {
			if n, err := strconv.Atoi(r[3]); err != nil || n < 2 {
				p.add("upgrade-cut", "%s: the unit took the run up %s times, want 2 at least: it was not cut", c.name, r[3])
			}
		}
	}
	// The panel is no part of the answer path, so neither a killed run nor a panel without power may cost an answer of the pair.
	if len(probes) < 20 {
		p.add("upgrade-cut", "only %d probes during the cut runs, want 20", len(probes))
	}
	for _, r := range probes {
		if len(r) != 3 {
			p.add("upgrade-cut", "a probe row has %d fields, want 3", len(r))
		} else if r[1] != "NOERROR" && r[2] != "NOERROR" {
			p.add("upgrade-cut", "no node answered at %s (%s, %s)", r[0], r[1], r[2])
		}
	}
	return p
}

// judgeUpgradeIsolated reads upgrade/releases.tsv, upgrade/isolated.tsv rows (case, exit code, release in use, bundle of node1,
// bundle of node2, panel healthy, isolated node1, isolated node2, then how often the run said that every node is isolated, that a
// node is not back on the hub, and that the release in use is not what was signed; "-" where no run was typed),
// upgrade/isolated-probes.tsv (as probes.tsv) and upgrade/isolated-moves.tsv (as pair-moves.tsv, with "-" for one still open).
// The cases: `before`, both nodes on the older bundle and resolving; `go` and `rollback`, the upgrade and the way back with the
// lab's authority stopped (p7-admin-ops 10.12); `open`, the authority back. Both nodes have to be isolated after the two runs:
// an authority that was never stopped would pass every other line.
func judgeUpgradeIsolated(releases, rows, probes, moves [][]string) []string {
	var p problems
	want := map[string]string{}
	for _, r := range releases {
		if len(r) == 2 {
			want[r[0]] = r[1]
		}
	}
	v1, v2, nv := want["release"], want["next"], want["node"]
	got := map[string][]string{}
	for _, r := range rows {
		if len(r) != 11 {
			p.add("upgrade-isolated", "a row has %d fields, want 11", len(r))
			continue
		}
		got[r[0]] = r
	}
	for _, c := range []struct {
		name, code, release string
		newBundle           bool
		isolated            string
	}{
		{"before", "-", v1, false, "false"},
		{"go", "0", v2, true, "true"},
		{"rollback", "0", v1, true, "true"},
		{"open", "-", v1, true, "false"},
	} {
		r := got[c.name]
		if r == nil {
			p.add("upgrade-isolated", "the case %s was not run", c.name)
			continue
		}
		if r[1] != c.code {
			p.add("upgrade-isolated", "%s: the exit code is %s, want %s", c.name, r[1], c.code)
		}
		if c.release == "" || r[2] != c.release {
			p.add("upgrade-isolated", "%s: the release is %s, want %s", c.name, r[2], c.release)
		}
		for i, node := range []string{"node1", "node2"} {
			bundle, isolated := r[3+i], r[6+i]
			switch {
			case c.newBundle && bundle != nv:
				p.add("upgrade-isolated", "%s: the bundle of %s is %s, want %s", c.name, node, bundle, nv)
			case !c.newBundle && (bundle == nv || bundle == "none"):
				p.add("upgrade-isolated", "%s: the bundle of %s is %s, so the upgrade that follows raises nothing", c.name, node, bundle)
			}
			if isolated != c.isolated {
				p.add("upgrade-isolated", "%s: %s says isolated %s, want %s", c.name, node, isolated, c.isolated)
			}
		}
		if r[5] != "1" {
			p.add("upgrade-isolated", "%s: the panel does not answer", c.name)
		}
		if c.code == "-" {
			continue
		}
		if c.name == "go" && (r[8] == "0" || r[8] == "-") {
			p.add("upgrade-isolated", "go: the tool did not say that no node resolves")
		}
		if r[9] != "0" {
			p.add("upgrade-isolated", "%s: the tool called a node not back on the hub %s time(s)", c.name, r[9])
		}
		if r[10] != "0" {
			p.add("upgrade-isolated", "%s: the tool said the files of the release in use are not the signed ones", c.name)
		}
	}
	if len(probes) < 20 {
		p.add("upgrade-isolated", "only %d probes during the step, want 20", len(probes))
	}
	for _, r := range probes {
		if len(r) != 3 {
			p.add("upgrade-isolated", "a probe row has %d fields, want 3", len(r))
		} else if r[1] != "NOERROR" && r[2] != "NOERROR" {
			p.add("upgrade-isolated", "no node answered at %s (%s, %s)", r[0], r[1], r[2])
		}
	}
	// The two nodes do not lose the outside in the same second, so the one that lost it first may give its names to the other
	// (SC 8a.6 F2) and take them back. A node seen dead is another matter: the upgrade restarts one node at a time.
	for _, r := range moves {
		switch {
		case len(r) != 4:
			p.add("upgrade-isolated", "a row of isolated-moves.tsv has %d fields, want 4", len(r))
		case r[0] != "failover_withdrawal_resolve" && r[0] != "failover_failback":
			p.add("upgrade-isolated", "the pair moved for another reason than the cut: %s of node %s, opened %s", r[0], r[1], r[2])
		case r[3] == "-":
			p.add("upgrade-isolated", "a move of the cut is still open: %s of node %s, opened %s", r[0], r[1], r[2])
		}
	}
	return p
}

// goodUnboundProcs is a run that judgeUnboundProcs accepts.
const goodUnboundProcs = "before\tctrlz-unbound\t1.19.2-1\t100\tok\nbefore\tctrlz-unbound-free\t1.19.2-1\t101\tok\n" +
	"upgrade\tctrlz-unbound\t1.19.2-1+1\t200\tok\nupgrade\tctrlz-unbound-free\t1.19.2-1+1\t201\tok\n" +
	"rollback\tctrlz-unbound\t1.19.2-1+1\t300\tok\nrollback\tctrlz-unbound-free\t1.19.2-1+1\t301\tok\n"
