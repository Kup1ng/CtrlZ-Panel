package vmlab

import "strconv"

// ---- the upgrades of 11.6 ----------------------------------------------------------------------------------------------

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

// goodUnboundProcs is a run that judgeUnboundProcs accepts.
const goodUnboundProcs = "before\tctrlz-unbound\t1.19.2-1\t100\tok\nbefore\tctrlz-unbound-free\t1.19.2-1\t101\tok\n" +
	"upgrade\tctrlz-unbound\t1.19.2-1+1\t200\tok\nupgrade\tctrlz-unbound-free\t1.19.2-1+1\t201\tok\n" +
	"rollback\tctrlz-unbound\t1.19.2-1+1\t300\tok\nrollback\tctrlz-unbound-free\t1.19.2-1+1\t301\tok\n"
