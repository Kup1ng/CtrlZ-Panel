package vmlab

import "time"

// The scenario `base`: the run of p6-ops 11.5 and 11.6 (T-356 to T-358, T-362, T-363, T-365, T-366, T-373), four machines, the
// steps of steps.sh and a soak. The checks every scenario shares are in scenario_test.go; the verdicts are in judge_test.go,
// l13_judge_test.go and upgrade_judge_test.go.

// baseBudget is the four hours of 11.6, soak included.
const baseBudget = 240 * time.Minute

func init() {
	registerScenario(scenario{
		Word:   scenarioBase,
		Steps:  stepOrder,
		Budget: baseBudget,
		Nodes:  []string{roleNode1, roleNode2},
		Files:  baseFiles,
		Judge:  judgeBase,
	})
}

// baseFiles are the files the verdicts of judgeBase read. TestBaseRequiresExactlyTheFilesItsJudgeReads holds the list to them.
var baseFiles = []requiredFile{
	{Path: "check/os22.rc", Written: "check/$c.rc"},
	{Path: "check/os22.out", Written: "check/$c.out"},
	{Path: "check/os22.before", Written: "check/$c.before"},
	{Path: "check/os22.after", Written: "check/$c.after"},
	{Path: "check/os26.rc", Written: "check/$c.rc"},
	{Path: "check/os26.out", Written: "check/$c.out"},
	{Path: "check/os26.before", Written: "check/$c.before"},
	{Path: "check/os26.after", Written: "check/$c.after"},
	{Path: "check/debian.rc", Written: "check/$c.rc"},
	{Path: "check/debian.out", Written: "check/$c.out"},
	{Path: "check/debian.before", Written: "check/$c.before"},
	{Path: "check/debian.after", Written: "check/$c.after"},
	{Path: fileInstall},
	{Path: fileRepeat},
	{Path: fileImagesAPI},
	{Path: fileHeld},
	{Path: fileCertApply},
	{Path: fileCertRenew},
	{Path: fileTimers},
	{Path: fileIPv6},
	{Path: fileEnrolIP},
	{Path: fileL13Ruleset},
	{Path: fileL13Sources},
	{Path: fileL13},
	{Path: fileL13Spoof},
	{Path: fileL13Accept},
	{Path: fileL13UDP},
	{Path: fileProtocols},
	{Path: fileExpectPorts},
	{Path: "listeners/node1.ss", Written: "listeners/$n.ss"},
	{Path: "listeners/scan-node1.tsv", Written: "listeners/scan-$n.tsv"},
	{Path: "listeners/node2.ss", Written: "listeners/$n.ss"},
	{Path: "listeners/scan-node2.tsv", Written: "listeners/scan-$n.tsv"},
	{Path: filePositive},
	{Path: fileHostFilter},
	{Path: fileLinuxDoT},
	{Path: fileImport},
	{Path: fileRotation},
	{Path: fileRotRefusals},
	{Path: fileUnbound},
	{Path: fileUnboundRuns},
	{Path: fileAdminTerm},
	{Path: fileUpReleases},
	{Path: fileUpPanel},
	{Path: fileUpProbes},
	{Path: fileUpCut},
	{Path: fileUpCutProbes},
	{Path: "power/panel.marks", Written: "power/$name.marks"},
	{Path: "power/panel.series", Written: "power/$name.series"},
	{Path: "power/primary.marks", Written: "power/$name.marks"},
	{Path: "power/primary.series", Written: "power/$name.series"},
	{Path: fileFailover, Written: "power/$name.f1"},
	{Path: fileReboot},
	{Path: fileRebootAfter},
	{Path: fileDoctorRC},
	{Path: fileDoctorOut},
	{Path: fileAlerts},
	{Path: fileSoakProbes},
	{Path: fileSoakBeat},
}

// judgeBase is the judge of the steps of 11.6, in the order of its script.
func judgeBase(l *labRun) []string {
	d, m, steps := l.d, l.m, l.steps
	var out []string
	add := func(p []string) { out = append(out, p...) }

	for _, c := range []string{"os22", "os26", "debian"} {
		add(judgeCheckRefusal(c, checkCase{
			RC: d.read("check/" + c + ".rc"), Out: d.read("check/" + c + ".out"),
			Before: d.read("check/" + c + ".before"), After: d.read("check/" + c + ".after"),
		}))
	}
	add(judgeInstall(d.rows(fileInstall), d.rows(fileRepeat)))
	add(judgeReleaseHost(d.read(fileImagesAPI), d.rows(fileHeld), d.rows(fileCertApply)))
	add(judgeCertRenew(d.rows(fileCertRenew)))
	add(judgeBackupTimers(d.rows(fileTimers)))
	add(judgeIPv6(d.rows(fileIPv6)))
	add(judgeEnrolIP(d.rows(fileEnrolIP)))
	add(judgeL13Ruleset(d.read(fileL13Ruleset)))
	add(judgeL13Identified(d.rows(fileL13Sources)))
	add(judgeL13Load(d.rows(fileL13), d.rows(fileL13UDP)))
	add(judgeL13Flood(d.rows(fileL13Spoof)))
	add(judgeL13Accept(d.rows(fileL13Accept)))
	want := m["EXPECT_ANSWER"]
	if want == "" {
		add([]string{"meta: EXPECT_ANSWER is not set"})
	}
	add(judgeProtocols(d.rows(fileProtocols), want))

	plan, pp := parsePlan(d.rows(fileExpectPorts))
	add(pp)
	for _, n := range []string{roleNode1, roleNode2} {
		add(judgePlan(plan, n, m["DNS_IP_"+n]))
		ss, sp := parseSS(d.read("listeners/" + n + ".ss"))
		add(sp)
		add(judgeSS(n, ss, plan[n]))
		own4, _ := m.addrs("ADDR_" + n)
		var own []string
		for _, a := range own4 {
			if a.Is4() {
				own = append(own, a.String())
			}
		}
		add(judgeScan(n, d.rows("listeners/scan-"+n+".tsv"), plan[n], own))
	}
	add(judgeNamedOK("positive", d.rows(filePositive), positiveChecks))
	add(judgeHostFilter(d.rows(fileHostFilter)))
	add(judgeNamedOK("linux", d.rows(fileLinuxDoT), []string{"install", "resolvectl", "verify", "uninstall"}))
	add(judgeImports(d.rows(fileImport)))
	add(judgeRotation(d.rows(fileRotation), d.rows(fileRotRefusals)))
	add(judgeUnbound(d.rows(fileUnbound)))
	add(judgeAdminTerm(d.rows(fileAdminTerm)))
	add(judgeUnboundProcs(d.rows(fileUnboundRuns)))
	add(judgePanelUpgrade(d.rows(fileUpReleases), d.rows(fileUpPanel), d.rows(fileUpProbes)))
	add(judgeUpgradeCut(d.rows(fileUpReleases), d.rows(fileUpCut), d.rows(fileUpCutProbes)))

	failover, _ := m.int("FAILOVER_MAX_SECONDS")
	for _, c := range []struct{ name, step string }{{"panel", "power-off-panel"}, {"primary", "power-off-primary"}} {
		grace := int64(0) // the panel is no part of the answer path, so no probe may fail at all
		if c.name == "primary" {
			grace = availabilityGrace(int64(failover))
		}
		marks := d.rows("power/" + c.name + ".marks")
		off, on := markTimes(marks)
		pr, pp := parseProbes(d.read("power/" + c.name + ".series"))
		add(pp)
		add(judgeAvailability("power-"+c.name, pr, off, on, grace, 30, 120, want))
		if c.name == "primary" {
			add(judgeFailover(d.rows(fileFailover), failover))
		}
		if s, ok := stepByName(steps, c.step); ok && (off < s.Start || on > s.End) {
			add([]string{"power-" + c.name + ": the power-off lies outside its step"})
		}
	}
	add(judgeReboot(d.rows(fileReboot)))
	add(judgeProtocols(d.rows(fileRebootAfter), want))
	add(judgeDoctor(d.read(fileDoctorRC), d.read(fileDoctorOut)))
	add(judgeBaseAlerts(d.rows(fileAlerts), 2))
	soakMin, ok := m.int("SOAK_MINUTES")
	if !ok || soakMin < 60 {
		add([]string{"meta: SOAK_MINUTES is not a number of at least 60"})
	}
	if s, ok := stepByName(steps, "soak"); ok {
		pr, pp := parseProbes(d.read(fileSoakProbes))
		add(pp)
		add(judgeSoak(s, max(soakMin, 60), pr, d.rows(fileSoakBeat), want))
	}
	return out
}
