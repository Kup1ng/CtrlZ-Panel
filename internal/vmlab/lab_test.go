package vmlab

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVMLab is p6-ops 11.5 and 11.6 (T-356 to T-358, T-362, T-363, T-365, T-366, T-373): it judges the log directory that
// scripts/vmlab/vmlab.sh collected from four KVM machines on a network with no route out. It is the one test of this
// package that reads the real world; every other test here proves a verdict on made-up text and must run everywhere.
//
// It runs only in the vmlab job: CTRLZ_VMLAB=1 turns it on and CTRLZ_VMLAB_LOGS names the directory. The shard runner
// accepts exactly this skip while CTRLZ_VMLAB is off (ci/ rule: package internal/vmlab, test TestVMLab). With the switch
// on, a missing directory is a failure and not a skip, because a green that judged nothing is worse than a red.
func TestVMLab(t *testing.T) {
	if os.Getenv("CTRLZ_VMLAB") != "1" {
		t.Skip("CTRLZ_VMLAB is not 1: this test judges the logs of a vmlab run on KVM machines, which only the vmlab job (or the owner's servers, O18) makes")
	}
	dir := os.Getenv("CTRLZ_VMLAB_LOGS")
	if dir == "" {
		t.Fatal("CTRLZ_VMLAB=1 but CTRLZ_VMLAB_LOGS, the directory the lab script collected its logs in, is not set")
	}
	secrets := readSecretList(t, os.Getenv("CTRLZ_VMLAB_SECRETS"))
	for _, p := range judgeLab(dir, secrets) {
		t.Error(p)
	}
}

// readSecretList reads the file of secret values (one per line) the script kept outside the log directory.
func readSecretList(t *testing.T, path string) []string {
	t.Helper()
	if path == "" {
		t.Fatal("CTRLZ_VMLAB_SECRETS, the file of secret values the script knew, is not set: without it the scan for secrets in the logs cannot run")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the list of secret values cannot be read: %v", err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// labDir reads files of a log directory; a missing or unreadable one is a problem, never a pass.
type labDir struct {
	root string
	p    problems
}

func (d *labDir) read(rel string) string {
	b, err := os.ReadFile(filepath.Join(d.root, filepath.FromSlash(rel)))
	if err != nil {
		d.p.add("files", "%s cannot be read (the script did not write it)", rel)
		return ""
	}
	return string(b)
}

func (d *labDir) rows(rel string) [][]string { return tsvRows(d.read(rel)) }

// judgeLab runs every verdict over a log directory and returns all that it found, so one red run shows every break.
func judgeLab(dir string, secrets []string) []string {
	d := &labDir{root: dir}
	var out []string
	add := func(p []string) { out = append(out, p...) }

	m, mp := parseMeta(d.read(fileMeta))
	add(mp)
	if m["RUNNER_KVM"] != "1" {
		add([]string{"meta: RUNNER_KVM is not 1, so this directory is not the log of a lab run"})
	}
	steps, sp := parseSteps(d.read(fileSteps))
	add(sp)
	add(judgeSteps(steps, 240*60))

	// 11.5: the outside link.
	roles, rp := m.roleAddrs()
	add(rp)
	recs, dp := parseDrops(d.read(fileDrops))
	add(dp)
	allow, ap := parseAllow(d.read(fileAllow))
	add(ap)
	roots, hp := parseRootHints(d.read(fileRootHints))
	add(hp)
	if b, ok := stepByName(steps, "boot"); ok {
		if last := lastEnd(steps); last > 0 {
			add(judgeNoEgress(recs, roles, allow, roots, float64(b.End), float64(last)))
		}
	}
	add(judgeCanaries(recs, steps, roles))

	// 11.6, in the order of its script.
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
	add(judgeL13Load(d.rows(fileL13)))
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
	add(judgeAlerts(d.rows(fileAlerts)))
	soakMin, ok := m.int("SOAK_MINUTES")
	if !ok || soakMin < 60 {
		add([]string{"meta: SOAK_MINUTES is not a number of at least 60"})
	}
	if s, ok := stepByName(steps, "soak"); ok {
		pr, pp := parseProbes(d.read(fileSoakProbes))
		add(pp)
		add(judgeSoak(s, max(soakMin, 60), pr, d.rows(fileSoakBeat), want))
	}

	// Last: every collected file, for a secret.
	files := map[string]string{}
	_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		if info, ierr := e.Info(); ierr == nil && info.Size() < 64<<20 {
			if b, rerr := os.ReadFile(path); rerr == nil {
				rel, _ := filepath.Rel(dir, path)
				files[filepath.ToSlash(rel)] = string(b)
			}
		}
		return nil
	})
	add(judgeNoSecrets(files, secrets))
	// A file the script did not write is a finding of its own. These lines were collected by read and never returned, so a verdict
	// that accepts an empty file (the alerts, say) passed a lab whose file was missing.
	add(d.p)
	return out
}

func lastEnd(steps []stepRow) int64 {
	var e int64
	for _, s := range steps {
		e = max(e, s.End)
	}
	return e
}

// markTimes reads power/<name>.marks rows (off|on, epoch).
func markTimes(rows [][]string) (off, on int64) {
	for _, r := range rows {
		if len(r) != 2 {
			continue
		}
		var v int64
		for _, c := range r[1] {
			if c < '0' || c > '9' {
				v = 0
				break
			}
			v = v*10 + int64(c-'0')
		}
		switch r[0] {
		case "off":
			off = v
		case "on":
			on = v
		}
	}
	return off, on
}
