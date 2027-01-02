package vmlab

// The judges of the three scenarios of the bundle 7 night kit over made evidence: a run that kept every promise is green, and
// each thing it must fail on turns it red with the sentence that names it. Each judge reads exactly the files it requires.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var (
	knTestOld   = strings.Repeat("1", 64)
	knTestNew   = strings.Repeat("3", 64)
	knTestOther = strings.Repeat("2", 64)
)

const knTestCommit = "4444444444444444444444444444444444444444"

var knTestTree = strings.Repeat("5", 64)

// knTestState is the state facts of one node at one moment.
func knTestState(node, when, floor, running, sha string) string {
	k := node + "_" + when + "_"
	return k + "floor=" + floor + "\n" + k + "running=" + running + "\n" + k + "sha=" + sha + "\n" + k + "verify=" + knTestOther +
		"\n" + k + "down=none\n" + k + "restarts=0\n"
}

// knTestDNS is the prober from 1000 to 2000: the node stood stands still for a few seconds from 1300.
func knTestDNS(stood string) string {
	var b strings.Builder
	for t := 1000; t <= 2000; t++ {
		for _, node := range adoptNodeNames {
			for _, stream := range kbStreams() {
				proto, kind, _ := strings.Cut(stream, " ")
				rcode, answer := "NOERROR", adoptAllowed
				if kind == "blk" {
					answer = adoptBlocked
				}
				if node == stood && t > 1300 && t < 1308 {
					rcode, answer = "FAIL", "-"
				}
				fmt.Fprintf(&b, "%d.000\t%s\t%s\t%s\tq%d\t%s\t%s\n", t, node, proto, kind, t, rcode, answer)
			}
		}
	}
	return b.String()
}

// knTestStand is the prober's rows with the node's plain "ok" stream unanswered from from to to.
func knTestStand(dns, node string, from, to int) string {
	for t := from; t <= to; t++ {
		dns = strings.Replace(dns, knTestRow(t, node, "plain", "ok", adoptAllowed), fmt.Sprintf("%d.000\t%s\tplain\tok\tq%d\tFAIL\t-\n", t, node, t), 1)
	}
	return dns
}

// knTestProbe is a probe file of n lines, one every five seconds.
func knTestProbe(n int) string {
	var b strings.Builder
	for i := range n {
		s := 3600 + 5*i
		fmt.Fprintf(&b, "%02d:%02d:%02d a REFUSED answers=0 | b REFUSED answers=0\n", s/3600, s/60%60, s%60)
	}
	return b.String()
}

func knTestSetup() map[string]string {
	return map[string]string{
		"adopt/prepare/facts.txt":            "root_versions=2 2\nsigned_node1=ok\nsigned_node2=ok\n",
		"adopt/prepare/root.txt":             "ROOT_INSTALL rc=4\n",
		"adopt/live-node2/facts.txt":         "real_rc=0\n" + knTestState("node1", "after", "5", "5", knTestOld) + knTestState("node2", "before", "5", "5", knTestOld) + knTestState("node2", "after", "6", "5", knTestOld),
		"adopt/live-node2/rollback-real.out": "ROLLBACK_APPLIED\nB6_REAL_ROLLBACK_OK manual full\n",
		"adopt/kit/facts.txt":                "copy_kit=21\ncopy_panel=5\nfiles=35\nnode_commit=" + knTestCommit + "\nnew_sha=" + knTestNew + "\nbv=1.15.0\nnode_tree=" + knTestTree + "\nnode_tree_want=" + knTestTree + "\n",
		"adopt/kit/sums.out":                 "PINS_B7_WRITTEN a\nSHA256SUMS 21 files, sha256 b\nANCHOR7 c\nB7_CHECK_OK 21 files\nCHECK_OK files=6\n",
	}
}

func knTestReadings(files map[string]string) {
	files["adopt/last-night/s01.out"] = "  ok\nBASELINE_OK\n"
	files["adopt/last-night/s02.out"] = "STATIC_OK\n"
	files["adopt/last-night/d01.out"] = "DOMAIN_SNAP_OK\n"
	files["adopt/night-prep/facts.txt"] = "sim_start=0102\nrc=0\nseconds=40\n"
	files["adopt/night-prep/out.txt"] = "PREP_OK\n"
}

// knTestRun is a good run of node n, and its baseline step when base is set.
func knTestRun(files map[string]string, n int, base bool) {
	name, node, other := fmt.Sprintf("night-run%d", n), fmt.Sprintf("node%d", n), fmt.Sprintf("node%d", 3-n)
	facts := "from=1000\nto=2000\ndone=1900\nsim_start=0105\nrc=0\nseconds=1020\n" + knTestState(node, "after", "7", "7", knTestNew)
	if n == 2 {
		facts += knTestState(node, "before", "6", "5", knTestOld) + knTestState(other, "before", "5", "5", knTestOld) +
			knTestState(other, "after", "5", "5", knTestOld)
	} else {
		facts += knTestState(node, "before", "5", "5", knTestOld) + knTestState(other, "before", "7", "7", knTestNew) +
			knTestState(other, "after", "7", "7", knTestNew)
	}
	d := "adopt/" + name + "/"
	files[d+"facts.txt"] = facts
	files[d+"out.txt"] = "NODECHK_OK\nUPGRADE_DONE E=1\nNFT_GUARD_STEADY\nUNITS_ACTIVE\nUNITS_ACTIVE\nNODE_B7_JOURNAL_OK\nNFT_GUARD_STEADY\n" +
		"FINDINGS rank=0 words:\nNODE_B7_ACCEPTED\n"
	files[d+"probe.txt"] = knTestProbe(40)
	files[d+"soak.txt"] = knTestProbe(120)
	files[d+"dns.tsv"] = knTestDNS(node)
	files[d+"gaps.txt"] = "gap node1 plain ok 1.0 s\n"
	if base {
		b := fmt.Sprintf("adopt/night-base%d/", n)
		files[b+"facts.txt"] = "rc=0\n"
		files[b+"out.txt"] = fmt.Sprintf("BASELINE_NODE_OK n%d release=1.15.0/7\n", n)
	}
}

func knTestNight() map[string]string {
	files := knTestSetup()
	knTestReadings(files)
	knTestRun(files, 2, true)
	knTestRun(files, 1, true)
	return files
}

func knTestBad() map[string]string {
	files := knTestSetup()
	knTestReadings(files)
	knTestRun(files, 2, true)
	const d = "adopt/night-run1/"
	files[d+"facts.txt"] = "from=1000\nto=2000\ndone=1900\nrc=1\nseconds=1400\nkills=3\n" +
		knTestState("node1", "before", "5", "5", knTestOld) + knTestState("node2", "before", "7", "7", knTestNew) +
		knTestState("node1", "after", "7", "5", knTestOld) + knTestState("node2", "after", "7", "5", knTestOld)
	files[d+"out.txt"] = "GATE_FAIL P UNITS_RESTARTED: ctrlz-dns NRestarts=1\nROLLBACK_DONE node1 notes=2 NODE_TRUTH\n" +
		"NODE2_GOES_BACK_TOO node1 is healthy on bundle 5: both nodes run one release\nROLLBACK_DONE node2 notes=2 NODE_TRUTH\nNODE2_ROLLED_BACK\n"
	files[d+"dns.tsv"] = knTestDNS("node1")
	files[d+"gaps.txt"] = "gap node1 plain ok 70.0 s\n"
	return files
}

func knTestBack() map[string]string {
	files := knTestSetup()
	files["adopt/snapshot/facts.txt"] = "snapshot_node1=taken\nsnapshot_node2=taken\n"
	for _, c := range knCases() {
		d, other := "adopt/"+c.name()+"/", "node1"
		if c.node == other {
			other = "node2"
		}
		mode, floor := "manual", c.floor
		if c.how == "timer" {
			mode = "auto"
		}
		if c.what == "full" {
			floor = "7"
		}
		files[d+"facts.txt"] = "from=1000\nto=2000\ndone=1900\nreal_rc=0\nbundle_sha=" + knTestNew + "\n" +
			knTestState(c.node, "before", c.floor, "5", knTestOld) + knTestState(c.node, "after", floor, "5", knTestOld) +
			knTestState(other, "before", "5", "5", knTestOld) + knTestState(other, "after", "5", "5", knTestOld)
		files[d+"rollback-real.out"] = "STARTING_STATE floor=" + c.floor + "\nNODECHK_OK\nKEPT5_OK\nROLLBACK_START mode=" + mode +
			" epoch=1\nROLLBACK_APPLIED\nROLLBACK_RESTORED\nB7_REAL_ROLLBACK_OK " + c.how + " " + c.what + " floor=" + c.floor + "\n"
		files[d+"dns.tsv"] = knTestDNS(c.node)
		files[d+"gaps.txt"] = "gap node1 plain ok 1.0 s\n"
		files[d+"stage-logs.txt"] = "total 4\n"
	}
	return files
}

// knTestJudge runs the judge of word over the files and returns what it says and what it read.
func knTestJudge(t *testing.T, word string, files map[string]string) (string, map[string]bool) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d := &labDir{root: dir}
	out := scenarios[word].Judge(&labRun{d: d, m: meta{"NODE_COMMIT": knTestCommit}})
	return strings.Join(append(out, d.p...), "\n"), d.reads
}

// knBreak is one broken promise: old becomes new in file, once or everywhere.
type knBreak struct{ name, want, file, old, new string }

func knTestBreaks(t *testing.T, word string, good func() map[string]string, breaks []knBreak) {
	t.Helper()
	got, reads := knTestJudge(t, word, good())
	if got != "" {
		t.Fatalf("%s: a run that kept every promise was refused:\n%s", word, got)
	}
	var listed []string
	for _, f := range scenarios[word].files() {
		// The run's own files (meta, steps, the outside link) are the frame's and not this judge's.
		if !strings.HasPrefix(f.Path, "adopt/") {
			continue
		}
		if slices.Contains(listed, f.Path) {
			t.Errorf("%s: %s is listed twice", word, f.Path)
		}
		listed = append(listed, f.Path)
		// The gaps and the kit's logs are for the person who believes the run.
		if base := filepath.Base(f.Path); !reads[f.Path] && base != "gaps.txt" && base != "stage-logs.txt" {
			t.Errorf("%s: %s is required and no verdict reads it", word, f.Path)
		}
	}
	for f := range reads {
		if !slices.Contains(listed, f) {
			t.Errorf("%s: %s is read by a verdict and not required", word, f)
		}
	}
	for _, b := range breaks {
		files := good()
		if !strings.Contains(files[b.file], b.old) {
			t.Fatalf("%s, %s: %s does not hold %q: the break breaks nothing", word, b.name, b.file, b.old)
		}
		files[b.file] = strings.Replace(files[b.file], b.old, b.new, 1)
		if got, _ := knTestJudge(t, word, files); !strings.Contains(got, b.want) {
			t.Errorf("%s, %s: want %q, the judge said:\n%s", word, b.name, b.want, got)
		}
	}
}

// knTestRow is one row of the made prober.
func knTestRow(t int, node, proto, kind, answer string) string {
	return fmt.Sprintf("%d.000\t%s\t%s\t%s\tq%d\tNOERROR\t%s\n", t, node, proto, kind, t, answer)
}

func TestKitNightJudge(t *testing.T) {
	const run2, run1, base1 = "adopt/night-run2/", "adopt/night-run1/", "adopt/night-base1/"
	knTestBreaks(t, "kitnight", knTestNight, []knBreak{
		{"root version 1", "root version 2", "adopt/prepare/facts.txt", "root_versions=2 2", "root_versions=2 1"},
		{"an unsigned lab", "signed names", "adopt/prepare/facts.txt", "signed_node2=ok", "signed_node2=no"},
		{"no root install", "was not installed on the panel", "adopt/prepare/root.txt", "rc=4", "rc=1"},
		{"bundle 6 not given back", "taken and given back", "adopt/live-node2/rollback-real.out", "B6_REAL_ROLLBACK_OK", "B6_REAL_ROLLBACK_FAILED"},
		{"node2 floor 5", "node2 is not as the live one", "adopt/live-node2/facts.txt", "node2_after_floor=6", "node2_after_floor=5"},
		{"a copy not held", "not held to the kit", "adopt/kit/facts.txt", "copy_kit=21", "copy_kit=20"},
		{"a wrong file count", "files, the live one", "adopt/kit/facts.txt", "files=35", "files=52"},
		{"another commit", "not to the build of this run", "adopt/kit/facts.txt", "node_commit=4", "node_commit=5"},
		{"another tree", "another tree than the night's", "adopt/kit/facts.txt", "node_tree_want=5", "node_tree_want=6"},
		{"a copy without a commit", "another tree than the night's", "adopt/kit/facts.txt", "node_tree_want=" + knTestTree, "node_tree_want=unset"},
		{"no read after the soak", "NODE_B7_JOURNAL_OK 0 times", run1 + "out.txt", "NODE_B7_JOURNAL_OK\n", ""},
		{"a check failed", "did not end well", "adopt/kit/sums.out", "CHECK_OK files=", "CHECK_FAIL files="},
		{"a reading failed", "STATIC_OK", "adopt/last-night/s02.out", "STATIC_OK", "STATIC_FAIL:ROOT_KEY"},
		{"prep refused", "PREP_OK", "adopt/night-prep/out.txt", "PREP_OK", "PREP_REFUSED"},
		{"not accepted", "one NODE_B7_ACCEPTED", run2 + "out.txt", "NODE_B7_ACCEPTED", "ROLLBACK_DONE node2 notes=2"},
		{"a finding", "the driver has a finding", run1 + "out.txt", "NODECHK_OK", "GATE_FAIL A PROBE_INCOMPLETE: 33 of 40"},
		{"a probe not ended", "had not ended", run1 + "out.txt", "NODECHK_OK", "PROBE_NOT_ENDED lines=40"},
		{"nothing upgraded", "upgraded nothing", run1 + "out.txt", "UPGRADE_DONE", "UPGRADE_SKIPPED"},
		{"a run too short", "a night takes", run1 + "facts.txt", "seconds=1020", "seconds=300"},
		{"a run too long", "a night takes", run1 + "facts.txt", "seconds=1020", "seconds=2000"},
		// The fault the kit was repaired for: 33 lines of 40.
		{"a probe read early", "lines of the probe, want 40", run2 + "probe.txt", knTestProbe(40), knTestProbe(33)},
		{"a soak read early", "lines of the probe, want 120", run2 + "soak.txt", knTestProbe(120), knTestProbe(100)},
		{"a probe too fast", "spans", run2 + "probe.txt", knTestProbe(40), strings.Repeat("01:00:00 a x | b y\n", 40)},
		{"node2 not upgraded", "want 7 and 7", run2 + "facts.txt", "node2_after_running=7", "node2_after_running=5"},
		{"the other node changed", "node1 after the case has", run2 + "facts.txt", "node1_after_sha=" + knTestOld, "node1_after_sha=" + knTestNew},
		{"a unit down", "is down or ended badly", run1 + "facts.txt", "node1_after_down=none", "node1_after_down=ctrlz-dns,"},
		{"a unit restarted", "restarted a unit of node1", run1 + "facts.txt", "node1_after_restarts=0", "node1_after_restarts=2"},
		{"the untouched node lost", "left alone lost an answer", run2 + "dns.tsv",
			knTestRow(1500, "node1", "dot", "ok", adoptAllowed), "1500.000\tnode1\tdot\tok\tq1500\tFAIL\t-\n"},
		{"unfiltered", "without the customer's rule", run2 + "dns.tsv",
			knTestRow(1500, "node2", "doh", "blk", adoptBlocked), knTestRow(1500, "node2", "doh", "blk", adoptAllowed)},
		{"a long silence", "stood still for", run2 + "dns.tsv", knTestDNS("node2"), knTestStand(knTestDNS("node2"), "node2", 1308, 1330)},
		{"not back", "does not answer right after", run1 + "dns.tsv",
			knTestRow(2000, "node1", "free", "ok", adoptAllowed), "2000.000\tnode1\tfree\tok\tq2000\tFAIL\t-\n"},
		{"a baseline difference", "found a difference", base1 + "out.txt", "BASELINE_NODE_OK", "BASELINE_UNEXPECTED n1 x\nBASELINE_NODE_OK"},
		{"another release", "did not end in", base1 + "out.txt", "release=1.15.0/7", "release=1.14.0/5"},
	})
}

func TestKitNightBadJudge(t *testing.T) {
	const d = "adopt/night-run1/"
	knTestBreaks(t, "kitnightbad", knTestBad, []knBreak{
		{"no kill", "proves nothing", d + "facts.txt", "kills=3", "kills=0"},
		{"accepted", "accepted a node whose", d + "out.txt", "NODE2_ROLLED_BACK", "NODE2_ROLLED_BACK\nNODE_B7_ACCEPTED"},
		{"node2 stays", "NODE2_GOES_BACK_TOO", d + "out.txt", "NODE2_GOES_BACK_TOO", "NODE2_STAYS"},
		{"node2 way back failed", "NODE2_ROLLED_BACK", d + "out.txt", "NODE2_ROLLED_BACK", "NODE2_ROLLBACK_FAILED"},
		{"node1 left on 7", "want 7 and 5", d + "facts.txt", "node1_after_running=5", "node1_after_running=7"},
		{"node2 left new", "node2 after the case has", d + "facts.txt", "node2_after_sha=" + knTestOld, "node2_after_sha=" + knTestNew},
		{"unfiltered", "without the customer's rule", d + "dns.tsv",
			knTestRow(1500, "node1", "doh", "blk", adoptBlocked), knTestRow(1500, "node1", "doh", "blk", adoptAllowed)},
		// Each is inside the bound of its node; only that they are at once is wrong.
		{"both silent at once", "both nodes stood still", d + "dns.tsv", knTestDNS("node1"),
			knTestStand(knTestStand(knTestDNS("node1"), "node1", 1320, 1335), "node2", 1320, 1335)},
		{"node2 silent too long", "node2 plain ok stood still", d + "dns.tsv", knTestDNS("node1"),
			knTestStand(knTestDNS("node1"), "node2", 1320, 1345)},
		{"node1 silent too long", "node1 plain ok stood still", d + "dns.tsv", knTestDNS("node1"),
			knTestStand(knTestDNS("node1"), "node1", 1320, 1420)},
	})
}

func TestKitNightBackJudge(t *testing.T) {
	// node1 by hand after a half-applied upgrade, and node2 by the timer after a completed one.
	const d, full = "adopt/back-half-manual-node1/", "adopt/back-full-timer-node2/"
	knTestBreaks(t, "kitnightback", knTestBack, []knBreak{
		{"no snapshot", "fresh nodes", "adopt/snapshot/facts.txt", "snapshot_node2=taken", "snapshot_node2="},
		{"failed", "B7_REAL_ROLLBACK_OK", d + "rollback-real.out", "B7_REAL_ROLLBACK_OK", "B7_REAL_ROLLBACK_FAILED"},
		{"another floor", "STARTING_STATE floor=6", full + "rollback-real.out", "STARTING_STATE floor=6", "STARTING_STATE floor=5"},
		{"not by the timer", "not started by timer", full + "rollback-real.out", "mode=auto", "mode=manual"},
		{"a finding of the node check", "UNITS_RESTARTED", full + "rollback-real.out", "KEPT5_OK", "GATE_FAIL P UNITS_RESTARTED: x"},
		{"a floor not raised", "want 7 and 5", full + "facts.txt", "node2_after_floor=7", "node2_after_floor=6"},
		{"not on the old binary", "node1 after the case has", d + "facts.txt", "node1_after_sha=" + knTestOld, "node1_after_sha=" + knTestNew},
		{"another bundle", "pinned bundle 7", d + "facts.txt", "bundle_sha=" + knTestNew, "bundle_sha=" + knTestOther},
		{"the other node lost", "left alone lost an answer", d + "dns.tsv",
			knTestRow(1500, "node2", "dot", "ok", adoptAllowed), "1500.000\tnode2\tdot\tok\tq1500\tFAIL\t-\n"},
		{"silent too long by hand", "node1 plain ok stood still", d + "dns.tsv", knTestDNS("node1"),
			knTestStand(knTestDNS("node1"), "node1", 1320, 1345)},
		{"silent too long after the timer", "node2 plain ok stood still", full + "dns.tsv", knTestDNS("node2"),
			knTestStand(knTestDNS("node2"), "node2", 1320, 1345)},
	})
}
