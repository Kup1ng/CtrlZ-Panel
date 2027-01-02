package vmlab

// The judge of `kitback` over made evidence: a run that kept every promise is green, and each thing it must fail on turns it
// red with the sentence that names it.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kbTestRun is the evidence of the four cases, by path: from 1000 to 1100, rollback-real.sh done at 1080.
func kbTestRun() map[string]string {
	const old, verify, built = "1111111111111111", "2222222222222222", "3333333333333333"
	files := map[string]string{}
	for _, c := range kbCases() {
		d := "adopt/" + c.name() + "/"
		mode, floor := "manual", "5"
		if c.how == "timer" {
			mode = "auto"
		}
		if c.what == "full" {
			floor = "6"
		}
		facts := "from=1000\nto=1100\ndone=1080\nreal_rc=0\nbundle_sha=" + built + "\n" +
			"left_timers=0\nleft_services=0\nleft_guard_files=0\nleft_guard_enabled=-\nleft_guard_armed=no\nfresh_left=0\n"
		for _, node := range adoptNodeNames {
			end := "5"
			if node == c.node {
				end = floor
			}
			for _, s := range []struct{ when, floor string }{{"before", "5"}, {"after", end}} {
				k := node + "_" + s.when + "_"
				facts += k + "floor=" + s.floor + "\n" + k + "running=5\n" + k + "sha=" + old + "\n" + k + "verify=" + verify + "\n" + k + "down=none\n" + k + "restarts=0\n"
			}
		}
		files[d+"facts.txt"] = facts
		// The node check runs once more after a completed upgrade.
		checked := ""
		if c.what == "full" {
			checked = "NODECHK_OK\n"
		}
		files[d+"rollback-real.out"] = "NODECHK_PRE_B6\nNODECHK_OK\n" + "KEPT5_OK\n" + checked + "ROLLBACK_START mode=" + mode + " epoch=1\nROLLBACK_APPLIED\nROLLBACK_RESTORED\n" +
			"B6_REAL_ROLLBACK_OK " + c.how + " " + c.what + "\n"
		var dns strings.Builder
		for t := 1000; t <= 1100; t++ {
			for _, node := range adoptNodeNames {
				for _, stream := range kbStreams() {
					proto, kind, _ := strings.Cut(stream, " ")
					rcode, answer := "NOERROR", adoptAllowed
					if kind == "blk" {
						answer = adoptBlocked
					}
					// The node of the case stands still while it is changed.
					if node == c.node && t > 1020 && t < 1060 {
						rcode, answer = "FAIL", "-"
					}
					fmt.Fprintf(&dns, "%d.000\t%s\t%s\t%s\tq%d\t%s\t%s\n", t, node, proto, kind, t, rcode, answer)
				}
			}
		}
		files[d+"dns.tsv"] = dns.String()
		for _, node := range adoptNodeNames {
			files[d+node+"-before.txt"] = "versions/node 5\n"
			files[d+node+"-after.txt"] = "versions/node " + floor + "\n" +
				"upgrade ctrlz-upgrade.path enabled=disabled active=inactive\n" +
				"upgrade ctrlz-upgrade.service enabled=disabled active=inactive\n"
		}
	}
	return files
}

func kbTestJudge(t *testing.T, files map[string]string) string {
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
	out := judgeKitback(&labRun{d: d, m: meta{"NODE_COMMIT": kbNodeCommit}})
	return strings.Join(append(out, d.p...), "\n")
}

func TestKitbackJudge(t *testing.T) {
	if got := kbTestJudge(t, kbTestRun()); got != "" {
		t.Fatalf("a run that kept every promise was refused:\n%s", got)
	}
	// The first case: node2 by hand after a half-applied upgrade; node1 is the other node.
	const d = "adopt/half-manual-node2/"
	// The second case: node2 by the timer after a completed upgrade.
	const full = "adopt/full-timer-node2/"
	swap := func(file, old, new string) func(map[string]string) {
		return func(f map[string]string) {
			if !strings.Contains(f[file], old) {
				t.Fatalf("%s does not hold %q: the break breaks nothing", file, old)
			}
			f[file] = strings.Replace(f[file], old, new, 1)
		}
	}
	for _, c := range []struct {
		name, want string
		brk        func(map[string]string)
	}{
		{"missing case", "has no end line", func(f map[string]string) {
			delete(f, d+"facts.txt")
			delete(f, d+"rollback-real.out")
			delete(f, d+"dns.tsv")
		}},
		{"missing end line", "has no end line", swap(d+"rollback-real.out", "B6_REAL_ROLLBACK_OK", "B6_REAL_ROLLBACK_FAILED")},
		{"nothing installed", "installed nothing", swap(d+"rollback-real.out", "ROLLBACK_APPLIED", "ROLLBACK_NOT_NEEDED")},
		{"not on bundle 5", "not on bundle 5 as", swap(d+"facts.txt", "node2_after_running=5", "node2_after_running=6")},
		{"a unit down", "a unit of node2 is down", swap(d+"facts.txt", "node2_after_down=none", "node2_after_down=ctrlz-dns,")},
		{"a unit restarted", "restarted a unit of node1", swap(d+"facts.txt", "node1_after_restarts=0", "node1_after_restarts=1")},
		{"upgrade path enabled", "want neither enabled nor active", swap(d+"node2-after.txt",
			"path enabled=disabled", "path enabled=enabled")},
		{"upgrade service running", "want neither enabled nor active", swap(d+"node2-after.txt",
			"service enabled=disabled active=inactive", "service enabled=disabled active=activating")},
		{"upgrade units unread", "was not read", swap(d+"node2-after.txt", "upgrade ctrlz-upgrade.path", "unit ctrlz-upgrade.path")},
		{"a finding of the node check", "UNITS_RESTARTED", swap(full+"rollback-real.out",
			"KEPT5_OK\nNODECHK_OK", "KEPT5_OK\nGATE_FAIL P UNITS_RESTARTED: ctrlz-dns NRestarts=1 Result=success\nNODECHK_FAILED P")},
		{"a node check that died", "ended well 1 times, want 2", swap(full+"rollback-real.out", "KEPT5_OK\nNODECHK_OK\n", "KEPT5_OK\n")},
		{"a directory changed", "DIRS_DIFF", swap(full+"rollback-real.out", "KEPT5_OK\nNODECHK_OK\n",
			"KEPT5_OK\nGATE_FAIL E DIRS_DIFF: the changed directories are not the expected ones: > /var/lib/ctrlz/other root:root 700;\nNODECHK_OK\n")},
		{"not an untouched node", "did not start as an untouched node", swap(full+"facts.txt", "fresh_left=0", "fresh_left=2")},
		{"a timer left", "left_timers", swap(d+"facts.txt", "left_timers=0", "left_timers=1")},
		{"a guard left", "left_guard_files", swap(d+"facts.txt", "left_guard_files=0", "left_guard_files=2")},
		{"the other node lost", "the other node lost an answer", swap(d+"dns.tsv",
			"1040.000\tnode1\tdot\tok\tq1040\tNOERROR\t"+adoptAllowed, "1040.000\tnode1\tdot\tok\tq1040\tFAIL\t-")},
		{"unfiltered", "without the customer's rule", swap(d+"dns.tsv",
			"1070.000\tnode2\tdoh\tblk\tq1070\tNOERROR\t"+adoptBlocked, "1070.000\tnode2\tdoh\tblk\tq1070\tNOERROR\t"+adoptAllowed)},
		{"not back", "does not answer right after", swap(d+"dns.tsv",
			"1100.000\tnode2\tfree\tok\tq1100\tNOERROR\t"+adoptAllowed, "1100.000\tnode2\tfree\tok\tq1100\tFAIL\t-")},
	} {
		files := kbTestRun()
		c.brk(files)
		if got := kbTestJudge(t, files); !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q, the judge said:\n%s", c.name, c.want, got)
		}
	}
}
