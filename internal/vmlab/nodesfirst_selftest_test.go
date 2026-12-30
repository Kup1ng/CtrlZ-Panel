package vmlab

// The judge of `nodesfirst` over made evidence: a run that kept every promise is green, and each promise broken in one way is
// red with the sentence that names it. A judge that no broken run can turn red would pass the night by saying nothing.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	nfTestOldSHA  = "1111111111111111111111111111111111111111111111111111111111111111"
	nfTestNewSHA  = "2222222222222222222222222222222222222222222222222222222222222222"
	nfTestNextSHA = "3333333333333333333333333333333333333333333333333333333333333333"
	nfTestTenant  = "7f0c3a52-9d1e-4c55-8a53-0d0a1c2b3e4f"
)

// nfTestMeta: each node's addresses, the main one first, the proxy's among them.
var nfTestMeta = meta{"ADDR_node1": "10.77.0.11,10.77.0.211,10.77.0.221", "ADDR_node2": "10.77.0.12,10.77.0.212,10.77.0.222"}

// nfTestDNS is the prober's rows of a case from 1000 to 1100. mod may change the answer of one row, or drop it with "".
func nfTestDNS(name string, mod func(t int, node, proto, kind string) (string, string)) string {
	var b strings.Builder
	seq := 0
	for t := 1000; t <= 1100; t++ {
		for _, node := range adoptNodeNames {
			for _, proto := range adoptProtos {
				for _, kind := range []string{"blk", "ok"} {
					seq++
					rcode, answer := "NOERROR", adoptAllowed
					if kind == "blk" {
						answer = adoptBlocked
					}
					if mod != nil {
						if r, a := mod(t, node, proto, kind); r != "" {
							rcode, answer = r, a
						}
					}
					fmt.Fprintf(&b, "%d.000\t%s\t%s\t%s\tq%d-%s-%s-%s.%s.vmlab-faults.com\t%s\t%s\n",
						t, node, proto, kind, seq, node, proto, name, kind, rcode, answer)
				}
			}
		}
	}
	return b.String()
}

// nfSilent makes node silent from a to b-1.
func nfSilent(node string, a, b int) func(int, string, string, string) (string, string) {
	return func(t int, n, _, _ string) (string, string) {
		if n == node && t >= a && t < b {
			return "FAIL", "-"
		}
		return "", ""
	}
}

func nfTestCH(dns string) string {
	var b strings.Builder
	for _, r := range tsvRows(dns) {
		if len(r) == 7 && r[5] != "FAIL" {
			fmt.Fprintf(&b, "%s\t%s\t1\n", r[4], nfTestTenant)
		}
	}
	return b.String()
}

func nfTestState(node, when, floor, running, sha string) string {
	k := node + "_" + when + "_"
	return k + "floor=" + floor + "\n" + k + "running=" + running + "\n" + k + "sha=" + sha + "\n" + k + "down=none\n" + k + "restarts=0\n"
}

func nfTestViews() string {
	var b strings.Builder
	for _, n := range adoptNodeNames {
		b.WriteString(n + "_hb_age=4\n" + n + "_lag=0\n" + n + "_quarantined=0\n" + n + "_isolated=false\n")
	}
	b.WriteString("peers=10.77.0.11 10.77.0.12 \n")
	return b.String()
}

// nfTestEvidence is the evidence of a run that kept every promise: old version 100, the release 201, the next one 202.
func nfTestEvidence() map[string]string {
	f := map[string]string{
		"features/facts.txt": "free=on\nlearning=on\n",
		"location/facts.txt": "config_stored=yes\nexit_probed=yes\n",
	}
	span := "from=1000\nto=1100\n"
	old := func(n, when string) string { return nfTestState(n, when, "100", "100", nfTestOldSHA) }
	new1 := func(when string) string { return nfTestState("node1", when, "201", "201", nfTestNewSHA) }
	new2 := func(when string) string { return nfTestState("node2", when, "201", "201", nfTestNewSHA) }
	next2 := func(when string) string { return nfTestState("node2", when, "202", "202", nfTestNextSHA) }
	policy := ""
	free := ""
	learn := ""
	counters := ""
	for i, n := range adoptNodeNames {
		policy += n + "\tbefore\tNOERROR\t11.78.0.1\t0\n" + n + "\tafter\tNOERROR\t0.0.0.0\t12\n"
		free += n + "\tNOERROR\t11.78.0.1\n"
		learn += n + "\t11.77.0.4" + strconv.Itoa(5+i) + "\tNOERROR\t11.78.0.1\tlisted\n"
		counters += n + "\t0\t10\n"
	}
	for _, c := range []nfCase{nfBefore, nfUpgrade2, nfMixed, nfRollback, nfAgain, nfUpgrade1, nfBothNew, nfReboot} {
		var mod func(int, string, string, string) (string, string)
		if c.down != "" {
			mod = nfSilent(c.down, 1030, 1040)
		}
		f[c.name+"/dns.tsv"] = nfTestDNS(c.name, mod)
		f[c.name+"/free.tsv"] = free
	}
	f["before/facts.txt"] = span + old("node1", "before") + old("node2", "before") + nfTestViews()
	f["upgrade-2/facts.txt"] = span + "version=201\nold_version=100\nbundle_sha=" + nfTestNewSHA + "\nupgrade_exit=0\nupgrade_done=1060\n" +
		old("node1", "before") + old("node2", "before") + old("node1", "after") + new2("after")
	f["mixed/facts.txt"] = span + old("node1", "now") + new2("now") + nfTestViews()
	f["rollback-2/facts.txt"] = span + "rollback_exit=0\nupgrade_done=1060\n" + old("node1", "before") + old("node1", "after") +
		nfTestState("node2", "after", "201", "100", nfTestOldSHA)
	f["again-2/facts.txt"] = span + "version=202\nbundle_sha=" + nfTestNextSHA + "\nupgrade_exit=0\nupgrade_done=1060\n" +
		old("node1", "before") + old("node1", "after") + next2("after")
	f["upgrade-1/facts.txt"] = span + "version=201\nbundle_sha=" + nfTestNewSHA + "\nupgrade_exit=0\nupgrade_done=1060\n" +
		next2("before") + next2("after") + new1("after")
	f["both-new/facts.txt"] = span + new1("now") + next2("now") + nfTestViews()
	f["reboot/facts.txt"] = span + "hub_down=closed\nhub_down_after=closed\nnode_back=1060\n" + next2("after") + nfTestViews()
	for _, c := range []string{"before", "mixed", "both-new"} {
		f[c+"/learn.tsv"] = learn
	}
	for _, c := range []string{"mixed", "rollback-2", "both-new", "reboot"} {
		f[c+"/policy.tsv"] = policy
	}
	for _, c := range []string{"mixed", "both-new", "reboot"} {
		f[c+"/ch.tsv"] = nfTestCH(f[c+"/dns.tsv"])
	}
	for _, c := range []string{"mixed", "both-new"} {
		f[c+"/counters.tsv"] = counters
	}
	f["before/loc.tsv"] = "node1\tnode1\tNOERROR\t11.78.0.1\tno\nnode2\tnode2\tNOERROR\t11.78.0.1\tno\n"
	f["mixed/loc.tsv"] = "node1\tnode1\tNOERROR\t11.78.0.1\tno\nnode2\tnode2\tNOERROR\t10.77.0.212\texit\n" +
		"node2\tnode1\tNOERROR\t10.77.0.212\tno\n"
	f["both-new/loc.tsv"] = "node1\tnode1\tNOERROR\t10.77.0.211\texit\nnode1\tnode2\tNOERROR\t10.77.0.211\texit\n" +
		"node2\tnode1\tNOERROR\t10.77.0.212\texit\nnode2\tnode2\tNOERROR\t10.77.0.212\texit\n"
	f["reboot/loc.tsv"] = "node2\tnode2\tNOERROR\t10.77.0.212\texit\n"
	f["mixed/peer.tsv"] = "node1\tin\t10.77.0.12\nnode1\treach\t10.77.0.12\nnode2\tout\t10.77.0.11\nnode2\treach\t10.77.0.11\n"
	f["both-new/peer.tsv"] = f["mixed/peer.tsv"] + "node1\tout\t10.77.0.12\nnode2\tin\t10.77.0.11\n"
	return f
}

func nfTestJudge(t *testing.T, files map[string]string) []string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, "adopt", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d := &labDir{root: root}
	got := judgeNodesFirst(&labRun{d: d, m: nfTestMeta})
	return append(got, d.p...)
}

func TestNodesFirstJudge(t *testing.T) {
	good := nfTestEvidence()
	if got := nfTestJudge(t, good); len(got) != 0 {
		t.Fatalf("a run that kept every promise is red:\n%s", strings.Join(got, "\n"))
	}
	// Every file the judge reads is one the registration requires, and the made run holds every required one.
	for _, f := range nfFiles() {
		if strings.TrimSpace(good[strings.TrimPrefix(f.Path, "adopt/")]) == "" {
			t.Errorf("the made run has no %s", f.Path)
		}
	}
	swap := func(name, old, new string) func(map[string]string) {
		return func(f map[string]string) {
			if !strings.Contains(f[name], old) {
				t.Fatalf("%s holds no %q to change", name, old)
			}
			f[name] = strings.Replace(f[name], old, new, 1)
		}
	}
	dns := func(name string, mod func(int, string, string, string) (string, string)) func(map[string]string) {
		return func(f map[string]string) { f[name+"/dns.tsv"] = nfTestDNS(name, mod) }
	}
	for _, c := range []struct {
		what  string
		brk   func(map[string]string)
		wants string
	}{
		{"the untouched node loses one answer", dns("upgrade-2", nfSilent("node1", 1030, 1031)),
			"upgrade-2: node1, which was not being changed, lost or changed"},
		{"the upgraded node is silent too long", dns("upgrade-2", nfSilent("node2", 1030, 1047)),
			"upgrade-2: node2 plain blk gave no right answer for"},
		{"the upgraded node never comes back", dns("upgrade-1", nfSilent("node1", 1050, 1101)),
			"upgrade-1: node1 dot ok never answered right again"},
		{"the upgraded node answers without the policy", dns("again-2", func(t int, n, p, k string) (string, string) {
			if n == "node2" && p == "doh" && k == "blk" && t == 1035 {
				return "NOERROR", adoptAllowed
			}
			return "", ""
		}), "again-2: node2 doh blk answered without the customer's policy"},
		{"the way back takes too long", dns("rollback-2", nfSilent("node2", 1030, 1050)), "rollback-2: node2 plain ok gave no right answer"},
		{"the pair loses one answer in the mixed state", dns("mixed", nfSilent("node2", 1050, 1051)),
			"mixed: node2, which was not being changed"},
		{"the location works before the upgrade", swap("before/loc.tsv", "11.78.0.1\tno", "10.77.0.211\texit"),
			"without the fault of D199"},
		{"the location does not work on the new node", swap("mixed/loc.tsv", "10.77.0.212\texit", "11.78.0.1\tno"),
			"the location does not work"},
		{"the pair's grant does not arrive", swap("both-new/loc.tsv", "node2\tnode1\tNOERROR\t10.77.0.212\texit", "node2\tnode1\tNOERROR\t10.77.0.212\tno"),
			"the pair's link does not work from node2 to node1"},
		{"the link is not up", swap("mixed/peer.tsv", "node2\tout", "node2\treach"), "the pair's link from node2 to node1 is not up"},
		{"the listener is not reached", swap("both-new/peer.tsv", "node1\treach", "node1\tunreachable"),
			"node1 does not reach the pair's listener"},
		{"the old node takes a rule too slowly", swap("mixed/policy.tsv", "0.0.0.0\t12", "0.0.0.0\t140"), "mixed: node1 took"},
		{"a node takes no rule after the way back", swap("rollback-2/policy.tsv", "node2\tafter\tNOERROR\t0.0.0.0", "node2\tafter\tNOERROR\t11.78.0.1"),
			"rollback-2: node2 did not take the new rule"},
		{"a node's Heartbeat stops", swap("mixed/facts.txt", "node2_hb_age=4", "node2_hb_age=90"), "no fresh Heartbeat of node2"},
		{"a node applies nothing", swap("both-new/facts.txt", "node1_lag=0", "node1_lag=7"), "node1 is \"7\" entries behind"},
		{"the analytics of a node never arrive", func(f map[string]string) {
			var kept []string
			for _, l := range strings.Split(f["mixed/ch.tsv"], "\n") {
				if !strings.Contains(l, "-node2-") {
					kept = append(kept, l)
				}
			}
			f["mixed/ch.tsv"] = strings.Join(kept, "\n")
		}, "mixed: 606 of 1212 answered questions never reached ClickHouse"},
		{"the node runs another binary", swap("upgrade-2/facts.txt", "node2_after_sha="+nfTestNewSHA, "node2_after_sha="+nfTestOldSHA),
			"upgrade-2: node2 holds the ctrlz-node"},
		{"the run on the node failed", swap("upgrade-1/facts.txt", "upgrade_exit=0", "upgrade_exit=1"), "upgrade-1: upgrade_exit is \"1\""},
		{"the other node was touched", swap("upgrade-1/facts.txt", "node2_after_running=202", "node2_after_running=201"),
			"upgrade-1: node2 runs \"201\""},
		{"the floor is lowered", swap("rollback-2/facts.txt", "node2_after_floor=201", "node2_after_floor=100"), "the floor of node2"},
		{"a unit restarts", swap("again-2/facts.txt", "node2_after_restarts=0", "node2_after_restarts=2"), "systemd restarted a unit of node2"},
		{"a unit is down", swap("reboot/facts.txt", "node2_after_down=none", "node2_after_down=ctrlz-proxy,"), "units that are not active"},
		{"free DNS stops", swap("upgrade-2/free.tsv", "node2\tNOERROR", "node2\tFAIL"), "upgrade-2: free DNS of node2"},
		{"free counters stop", swap("both-new/counters.tsv", "node2\t0\t10", "node2\t10\t10"), "counters of node2 did not reach"},
		{"an address is not learned", swap("mixed/learn.tsv", "listed", "missing"), "mixed: the panel never listed"},
		{"the panel was not stopped", swap("reboot/facts.txt", "hub_down=closed", "hub_down=open"), "the panel was not stopped"},
		{"the panel did not turn learning on", swap("features/facts.txt", "learning=on", "learning="), "address learning"},
	} {
		f := map[string]string{}
		for k, v := range good {
			f[k] = v
		}
		c.brk(f)
		got := strings.Join(nfTestJudge(t, f), "\n")
		if !strings.Contains(got, c.wants) {
			t.Errorf("%s: no problem says %q:\n%s", c.what, c.wants, got)
		}
	}
}
