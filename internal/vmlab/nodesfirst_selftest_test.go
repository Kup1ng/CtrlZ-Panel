package vmlab

// The judge of `nodesfirst` over made evidence: a run that kept every promise is green, and each promise broken in one way is
// red with the sentence that names it. A judge that no broken run can turn red would pass the night by saying nothing.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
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

// nfTestDNS is the prober's rows of a case from 1000 to 1100. mod may change the answer of one row, or drop it with the
// rcode "drop".
func nfTestDNS(name string, mod func(t int, node, proto, kind string) (string, string)) string {
	var b strings.Builder
	seq := 0
	for t := 1000; t <= 1100; t++ {
		for _, node := range adoptNodeNames {
			for _, stream := range nfStreams() {
				proto, kind, _ := strings.Cut(stream, " ")
				seq++
				rcode, answer := "NOERROR", adoptAllowed
				if kind != "ok" {
					answer = adoptBlocked
				}
				if mod != nil {
					if r, a := mod(t, node, proto, kind); r != "" {
						rcode, answer = r, a
					}
				}
				if rcode == "drop" {
					continue
				}
				under := kind
				if proto == "free" {
					under = "free"
				}
				fmt.Fprintf(&b, "%d.000\t%s\t%s\t%s\tq%d-%s-%s-%s.%s.vmlab-faults.com\t%s\t%s\n",
					t, node, proto, kind, seq, node, proto, name, under, rcode, answer)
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
		if len(r) == 7 && r[5] != "FAIL" && r[2] != "free" {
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

// nfTestNode is what env.tsv holds of a node at one time: the directories it has beyond those of every node, and whether it
// runs the new release.
type nfTestNode struct {
	extra []string
	isNew bool
}

func nfTestEnv(node string, before, after nfTestNode) string {
	var b strings.Builder
	for i, n := range []nfTestNode{before, after} {
		when := nfWhens[i]
		row := func(kind, value string) { b.WriteString(node + "\t" + when + "\t" + kind + "\t" + value + "\n") }
		row("listen", "tcp 10.77.0.12:53 ctrlz-dns")
		row("listen", "udp 10.77.0.12:53 ctrlz-dns")
		row("nft", "inet ctrlz_agent: table inet ctrlz_agent {")
		row("nft", "inet ctrlz_agent: \tchain input {")
		row("dir", "/var/lib/ctrlz ctrlz-agent:ctrlz 2750")
		row("dir", "/var/lib/ctrlz/state ctrlz-agent:ctrlz 700")
		row("dir", "/var/lib/ctrlz/bundles/node ctrlz-agent:ctrlz 700")
		row("dir", "/var/lib/ctrlz/image/00000000000000000007 ctrlz-agent:ctrlz 2750")
		if i == 1 {
			// A newer image, and one still being written: neither is a difference of the releases.
			row("dir", "/var/lib/ctrlz/image/00000000000000000008.1 ctrlz-agent:ctrlz 2750")
			row("dir", "/var/lib/ctrlz/image/.00000000000000000009.tmp-0123456789ab ctrlz-agent:ctrlz 700")
		}
		for _, d := range n.extra {
			row("dir", d)
		}
		row("chrony", "10.77.0.10 NTS")
		limit := "max"
		if n.isNew {
			limit = "3000000000"
		}
		row("mem", "ctrlz-dns 120000000 "+limit+" 0")
		row("mem", "ctrlz-unbound 40000000 max 0")
		row("mem", "ctrlz-unbound-free 30000000 max 0")
		if i == 1 {
			row("journal", "0 0 0")
		}
	}
	return b.String()
}

// nfTestAsks is asks.tsv of a change: newBefore and newAfter name the nodes that run the new release at each time.
func nfTestAsks(newBefore, newAfter []string) string {
	var b strings.Builder
	for i, isNew := range [][]string{newBefore, newAfter} {
		for _, node := range adoptNodeNames {
			byName := "NOERROR\t" + adoptBlocked
			if slices.Contains(isNew, node) {
				byName = "HTTP421\t-"
			}
			for _, q := range [][2]string{
				{"doq-blk", "NOERROR\t0.0.0.0"}, {"doq-ok", "NOERROR\t11.78.0.1"}, {"doh3-blk", "NOERROR\t0.0.0.0"}, {"doh3-ok", "NOERROR\t11.78.0.1"},
				{"doh-own", "NOERROR\t0.0.0.0"}, {"doh-node", byName}, {"dot-own", "REFUSED\t-"}, {"dot-node", "REFUSED\t-"},
			} {
				b.WriteString(nfWhens[i] + "\t" + node + "\t" + q[0] + "\t" + q[1] + "\n")
			}
		}
	}
	return b.String()
}

// nfTestProxy is the proxy address of a node of nfTestMeta.
func nfTestProxy(node string) string { return "10.77.0.21" + strings.TrimPrefix(node, "node") }

func nfTestCold() string {
	var b strings.Builder
	for _, when := range nfWhens {
		for _, node := range adoptNodeNames {
			for _, port := range []string{"443", "80"} {
				b.WriteString(when + "\t" + node + "\t1\t-\t" + nfTestProxy(node) + "\t0\t" + port + "\tclosed\t4\n")
			}
		}
	}
	return b.String()
}

func nfTestBlock() string {
	var b strings.Builder
	for _, when := range nfWhens {
		for _, node := range adoptNodeNames {
			// A node whose ctrlz-dns the change restarted shows the default page.
			shown := map[string]string{"before": "page", "after": "default"}[when]
			b.WriteString(when + "\t" + node + "\t1\tNOERROR\t" + nfTestProxy(node) + "\t1\t80\t" + shown + "\t12\n")
		}
	}
	// The old node1 refuses the new node2's grant: its page does not come, and that is the mixed pair's.
	b.WriteString("after\tnode2\t1\tNOERROR\t10.77.0.211\t2\t80\tclosed\t5001\n")
	return b.String()
}

// nfTestLoc is one row of loc.tsv: the redirected name asked from node was answered addr at place of its answer.
func nfTestLoc(node, addr string, place int) string {
	return fmt.Sprintf("%s\t1\tNOERROR\t%s\t%d\t-\t-\t0\n", node, addr, place)
}

// nfTestReboot: node2 is gone from 1002 to 1010, and its free address refuses until the node hears the hub at 1033.
func nfTestReboot(t int, node, proto, _ string) (string, string) {
	switch {
	case node != "node2":
	case t >= 1002 && t < 1010:
		return "FAIL", "-"
	case proto == "free" && t >= 1010 && t < 1033:
		return "REFUSED", "-"
	}
	return "", ""
}

// nfTestEvidence is the evidence of a run that kept every promise: old version 100, the release 201, the next one 202.
func nfTestEvidence() map[string]string {
	f := map[string]string{
		"features/facts.txt":  "free=on\nlearning=on\n",
		"location/facts.txt":  "config_stored=yes\nexit_probed=yes\n",
		"catalogue/facts.txt": "loaded=yes\n",
		"blockpage/facts.txt": "page=on\n",
	}
	span := "from=1000\nto=1100\n"
	old := func(n, when string) string { return nfTestState(n, when, "100", "100", nfTestOldSHA) }
	back2 := func(when string) string { return nfTestState("node2", when, "201", "100", nfTestOldSHA) }
	new1 := func(when string) string { return nfTestState("node1", when, "201", "201", nfTestNewSHA) }
	new2 := func(when string) string { return nfTestState("node2", when, "201", "201", nfTestNewSHA) }
	next2 := func(when string) string { return nfTestState("node2", when, "202", "202", nfTestNextSHA) }
	policy, free, learn, counters := "", "", "", ""
	for i, n := range adoptNodeNames {
		policy += n + "\tbefore\tNOERROR\t11.78.0.1\t0\n" + n + "\tafter\tNOERROR\t0.0.0.0\t12\n"
		free += n + "\tNOERROR\t11.78.0.1\n"
		learn += fmt.Sprintf("%s\t11.77.0.4%d\tNOERROR\t11.78.0.1\tlisted\n", n, 5+i)
		counters += n + "\t200\t0\t200\t150\n"
	}
	for _, c := range []nfCase{nfBefore, nfUpgrade2, nfMixed, nfRollback, nfAgain, nfUpgrade1, nfBothNew, nfReboot} {
		var mod func(int, string, string, string) (string, string)
		if c.down != "" {
			mod = nfSilent(c.down, 1030, 1040)
		}
		if c.name == nfReboot.name {
			mod = nfTestReboot
		}
		f[c.name+"/dns.tsv"] = nfTestDNS(c.name, mod)
		f[c.name+"/free.tsv"] = free
	}
	f["before/facts.txt"] = span + old("node1", "before") + old("node2", "before") + nfTestViews()
	f["upgrade-2/facts.txt"] = span + "version=201\nold_version=100\nbundle_sha=" + nfTestNewSHA + "\nupgrade_exit=0\nupgrade_done=1060\n" +
		old("node1", "before") + old("node2", "before") + old("node1", "after") + new2("after") + nfTestViews()
	f["mixed/facts.txt"] = span + old("node1", "now") + new2("now") + nfTestViews()
	f["rollback-2/facts.txt"] = span + "rollback_exit=0\nupgrade_done=1060\n" + old("node1", "before") + new2("before") + old("node1", "after") +
		back2("after") + nfTestViews()
	f["again-2/facts.txt"] = span + "version=202\nbundle_sha=" + nfTestNextSHA + "\nupgrade_exit=0\nupgrade_done=1060\n" +
		old("node1", "before") + back2("before") + old("node1", "after") + next2("after") + nfTestViews()
	f["upgrade-1/facts.txt"] = span + "version=201\nbundle_sha=" + nfTestNewSHA + "\nupgrade_exit=0\nupgrade_done=1060\n" +
		old("node1", "before") + next2("before") + next2("after") + new1("after") + nfTestViews()
	f["both-new/facts.txt"] = span + new1("now") + next2("now") + nfTestViews()
	f["reboot/facts.txt"] = span + "hub_down=closed\nhub_down_after=closed\nnode_back=1010\nhub_up_at=1030\nhub_back_at=1035\n" +
		next2("after") + nfTestViews()
	f["reboot/free.tsv"] = strings.Replace(free, "node2\tNOERROR\t11.78.0.1", "node2\tREFUSED\t-", 1)

	upgradeDirs := []string{nfStore("201"), nfUpgradeDir}
	kept := []string{nfUpgradeDir}
	f["upgrade-2/env.tsv"] = nfTestEnv("node2", nfTestNode{}, nfTestNode{upgradeDirs, true})
	f["rollback-2/env.tsv"] = nfTestEnv("node2", nfTestNode{upgradeDirs, true}, nfTestNode{kept, false})
	f["again-2/env.tsv"] = nfTestEnv("node2", nfTestNode{kept, false}, nfTestNode{append(slices.Clone(kept), nfStore("202")), true})
	f["upgrade-1/env.tsv"] = nfTestEnv("node1", nfTestNode{}, nfTestNode{[]string{nfStore("201"), nfUpgradeDir}, true})
	f["upgrade-2/asks.tsv"] = nfTestAsks(nil, []string{"node2"})
	f["rollback-2/asks.tsv"] = nfTestAsks([]string{"node2"}, nil)
	f["again-2/asks.tsv"] = nfTestAsks(nil, []string{"node2"})
	f["upgrade-1/asks.tsv"] = nfTestAsks([]string{"node2"}, adoptNodeNames)
	for _, c := range []string{"upgrade-2", "rollback-2", "again-2", "upgrade-1"} {
		f[c+"/cold.tsv"] = nfTestCold()
		f[c+"/bp.tsv"] = nfTestBlock()
	}
	for _, c := range []string{"before", "mixed", "both-new"} {
		f[c+"/learn.tsv"] = learn
	}
	f["rollback-2/learn.tsv"] = "node2\t11.77.0.51\tNOERROR\t11.78.0.1\tlisted\n"
	for _, c := range []string{"mixed", "rollback-2", "both-new", "reboot"} {
		f[c+"/policy.tsv"] = policy
	}
	for _, c := range []string{"upgrade-2", "mixed", "rollback-2", "again-2", "upgrade-1", "both-new", "reboot"} {
		f[c+"/ch.tsv"] = nfTestCH(f[c+"/dns.tsv"])
	}
	for _, c := range []string{"mixed", "both-new"} {
		f[c+"/counters.tsv"] = counters
	}

	for _, n := range adoptNodeNames {
		for _, c := range []string{"location", "before", "mixed", "both-new"} {
			f[c+"/loc.tsv"] += nfTestLoc(n, adoptAllowed, 1)
		}
	}
	f["location/policy.tsv"] = policy
	f["reboot/loc.tsv"] = nfTestLoc("node2", adoptAllowed, 1)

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
	// The old hub writes a row at most every 30 s: a healthy node reads up to 40 s old.
	aged := nfTestEvidence()
	aged["mixed/facts.txt"] = strings.Replace(aged["mixed/facts.txt"], "node2_hb_age=4\n", "node2_hb_age=40\n", 1)
	if got := nfTestJudge(t, aged); aged["mixed/facts.txt"] == good["mixed/facts.txt"] || len(got) != 0 {
		t.Errorf("a Heartbeat written 40 s ago turns the run red:\n%s", strings.Join(got, "\n"))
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
	// drop takes out of a file every line that holds what.
	drop := func(name, what string) func(map[string]string) {
		return func(f map[string]string) {
			var kept []string
			for _, l := range strings.Split(f[name], "\n") {
				if !strings.Contains(l, what) {
					kept = append(kept, l)
				}
			}
			if len(kept) == len(strings.Split(f[name], "\n")) {
				t.Fatalf("%s holds no line with %q to drop", name, what)
			}
			f[name] = strings.Join(kept, "\n")
		}
	}
	add := func(name, row string) func(map[string]string) {
		return func(f map[string]string) { f[name] += row + "\n" }
	}
	dns := func(name string, mod func(int, string, string, string) (string, string)) func(map[string]string) {
		return func(f map[string]string) { f[name+"/dns.tsv"] = nfTestDNS(name, mod) }
	}
	one := func(node, proto, kind string, from, to int, rcode, answer string) func(int, string, string, string) (string, string) {
		return func(t int, n, p, k string) (string, string) {
			if n == node && p == proto && k == kind && t >= from && t < to {
				return rcode, answer
			}
			return "", ""
		}
	}
	p1, p2 := nfTestProxy("node1"), nfTestProxy("node2")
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
		{"the upgraded node answers without the policy", dns("again-2", one("node2", "doh", "blk", 1035, 1036, "NOERROR", adoptAllowed)),
			"again-2: node2 doh blk answered without the customer's policy"},
		{"the way back takes too long", dns("rollback-2", nfSilent("node2", 1030, 1050)), "rollback-2: node2 plain ok gave no right answer"},
		{"the pair loses one answer in the mixed state", dns("mixed", nfSilent("node2", 1050, 1051)),
			"mixed: node2, which was not being changed"},
		{"the catalogue is not asked", dns("mixed", one("node1", "plain", "cat", 1000, 1101, "drop", "")), "mixed: node1 plain cat was never asked"},
		{"the catalogue is lost in the upgrade", dns("upgrade-2", one("node2", "dot", "cat", 1035, 1036, "NOERROR", adoptAllowed)),
			"upgrade-2: node2 dot cat answered without the customer's policy"},
		{"free DNS is silent too long", dns("upgrade-2", one("node2", "free", "ok", 1030, 1047, "FAIL", "-")),
			"upgrade-2: node2 free ok gave no right answer for"},
		{"answers are lost on and off for too long", dns("upgrade-2", func(t int, n, p, k string) (string, string) {
			if n == "node2" && (t >= 1015 && t < 1025 || t >= 1045 && t < 1055) {
				return "FAIL", "-"
			}
			return "", ""
		}), "upgrade-2: node2 plain blk lost answers for 39 s"},

		{"a location works with no catalogue", swap("location/loc.tsv", "node1\t1\tNOERROR\t"+adoptAllowed, "node1\t1\tNOERROR\t"+p1),
			"location: the redirected name asked from node1 was answered"},
		{"a node does not hold the redirect rule", swap("location/policy.tsv", "node2\tafter\tNOERROR\t0.0.0.0", "node2\tafter\tNOERROR\t11.78.0.1"),
			"location: node2 did not take the new rule"},
		{"a node is not asked with no catalogue", drop("location/loc.tsv", "node2"), "location: the redirected name asked from node2 was answered []"},
		{"a location works before the upgrade", swap("before/loc.tsv", adoptAllowed+"\t1", p1+"\t1"), "before: the redirected name asked from node1"},
		{"the new node names a proxy while mixed", swap("mixed/loc.tsv", "node2\t1\tNOERROR\t"+adoptAllowed, "node2\t1\tNOERROR\t"+p2),
			"mixed: the redirected name asked from node2"},
		{"a proxy beside the site with both new", add("both-new/loc.tsv", strings.TrimSpace(nfTestLoc("node1", p1, 2))),
			"both-new: the redirected name asked from node1"},
		{"the redirected name is not answered", swap("mixed/loc.tsv", "node1\t1\tNOERROR", "node1\t1\tSERVFAIL"),
			"mixed: the redirected name asked from node1"},
		{"a row of the location is half", add("reboot/loc.tsv", "node2\t1\tNOERROR"), "is not one of the through tool"},

		{"a free address answers with the panel stopped", dns("reboot", func(t int, n, p, k string) (string, string) {
			if n == "node2" && p == "free" && t == 1028 {
				return "NOERROR", adoptAllowed
			}
			return nfTestReboot(t, n, p, k)
		}), "reboot: node2 free ok answered a free question while the panel was stopped"},
		{"a free address is never refused", dns("reboot", func(t int, n, p, k string) (string, string) {
			if r, a := nfTestReboot(t, n, p, k); r != "REFUSED" {
				return r, a
			}
			return "FAIL", "-"
		}), "reboot: node2 free ok was never refused"},
		{"a free address stays refused", dns("reboot", func(t int, n, p, k string) (string, string) {
			if n == "node2" && p == "free" && t >= 1033 {
				return "REFUSED", "-"
			}
			return nfTestReboot(t, n, p, k)
		}), "reboot: node2 free ok has no right answer after 1095"},
		{"a free address is refused long after the panel is back", dns("reboot", func(t int, n, p, k string) (string, string) {
			if n == "node2" && p == "free" && t == 1097 {
				return "REFUSED", "-"
			}
			return nfTestReboot(t, n, p, k)
		}), "reboot: node2 free ok lost an answer after it was back: REFUSED"},
		{"another stream of the rebooted node is refused", dns("reboot", func(t int, n, p, k string) (string, string) {
			if n == "node2" && p == "dot" && k == "ok" && t == 1028 {
				return "REFUSED", "-"
			}
			return nfTestReboot(t, n, p, k)
		}), "reboot: node2 dot ok lost an answer after it was back"},
		{"the start of the panel is not written down", drop("reboot/facts.txt", "hub_up_at"), "reboot: hub_up_at is"},
		{"the case ends too soon after the panel is back", swap("reboot/facts.txt", "hub_back_at=1035", "hub_back_at=1050"),
			"too close to say what the free address did"},
		{"the free address of the rebooted node answers", swap("reboot/free.tsv", "node2\tREFUSED\t-", "node2\tNOERROR\t11.78.0.1"),
			"reboot: free DNS of node2 answered NOERROR"},

		{"the link is not up", swap("mixed/peer.tsv", "node2\tout", "node2\treach"), "the pair's link from node2 to node1 is not up"},
		{"the listener is not reached", swap("both-new/peer.tsv", "node1\treach", "node1\tunreachable"),
			"node1 does not reach the pair's listener"},
		{"the old node takes a rule too slowly", swap("mixed/policy.tsv", "0.0.0.0\t12", "0.0.0.0\t140"), "mixed: node1 took"},
		{"a node takes no rule after the way back", swap("rollback-2/policy.tsv", "node2\tafter\tNOERROR\t0.0.0.0", "node2\tafter\tNOERROR\t11.78.0.1"),
			"rollback-2: node2 did not take the new rule"},
		{"a node's Heartbeat stops", swap("mixed/facts.txt", "node2_hb_age=4", "node2_hb_age=90"), "no fresh Heartbeat of node2"},
		{"a Heartbeat is older than the hub's writes explain", swap("mixed/facts.txt", "node2_hb_age=4", "node2_hb_age=46"),
			"no fresh Heartbeat of node2"},
		{"the panel holds no Heartbeat of a node", swap("mixed/facts.txt", "node2_hb_age=4", "node2_hb_age=missing"), `of node2 (it is "missing" s old)`},
		{"the Heartbeat stops with the upgrade", swap("upgrade-2/facts.txt", "node2_hb_age=4", "node2_hb_age=90"),
			"upgrade-2: the panel has no fresh Heartbeat of node2"},
		{"a node applies nothing", swap("both-new/facts.txt", "node1_lag=0", "node1_lag=7"), "node1 is \"7\" entries behind"},
		{"the analytics of a node never arrive", drop("mixed/ch.tsv", "-node2-"), "mixed: 909 of 1818 answered questions never reached ClickHouse"},
		{"the analytics of the upgrade are lost", drop("upgrade-2/ch.tsv", "-node2-"), "upgrade-2: 819 of 1728 answered questions never reached"},
		{"the analytics of the way back are lost", drop("rollback-2/ch.tsv", "-node2-"), "rollback-2: 819 of 1728 answered questions never reached"},
		{"the node runs another binary", swap("upgrade-2/facts.txt", "node2_after_sha="+nfTestNewSHA, "node2_after_sha="+nfTestOldSHA),
			"upgrade-2: node2 holds the ctrlz-node"},
		{"the run on the node failed", swap("upgrade-1/facts.txt", "upgrade_exit=0", "upgrade_exit=1"), "upgrade-1: upgrade_exit is \"1\""},
		{"the other node was touched", swap("upgrade-1/facts.txt", "node2_after_running=202", "node2_after_running=201"),
			"upgrade-1: node2 runs \"201\""},
		{"the floor is lowered", swap("rollback-2/facts.txt", "node2_after_floor=201", "node2_after_floor=100"), "the floor of node2"},
		{"a unit restarts", swap("again-2/facts.txt", "node2_after_restarts=0", "node2_after_restarts=2"), "systemd restarted a unit of node2"},
		{"a unit is down", swap("reboot/facts.txt", "node2_after_down=none", "node2_after_down=ctrlz-proxy,"), "units that are not active"},
		{"free DNS stops", swap("upgrade-2/free.tsv", "node2\tNOERROR", "node2\tFAIL"), "upgrade-2: free DNS of node2"},
		{"the counters are not answered", swap("both-new/counters.tsv", "node2\t200\t0\t200", "node2\t200\t0\t500"),
			"answered the free DNS counters of node2 with 200 and 500"},
		// 101 questions of the prober and the script's ten.
		{"the counters miss questions", swap("both-new/counters.tsv", "node2\t200\t0\t200\t150", "node2\t200\t0\t200\t110"),
			"110 after, and at least 111 were asked"},
		{"the counters are not read", drop("mixed/counters.tsv", "node1\t"), "mixed: the free DNS counters of node1 were not read"},
		{"an address is not learned", swap("mixed/learn.tsv", "listed", "missing"), "mixed: the panel never listed"},
		{"an address is not learned after the way back", swap("rollback-2/learn.tsv", "listed", "missing"), "rollback-2: the panel never listed"},
		{"nothing is learned after the way back", drop("rollback-2/learn.tsv", "node2"), "rollback-2: no address was learned by node2"},
		{"the panel was not stopped", swap("reboot/facts.txt", "hub_down=closed", "hub_down=open"), "the panel was not stopped"},
		{"the panel did not turn learning on", swap("features/facts.txt", "learning=on", "learning="), "address learning"},
		{"no catalogue is loaded", swap("catalogue/facts.txt", "loaded=yes", "domains=800000"), "did not load the lab's catalogue"},
		{"no block page is turned on", swap("blockpage/facts.txt", "page=on", "page="), "did not turn the block page on"},

		{"a socket is new", add("upgrade-2/env.tsv", "node2\tafter\tlisten\ttcp 0.0.0.0:9999 other"), "node2 does not listen as before"},
		{"the sockets are not read", drop("upgrade-2/env.tsv", "after\tlisten"), "nothing was read of the listen of node2 after"},
		{"the ruleset changes", add("again-2/env.tsv", "node2\tafter\tnft\tinet ctrlz_agent: }"), "the nft ruleset of node2 changed"},
		{"a directory appears", add("upgrade-2/env.tsv", "node2\tafter\tdir\t/var/lib/ctrlz/extra ctrlz-agent:ctrlz 700"),
			"must not have after the change: /var/lib/ctrlz/extra"},
		{"the release's directory is missing", drop("upgrade-2/env.tsv", "after\tdir\t"+nfUpgradeDir),
			"the change did not give node2 the directory /var/lib/ctrlz/upgrade"},
		{"a directory changes its mode", swap("again-2/env.tsv", "after\tdir\t/var/lib/ctrlz/state ctrlz-agent:ctrlz 700",
			"after\tdir\t/var/lib/ctrlz/state ctrlz-agent:ctrlz 750"), "node2 lost a directory in the change: /var/lib/ctrlz/state"},
		{"the way back leaves the store", add("rollback-2/env.tsv", "node2\tafter\tdir\t"+nfStore("201")),
			"the change left node2 the directory /var/lib/ctrlz/bundles/node/201"},
		{"an image directory is open", swap("upgrade-1/env.tsv", "00000000000000000008.1 ctrlz-agent:ctrlz 2750",
			"00000000000000000008.1 ctrlz-agent:ctrlz 2755"), "an image directory of node1 is not"},
		{"no image directory is left", drop("upgrade-2/env.tsv", "before\tdir\t/var/lib/ctrlz/image/"), "node2 has 0 image directories before"},
		{"the time source is lost", swap("upgrade-2/env.tsv", "after\tchrony\t10.77.0.10 NTS", "after\tchrony\tnone -"),
			"node2 has not selected the panel's time after"},
		{"the time source is no longer authenticated", swap("upgrade-2/env.tsv", "after\tchrony\t10.77.0.10 NTS", "after\tchrony\t10.77.0.10 -"),
			"the time source of node2 is"},
		{"a unit's memory is not read", drop("upgrade-2/env.tsv", "after\tmem\tctrlz-unbound-free"),
			"the memory of ctrlz-unbound-free of node2 was not read after"},
		{"a peak is unreadable", swap("upgrade-2/env.tsv", "ctrlz-unbound 40000000", "ctrlz-unbound -"), `reads peak "-"`},
		{"a unit is killed for memory", swap("upgrade-2/env.tsv", "3000000000 0", "3000000000 1"), "was killed for memory"},
		{"the new dns unit has no limit", swap("upgrade-2/env.tsv", "3000000000 0", "max 0"), "want a limit that holds it"},
		{"the new dns unit passes its limit", swap("upgrade-2/env.tsv", "3000000000 0", "100000000 0"), "want a limit that holds it"},
		{"the journal holds a fault", swap("rollback-2/env.tsv", "journal\t0 0 0", "journal\t1 0 0"), "the journal of node2 since the change"},
		{"the journal is not read", drop("rollback-2/env.tsv", "after\tjournal"), "the journal of node2 since the change"},

		{"DoQ answers without the policy", swap("upgrade-2/asks.tsv", "after\tnode2\tdoq-blk\tNOERROR\t0.0.0.0", "after\tnode2\tdoq-blk\tNOERROR\t11.78.0.1"),
			"upgrade-2: after the change, doq-blk of node2 answered"},
		{"DoH3 stops", swap("upgrade-1/asks.tsv", "after\tnode1\tdoh3-ok\tNOERROR\t11.78.0.1", "after\tnode1\tdoh3-ok\tTIMEOUT\t-"),
			"upgrade-1: after the change, doh3-ok of node1 answered"},
		{"the new release answers its machine's name", swap("upgrade-2/asks.tsv", "after\tnode2\tdoh-node\tHTTP421\t-", "after\tnode2\tdoh-node\tNOERROR\t0.0.0.0"),
			`want "HTTP421 -"`},
		{"a question is not asked", drop("again-2/asks.tsv", "before\tnode1\tdot-node"), "before the change, dot-node of node1 answered []"},
		{"the build of a node is unknown", drop("upgrade-2/facts.txt", "node1_before_sha"), "do not say which binary node1 ran before"},

		{"the proxy serves without a grant", swap("upgrade-2/cold.tsv", "443\tclosed", "443\tserved"), `gave a connection with no grant "served"`},
		{"port 80 answers without a grant", swap("upgrade-2/cold.tsv", "80\tclosed", "80\tHTTP200"), `gave a connection with no grant "HTTP200"`},
		{"the proxy treats it differently after", swap("again-2/cold.tsv", "after\tnode2\t1\t-\t"+p2+"\t0\t443\tclosed",
			"after\tnode2\t1\t-\t"+p2+"\t0\t443\ttimeout"), "differently after the change"},
		{"a 403 that is not our page", swap("upgrade-1/bp.tsv", "after\tnode1\t1\tNOERROR\t"+p1+"\t1\t80\tdefault", "after\tnode1\t1\tNOERROR\t"+p1+"\t1\t80\tHTTP403"),
			"after the change, node1 did not show the block page"},
		{"the block page is not asked", drop("rollback-2/bp.tsv", "before\tnode2"), "before the change, node2 did not show the block page"},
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
