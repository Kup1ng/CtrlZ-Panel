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

// The two builds as a node shows them: the old one has nfTestOldSHA, every other binary is of the new release.
const (
	nfTestOldVerify = "4444444444444444444444444444444444444444444444444444444444444444"
	nfTestNewVerify = "5555555555555555555555555555555555555555555555555555555555555555"
	nfTestOldSays   = "1.14.0"
	nfTestNewSays   = "1.16.0"
)

func nfTestState(node, when, floor, running, sha string) string {
	k := node + "_" + when + "_"
	verify, says := nfTestOldVerify, nfTestOldSays
	if sha != nfTestOldSHA {
		verify, says = nfTestNewVerify, nfTestNewSays
	}
	return k + "floor=" + floor + "\n" + k + "running=" + running + "\n" + k + "sha=" + sha + "\n" + k + "down=none\n" + k + "restarts=0\n" +
		k + "verify=" + verify + "\n" + k + "says=" + says + "\n" + k + "named=" + running + "\n"
}

// nfTestViews is what the panel holds of the two nodes, with the versions it was told.
func nfTestViews(says1, says2 string) string {
	var b strings.Builder
	for i, n := range adoptNodeNames {
		b.WriteString(n + "_hb_age=4\n" + n + "_lag=0\n" + n + "_quarantined=0\n" + n + "_isolated=false\n" + n + "_version=" + []string{says1, says2}[i] + "\n")
	}
	b.WriteString("peers=10.77.0.11 10.77.0.12 \n")
	return b.String()
}

// nfTestNode is what env.tsv holds of a node at one time: the directories it has beyond those of every node, and whether it
// runs the new release.
type nfTestNode struct {
	extra []string
	isNew bool
	kept  []string // the numbers of the kept copies; none means the old one alone
}

// nfTestEnvAt is env.tsv of one time. A way back writes the time after it only: what it was before is the upgrade's case.
func nfTestEnvAt(node, when string, n nfTestNode) string {
	var b strings.Builder
	row := func(kind, value string) { b.WriteString(node + "\t" + when + "\t" + kind + "\t" + value + "\n") }
	stats, dnsMax, upgrade := "no", "infinity", "disabled inactive"
	limit := "max"
	if n.isNew {
		stats, dnsMax, limit, upgrade = "yes", "3000000000", "3000000000", "enabled active"
	}
	row("table", "steady")
	row("unbound", "identified "+stats)
	row("unbound", "free "+stats)
	for _, u := range nfUnitNames {
		max := "infinity"
		if u == "ctrlz-dns" {
			max = dnsMax
		}
		row("unit", u+" "+max+" 0")
	}
	row("slot", "ctrlz-xray@a active")
	row("slot", "ctrlz-xray@b inactive")
	row("upgrade", "ctrlz-upgrade.path "+upgrade)
	if n.isNew {
		row("upgrade", "ctrlz-upgrade.service enabled inactive")
	} else {
		row("upgrade", "ctrlz-upgrade.service disabled inactive")
	}
	row("listen", "tcp 10.77.0.12:53 ctrlz-dns")
	row("listen", "udp 10.77.0.12:53 ctrlz-dns")
	row("nft", "inet ctrlz_agent: table inet ctrlz_agent {")
	row("nft", "inet ctrlz_agent: \tchain input {")
	row("dir", "/var/lib/ctrlz ctrlz-agent:ctrlz 2750")
	row("dir", "/var/lib/ctrlz/state ctrlz-agent:ctrlz 700")
	row("dir", "/var/lib/ctrlz/bundles/node ctrlz-agent:ctrlz 700")
	row("dir", "/var/lib/ctrlz/image/00000000000000000007 ctrlz-agent:ctrlz 2750")
	if when == "after" {
		// A newer image, and one still being written: neither is a difference of the releases.
		row("dir", "/var/lib/ctrlz/image/00000000000000000008.1 ctrlz-agent:ctrlz 2750")
		row("dir", "/var/lib/ctrlz/image/.00000000000000000009.tmp-0123456789ab ctrlz-agent:ctrlz 700")
	}
	for _, d := range n.extra {
		row("dir", d)
	}
	row("chrony", "10.77.0.10 NTS")
	row("mem", "ctrlz-dns 120000000 "+limit+" 0")
	row("mem", "ctrlz-unbound 40000000 max 0")
	row("mem", "ctrlz-unbound-free 30000000 max 0")
	upgradeDir, dnsEnv := "700 root:root", ""
	if n.isNew {
		upgradeDir, dnsEnv = "710 root:ctrlz", "GOTRACEBACK=none GOMEMLIMIT=2288MiB"
	}
	row("upgradedir", upgradeDir)
	row("keepdir", "700 root:root")
	kept := n.kept
	if kept == nil {
		kept = []string{"100"}
	}
	for _, v := range kept {
		row("kept", v+" ok")
	}
	row("pending", "no no")
	row("xfile", "state.json 600 ctrlz-agent:ctrlz")
	row("xfile", "wanted.json 600 ctrlz-agent:ctrlz")
	row("restore", "0")
	row("xallow", nfTestOldSHA)
	for _, v := range []string{"unbound 1.19.2", "chrony 4.5", "nftables 1.0.9", "polkitd 124"} {
		row("pkg", v)
	}
	row("user", "uid=990(ctrlz-agent) gid=990(ctrlz) groups=990(ctrlz)")
	row("user", "uid=988(ctrlz-xray) gid=988(ctrlz-xray) groups=988(ctrlz-xray)")
	row("corrupt", "0")
	row("spoolbad", "0")
	row("memkb", "3906250") // 75 % of it is the 3000000000 of the unit above
	row("dnsenv", dnsEnv)
	if when == "after" {
		row("journal", "0 0 0")
	}
	return b.String()
}

// nfTestAfter is the rows of a file that are of the time after the change.
func nfTestAfter(file string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(file, "\n") {
		if strings.HasPrefix(l, "after\t") {
			b.WriteString(l)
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

// nfTestRebootBack: node2 is gone from 1002 to 1020, restarting with the panel up, and its free address refuses until 1050,
// when it has heard the hub.
func nfTestRebootBack(t int, node, proto, _ string) (string, string) {
	switch {
	case node != "node2":
	case t >= 1002 && t < 1020:
		return "FAIL", "-"
	case proto == "free" && t >= 1020 && t < 1050:
		return "REFUSED", "-"
	}
	return "", ""
}

// nfTestEvidence is the evidence of a run that kept every promise: the old version 100; 200 the release on the node with no
// catalogue, 201 and 202 its later numbers.
func nfTestEvidence() map[string]string {
	f := map[string]string{
		"features/facts.txt":  "free=on\nlearning=on\n",
		"location/facts.txt":  "config_stored=yes\nexit_probed=yes\n",
		"catalogue/facts.txt": "loaded=yes\n",
		"blockpage/facts.txt": "page=on\n",
	}
	span := "from=1000\nto=1100\n"
	old := func(n, when string) string { return nfTestState(n, when, "100", "100", nfTestOldSHA) }
	// back2 is node2 on the old build again, with the floor the releases before left it.
	back2 := func(floor, when string) string { return nfTestState("node2", when, floor, "100", nfTestOldSHA) }
	new1 := func(when string) string { return nfTestState("node1", when, "201", "201", nfTestNewSHA) }
	first2 := func(when string) string { return nfTestState("node2", when, "200", "200", nfTestNewSHA) }
	new2 := func(when string) string { return nfTestState("node2", when, "201", "201", nfTestNewSHA) }
	next2 := func(when string) string { return nfTestState("node2", when, "202", "202", nfTestNextSHA) }
	// cut2 is node2 after the killed upgrade: the new binaries under the old numbers, with ctrlz-block down.
	cut2 := func(when string) string {
		s := nfTestState("node2", when, "201", "100", nfTestNextSHA)
		if when == "cut" {
			s = strings.Replace(s, "_down=none", "_down=ctrlz-block,", 1)
		}
		return s
	}
	release := func(version, sha string) string {
		return "version=" + version + "\nbundle_sha=" + sha + "\nbundle_verify=" + nfTestNewVerify + "\n"
	}
	done, wayBack := "upgrade_exit=0\nupgrade_done=1060\n", "rollback_exit=0\nupgrade_done=1060\n"
	bothOld := nfTestViews(nfTestOldSays, nfTestOldSays)
	oneNew := nfTestViews(nfTestOldSays, nfTestNewSays)
	bothNew := nfTestViews(nfTestNewSays, nfTestNewSays)
	policy, free, learn, counters := "", "", "", ""
	for i, n := range adoptNodeNames {
		policy += n + "\tbefore\tNOERROR\t11.78.0.1\t0\n" + n + "\tafter\tNOERROR\t0.0.0.0\t12\n"
		free += n + "\tNOERROR\t11.78.0.1\n"
		learn += fmt.Sprintf("%s\t11.77.0.4%d\tNOERROR\t11.78.0.1\tlisted\n", n, 5+i)
		counters += n + "\t200\t0\t200\t150\n"
	}
	cases := []nfCase{nfBareUpgrade, nfBareRollback, nfBefore, nfUpgrade2, nfMixed, nfRollback, nfRebootBack, nfCutUpgrade,
		nfCutRollback, nfAgain, nfUpgrade1, nfBothNew, nfReboot}
	for _, c := range cases {
		mod := func(int, string, string, string) (string, string) { return "", "" }
		switch {
		case c.name == nfReboot.name:
			mod = nfTestReboot
		case c.name == nfRebootBack.name:
			mod = nfTestRebootBack
		case c.down != "":
			mod = nfSilent(c.down, 1030, 1040)
		}
		if c.bare {
			// With no catalogue the name one would block is answered.
			silent := mod
			mod = func(t int, n, p, k string) (string, string) {
				if r, a := silent(t, n, p, k); r != "" || k != "cat" {
					return r, a
				}
				return "NOERROR", adoptAllowed
			}
		}
		f[c.name+"/dns.tsv"] = nfTestDNS(c.name, mod)
		f[c.name+"/free.tsv"] = free
		if c.name != nfBefore.name {
			f[c.name+"/ch.tsv"] = nfTestCH(f[c.name+"/dns.tsv"])
		}
	}
	f["bare-upgrade/facts.txt"] = span + "old_version=100\n" + release("200", nfTestNewSHA) + done +
		old("node1", "before") + old("node2", "before") + old("node1", "after") + first2("after") + oneNew
	f["bare-rollback/facts.txt"] = span + wayBack + old("node1", "before") + first2("before") + old("node1", "after") + back2("200", "after") + bothOld
	f["before/facts.txt"] = span + old("node1", "before") + back2("200", "before") + bothOld
	f["upgrade-2/facts.txt"] = span + release("201", nfTestNewSHA) + done +
		old("node1", "before") + back2("200", "before") + old("node1", "after") + new2("after") + oneNew
	f["mixed/facts.txt"] = span + old("node1", "now") + new2("now") + oneNew
	f["rollback-2/facts.txt"] = span + wayBack + old("node1", "before") + new2("before") + old("node1", "after") + back2("201", "after") + bothOld
	f["reboot-back/facts.txt"] = span + "reboot_at=1001\nnode_back=1020\n" + old("node1", "after") + back2("201", "after") + bothOld
	f["cut-upgrade/facts.txt"] = span + release("202", nfTestNextSHA) + "cut=yes\nupgrade_exit=137\nupgrade_done=1060\n" +
		old("node1", "before") + back2("201", "before") + old("node1", "after") + cut2("cut")
	f["cut-rollback/facts.txt"] = span + wayBack + old("node1", "before") + cut2("before") + old("node1", "after") + back2("201", "after") + bothOld
	f["again-2/facts.txt"] = span + release("202", nfTestNextSHA) + done +
		old("node1", "before") + back2("201", "before") + old("node1", "after") + next2("after") + oneNew
	f["upgrade-1/facts.txt"] = span + release("201", nfTestNewSHA) + done +
		old("node1", "before") + next2("before") + next2("after") + new1("after") + bothNew
	f["both-new/facts.txt"] = span + "exit_before=40\nexit_after=46\n" + new1("now") + next2("now") + bothNew
	f["reboot/facts.txt"] = span + "hub_down=closed\nhub_down_after=closed\nnode_back=1010\nhub_up_at=1030\nhub_back_at=1035\n" +
		next2("before") + new1("after") + next2("after") + bothNew
	f["reboot/free.tsv"] = strings.Replace(free, "node2\tNOERROR\t11.78.0.1", "node2\tREFUSED\t-", 1)

	// The request directory of the node's own upgrade stays after a way back; the store of a release does not.
	kept := nfTestNode{extra: []string{nfUpgradeDir}}
	newWith := func(version string) nfTestNode {
		return nfTestNode{extra: []string{nfUpgradeDir, nfStore(version)}, isNew: true, kept: []string{"100", version}}
	}
	change := func(node string, before, after nfTestNode) string {
		return nfTestEnvAt(node, "before", before) + nfTestEnvAt(node, "after", after)
	}
	f["bare-upgrade/env.tsv"] = change("node2", nfTestNode{}, newWith("200"))
	f["upgrade-2/env.tsv"] = change("node2", kept, newWith("201"))
	for _, c := range []string{"bare-rollback", "rollback-2", "reboot-back", "cut-rollback"} {
		f[c+"/env.tsv"] = nfTestEnvAt("node2", "after", kept)
	}
	f["cut-upgrade/env.tsv"] = nfTestEnvAt("node2", "before", kept)
	f["again-2/env.tsv"] = change("node2", kept, newWith("202"))
	f["upgrade-1/env.tsv"] = change("node1", nfTestNode{}, newWith("201"))

	f["bare-upgrade/asks.tsv"] = nfTestAsks(nil, []string{"node2"})
	f["bare-rollback/asks.tsv"] = nfTestAsks([]string{"node2"}, nil)
	f["upgrade-2/asks.tsv"] = nfTestAsks(nil, []string{"node2"})
	f["rollback-2/asks.tsv"] = nfTestAsks([]string{"node2"}, nil)
	f["cut-rollback/asks.tsv"] = nfTestAfter(nfTestAsks(nil, nil))
	f["again-2/asks.tsv"] = nfTestAsks(nil, []string{"node2"})
	f["upgrade-1/asks.tsv"] = nfTestAsks([]string{"node2"}, adoptNodeNames)
	for _, c := range []string{"bare-upgrade", "bare-rollback", "upgrade-2", "rollback-2", "again-2", "upgrade-1"} {
		f[c+"/cold.tsv"] = nfTestCold()
		f[c+"/bp.tsv"] = nfTestBlock()
	}
	f["cut-rollback/cold.tsv"] = nfTestAfter(nfTestCold())
	f["cut-rollback/bp.tsv"] = nfTestAfter(nfTestBlock())

	for _, c := range []string{"before", "mixed", "both-new"} {
		f[c+"/learn.tsv"] = learn
	}
	for c, last := range map[string]string{"bare-rollback": "52", "rollback-2": "51", "cut-rollback": "53"} {
		f[c+"/learn.tsv"] = "node2\t11.77.0." + last + "\tNOERROR\t11.78.0.1\tlisted\n"
	}
	for _, c := range []string{"bare-rollback", "mixed", "rollback-2", "reboot-back", "cut-rollback", "both-new", "reboot"} {
		f[c+"/policy.tsv"] = policy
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
	// every changes each place a file holds old.
	every := func(name, old, new string) func(map[string]string) {
		return func(f map[string]string) {
			if !strings.Contains(f[name], old) {
				t.Fatalf("%s holds no %q to change", name, old)
			}
			f[name] = strings.ReplaceAll(f[name], old, new)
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
			"node2 lost a directory in the change: /var/lib/ctrlz/upgrade"},
		{"a directory changes its mode", swap("again-2/env.tsv", "after\tdir\t/var/lib/ctrlz/state ctrlz-agent:ctrlz 700",
			"after\tdir\t/var/lib/ctrlz/state ctrlz-agent:ctrlz 750"), "node2 lost a directory in the change: /var/lib/ctrlz/state"},
		{"the way back leaves the store", add("rollback-2/env.tsv", "node2\tafter\tdir\t"+nfStore("201")),
			"rollback-2: node2 has a directory it must not have after the change: /var/lib/ctrlz/bundles/node/201"},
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
		{"a unit is killed for memory", swap("upgrade-2/env.tsv", "120000000 3000000000 0", "120000000 3000000000 1"), "was killed for memory"},
		{"the new dns unit has no limit", swap("upgrade-2/env.tsv", "120000000 3000000000 0", "120000000 max 0"), "want a limit that holds it"},
		{"the new dns unit passes its limit", swap("upgrade-2/env.tsv", "120000000 3000000000 0", "120000000 100000000 0"),
			"want a limit that holds it"},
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

		// node2 with no catalogue, upgraded and taken back.
		{"the bare upgrade is silent too long", dns("bare-upgrade", nfSilent("node2", 1030, 1047)),
			"bare-upgrade: node2 plain blk gave no right answer for"},
		{"a node is not on the old build at the start", swap("bare-upgrade/facts.txt", "node1_before_running=100", "node1_before_running=101"),
			`bare-upgrade: node1 runs "101"`},
		{"the release says it is the old one", swap("bare-upgrade/facts.txt", "node2_after_says=1.16.0", "node2_after_says=1.14.0"),
			"does not differ from the old"},
		{"the release's directory is not made", drop("bare-upgrade/env.tsv", "after\tdir\t"+nfUpgradeDir),
			"bare-upgrade: the change did not give node2 the directory /var/lib/ctrlz/upgrade"},
		{"the first way back keeps the release's verifier", swap("bare-rollback/facts.txt", "node2_after_verify="+nfTestOldVerify,
			"node2_after_verify="+nfTestNewVerify), "bare-rollback: node2 holds the ctrlz-verify"},
		{"the first way back lowers the floor", swap("bare-rollback/facts.txt", "node2_after_floor=200", "node2_after_floor=100"),
			"bare-rollback: the floor of node2"},
		{"nothing is learned after the first way back", drop("bare-rollback/learn.tsv", "node2"), "bare-rollback: no address was learned by node2"},

		// What the kit holds a way back to (b6-nodechk.sh).
		{"an Unbound keeps the release's statistics", swap("rollback-2/env.tsv", "unbound\tidentified no", "unbound\tidentified yes"),
			"rollback-2: identified.conf of node2 says extended-statistics"},
		{"the upgrade renders no statistics", swap("upgrade-2/env.tsv", "after\tunbound\tfree yes", "after\tunbound\tfree no"),
			"upgrade-2: free.conf of node2 says extended-statistics"},
		{"the release's MemoryMax stays after the way back", swap("rollback-2/env.tsv", "unit\tctrlz-dns infinity", "unit\tctrlz-dns 1151291392"),
			"rollback-2: MemoryMax of ctrlz-dns of node2 is 1151291392"},
		{"the upgrade changes another unit's limit", swap("upgrade-2/env.tsv", "after\tunit\tctrlz-proxy infinity", "after\tunit\tctrlz-proxy 500000"),
			"upgrade-2: MemoryMax of ctrlz-proxy of node2"},
		{"a unit is killed sooner for memory than before", swap("cut-rollback/env.tsv", "unit\tctrlz-dns infinity 0", "unit\tctrlz-dns infinity -500"),
			"cut-rollback: OOMScoreAdjust of ctrlz-dns of node2 is -500"},
		{"the limits of a unit are not read", drop("rollback-2/env.tsv", "unit\tctrlz-agent "),
			"rollback-2: MemoryMax and OOMScoreAdjust of ctrlz-agent of node2 were not read"},
		{"the upgrade service stays enabled after the way back", swap("bare-rollback/env.tsv", "ctrlz-upgrade.service disabled inactive",
			"ctrlz-upgrade.service enabled inactive"), "ctrlz-upgrade.service of node2 is enabled and inactive after the way back"},
		{"the upgrade path still watches after the way back", swap("cut-rollback/env.tsv", "ctrlz-upgrade.path disabled inactive",
			"ctrlz-upgrade.path disabled active"), "ctrlz-upgrade.path of node2 is disabled and active after the way back"},
		{"the upgrade path does not watch after the upgrade", swap("upgrade-1/env.tsv", "after\tupgrade\tctrlz-upgrade.path enabled active",
			"after\tupgrade\tctrlz-upgrade.path disabled inactive"), "upgrade-1: ctrlz-upgrade.path of node1 is disabled and inactive after the upgrade"},
		{"the state of the upgrade path is not read", drop("rollback-2/env.tsv", "ctrlz-upgrade.path"),
			"the state of ctrlz-upgrade.path of node2 was not read"},
		{"an Xray slot is in another state", swap("rollback-2/env.tsv", "slot\tctrlz-xray@a active", "slot\tctrlz-xray@a inactive"),
			"rollback-2: the Xray slot ctrlz-xray@a of node2"},
		{"the table is still being rewritten", swap("again-2/env.tsv", "after\ttable\tsteady", "after\ttable\tmoving"),
			"again-2: the table of node2 did not stand still"},
		{"a socket is new after the way back", add("rollback-2/env.tsv", "node2\tafter\tlisten\ttcp 0.0.0.0:9999 other"),
			"rollback-2: node2 does not listen as before"},
		{"the node before the upgrade was not read", drop("upgrade-2/env.tsv", "before\tlisten"),
			"rollback-2: nothing was read of the listen of node2 before"},

		{"the block page comes late", swap("upgrade-2/bp.tsv", "after\tnode2\t1\tNOERROR\t"+p2+"\t1\t80\tdefault\t12",
			"after\tnode2\t1\tNOERROR\t"+p2+"\t1\t80\tdefault\t6000"), "upgrade-2: after the change, node2 showed the block page 6000 ms"},
		{"the new release probes no exit", swap("both-new/facts.txt", "exit_after=46", "exit_after=40"), "does not probe the location's exit"},
		{"the probes of the exit are not counted", drop("both-new/facts.txt", "exit_before"), "does not probe the location's exit"},

		{"the old agent still runs after the upgrade", swap("upgrade-2/facts.txt", "node2_version=1.16.0", "node2_version=1.14.0"),
			`upgrade-2: the panel holds version "1.14.0" of node2`},
		{"the new agent still runs after the way back", swap("rollback-2/facts.txt", "node2_version=1.14.0", "node2_version=1.16.0"),
			`rollback-2: the panel holds version "1.16.0" of node2`},
		{"the panel holds no version of a node", drop("upgrade-1/facts.txt", "node1_version="), `upgrade-1: the panel holds version "" of node1`},

		// The node that was taken back, rebooted.
		{"the rebooted node runs the release", swap("reboot-back/facts.txt", "node2_after_running=100", "node2_after_running=201"),
			`reboot-back: node2 runs "201"`},
		{"the rebooted node is not read", drop("reboot-back/env.tsv", "after\tlisten"), "reboot-back: nothing was read of the listen of node2 after"},
		{"its free address is refused too long", dns("reboot-back", one("node2", "free", "ok", 1090, 1091, "REFUSED", "-")),
			"reboot-back: node2 free ok lost an answer after it was back"},
		{"its free address never answers again", dns("reboot-back", func(t int, n, p, k string) (string, string) {
			if n == "node2" && p == "free" && t >= 1020 {
				return "REFUSED", "-"
			}
			return nfTestRebootBack(t, n, p, k)
		}), "reboot-back: node2 free ok has no right answer after 1080"},
		{"another of its streams is refused", dns("reboot-back", func(t int, n, p, k string) (string, string) {
			if n == "node2" && p == "dot" && k == "ok" && t == 1045 {
				return "REFUSED", "-"
			}
			return nfTestRebootBack(t, n, p, k)
		}), "reboot-back: node2 dot ok lost an answer after it was back"},
		{"the case ends before the free address owes an answer", swap("reboot-back/facts.txt", "node_back=1020", "node_back=1045"),
			"too soon to say its free address answers"},
		{"the start of the reboot is not written down", drop("reboot-back/facts.txt", "reboot_at"), "reboot-back: reboot_at is"},

		// The upgrade cut in the middle and the way back from it.
		{"the upgrade was killed somewhere else", swap("cut-upgrade/facts.txt", "cut=yes", "cut=no"), "was not at the start of its units"},
		{"the upgrade ran to its end", swap("cut-upgrade/facts.txt", "upgrade_exit=137", "upgrade_exit=0"), "the upgrade was not cut"},
		{"the cut wrote the new number", swap("cut-upgrade/facts.txt", "node2_cut_running=100", "node2_cut_running=202"),
			"the cut left node2 with floor"},
		{"the cut left every unit up", swap("cut-upgrade/facts.txt", "node2_cut_down=ctrlz-block,", "node2_cut_down=none"), "want ctrlz-block alone"},
		{"the cut left the old binary", swap("cut-upgrade/facts.txt", "node2_cut_sha="+nfTestNextSHA, "node2_cut_sha="+nfTestOldSHA),
			"the cut left node2 without the new binaries"},
		{"the DNS stops with the cut", dns("cut-upgrade", nfSilent("node2", 1030, 1047)), "cut-upgrade: node2 plain blk gave no right answer for"},
		{"the cut upgrade reuses a number", swap("cut-upgrade/facts.txt", "version=202", "version=201"), `the floor refuses "201" a second time`},
		{"the way back from the cut lowers the floor", swap("cut-rollback/facts.txt", "node2_after_floor=201", "node2_after_floor=100"),
			"cut-rollback: the floor of node2"},
		{"an address is not learned after the way back from the cut", swap("cut-rollback/learn.tsv", "listed", "missing"),
			"cut-rollback: the panel never listed"},
		{"the next upgrade takes another number", swap("again-2/facts.txt", "version=202", "version=203"), `the upgrade after the cut used "203"`},

		// An Xray slot runs on a node with Xray installed: two empty readings are no match.
		{"no Xray slot runs before or after", every("bare-upgrade/env.tsv", "slot\tctrlz-xray@a active", "slot\tctrlz-xray@a inactive"),
			"bare-upgrade: 0 Xray slots of node2 were active before the change"},
		{"both Xray slots run", swap("upgrade-2/env.tsv", "before\tslot\tctrlz-xray@b inactive", "before\tslot\tctrlz-xray@b active"),
			"upgrade-2: 2 Xray slots of node2 were active before the change"},

		// The units of the new release on node2 after its holds.
		{"a unit restarts in the bare stint", swap("bare-rollback/facts.txt", "node2_before_restarts=0", "node2_before_restarts=1"),
			`bare-rollback: systemd restarted a unit of node2 "1" times`},
		{"a unit restarts while the pair is mixed", swap("rollback-2/facts.txt", "node2_before_restarts=0", "node2_before_restarts=3"),
			`rollback-2: systemd restarted a unit of node2 "3" times`},
		{"a unit is down before the last reboot", swap("reboot/facts.txt", "node2_before_down=none", "node2_before_down=ctrlz-proxy,"),
			"reboot: node2 has units that are not active"},

		// Both version files after an upgrade.
		{"an upgrade leaves no node.running", swap("upgrade-2/facts.txt", "node2_after_named=201", "node2_after_named=-"),
			`upgrade-2: after the upgrade node2 has floor "201" and node.running "-"`},
		{"an upgrade does not raise the floor", swap("upgrade-1/facts.txt", "node1_after_floor=201", "node1_after_floor=100"),
			`upgrade-1: after the upgrade node1 has floor "100"`},

		// The rest of what the kit reads after an upgrade.
		{"the upgrade's directory is closed to the agent", swap("upgrade-2/env.tsv", "after\tupgradedir\t710 root:ctrlz", "after\tupgradedir\t700 root:root"),
			"upgrade-2: /var/lib/ctrlz-upgrade of node2 reads"},
		{"the kept copies are open", swap("upgrade-1/env.tsv", "after\tkeepdir\t700 root:root", "after\tkeepdir\t755 root:root"),
			"upgrade-1: the directory of the kept copies of node1 reads"},
		{"the kept copy of the old bundle is refused", swap("upgrade-1/env.tsv", "after\tkept\t100 ok", "after\tkept\t100 refused"),
			"upgrade-1: the kept copies of node1 after the upgrade"},
		{"the kept copy of the old bundle is gone", drop("again-2/env.tsv", "after\tkept\t100 "), "again-2: the kept copies of node2"},
		{"a third copy is kept", add("upgrade-2/env.tsv", "node2\tafter\tkept\t200 ok"), "upgrade-2: the kept copies of node2"},
		{"an upgrade is left in flight", swap("upgrade-2/env.tsv", "after\tpending\tno no", "after\tpending\tno yes"),
			"upgrade-2: an upgrade request and an upgrade in flight of node2"},
		{"the Xray state owes a restore", swap("bare-upgrade/env.tsv", "after\trestore\t0", "after\trestore\t1"),
			"bare-upgrade: the restore keys of the Xray state.json of node2"},
		{"an Xray state file changes its mode", swap("upgrade-2/env.tsv", "after\txfile\tstate.json 600", "after\txfile\tstate.json 640"),
			"upgrade-2: the Xray state files of node2"},
		{"the new dns unit has another ceiling", swap("upgrade-2/env.tsv", "after\tunit\tctrlz-dns 3000000000", "after\tunit\tctrlz-dns 2000000000"),
			"upgrade-2: MemoryMax of ctrlz-dns of node2 is 2000000000 after the upgrade"},
		{"the memory of the machine is not read", drop("upgrade-2/env.tsv", "after\tmemkb"), "upgrade-2: the memory of the machine node2 was not read"},
		{"the new dns writes its stacks", swap("upgrade-2/env.tsv", "GOTRACEBACK=none ", ""), "runs without GOTRACEBACK=none"},
		{"the new dns has another soft limit", swap("upgrade-1/env.tsv", "GOMEMLIMIT=2288MiB", "GOMEMLIMIT=3000MiB"),
			"upgrade-1: ctrlz-dns of node1 runs without GOMEMLIMIT=2288MiB"},

		// And after an upgrade and a way back alike.
		{"the allow list changes", swap("upgrade-2/env.tsv", "after\txallow\t"+nfTestOldSHA, "after\txallow\t"+nfTestNewSHA),
			"upgrade-2: xray.allow of node2 changed"},
		{"the allow list is never read", every("upgrade-2/env.tsv", "xallow\t"+nfTestOldSHA, "xallow\t-"), "upgrade-2: xray.allow of node2 could not be read"},
		{"a package changes", swap("again-2/env.tsv", "after\tpkg\tunbound 1.19.2", "after\tpkg\tunbound 1.19.3"),
			"again-2: the packages of node2 changed"},
		{"a package version is never read", every("upgrade-2/env.tsv", "pkg\tpolkitd 124", "pkg\tpolkitd "), "upgrade-2: the version of a package of node2"},
		{"a node user gains a group after the way back", swap("rollback-2/env.tsv", "groups=990(ctrlz)", "groups=990(ctrlz),27(sudo)"),
			"rollback-2: the node users of node2 changed"},
		{"the state is damaged by the way back", swap("cut-rollback/env.tsv", "after\tcorrupt\t0", "after\tcorrupt\t1"),
			"cut-rollback: node2 has [\"1\"] state.bin.corrupt files"},
		{"a spool file goes bad", swap("upgrade-1/env.tsv", "after\tspoolbad\t0", "after\tspoolbad\t2"), "upgrade-1: node1 has [\"2\"] files in spool/bad"},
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
