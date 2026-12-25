package vmlab

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeGoodLab writes a log directory of a lab that behaved, in exactly the shapes scripts/vmlab/vmlab.sh writes. It is
// both the documentation of those shapes and the base every break in judge_selftest_test.go starts from, so a verdict that
// stops reading a file turns a test red here and not in the first real run.
//
// It returns the directory and the secret list.
func writeGoodLab(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	put := func(rel, text string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const t0 = int64(1_800_000_000)
	const want = "192.0.2.80"

	put(fileMeta, strings.Join([]string{
		"FORMAT=1", "RUNNER_KVM=1", "SCENARIO=base", "NODE_COMMIT=" + strings.Repeat("9c", 20), "RELEASE=lab-1", "SOAK_MINUTES=60", "FAILOVER_MAX_SECONDS=90", "EXPECT_ANSWER=" + want,
		"ADDR_panel=10.77.0.10,fd77:7a62:1::10", "ADDR_node1=10.77.0.11,fd77:7a62:1::11",
		"ADDR_node2=10.77.0.12,fd77:7a62:1::12", "ADDR_client=10.77.0.20,fd77:7a62:1::20",
		"DNS_IP_node1=10.77.0.111", "DNS_IP_node2=10.77.0.112", "",
	}, "\n"))

	// steps: each lasts 100 s but the soak, which lasts an hour and a minute.
	var steps strings.Builder
	at := map[string][2]int64{}
	cur := t0
	for _, n := range stepOrder {
		d := int64(100)
		switch n {
		case "soak":
			d = 3660
		case "power-off-panel", "power-off-primary":
			d = 300
		}
		fmt.Fprintf(&steps, "%s\tok\t%d\t%d\n", n, cur, cur+d)
		at[n] = [2]int64{cur, cur + d}
		cur += d
	}
	// A setup step the judge has no name for: allowed.
	put(fileSteps, steps.String()+"teardown\tok\t"+fmt.Sprint(cur)+"\t"+fmt.Sprint(cur+5)+"\n")

	// 11.5: one root-hint query from a node, one configured upstream, both canaries.
	hints := &strings.Builder{}
	for i := 1; i <= 13; i++ {
		fmt.Fprintf(hints, ".\t3600000\tNS\t%c.ROOT-SERVERS.NET.\n%c.ROOT-SERVERS.NET.\t3600000\tA\t198.51.100.%d\n%c.ROOT-SERVERS.NET.\t3600000\tAAAA\t2001:db8:53::%d\n", 'A'+i-1, 'A'+i-1, i, 'A'+i-1, i)
	}
	put(fileRootHints, hints.String())
	put(fileAllow, "node1\ttcp\t853\t203.0.113.53\n")
	put(fileGlue, "192.0.2.53\n2001:db8:77::53\n")
	drop := func(ts int64, src, dst, proto string, dpt int) string {
		return fmt.Sprintf("%d.250000 lab kernel: VMLAB-OUT IN=br-vmlab OUT= MAC=aa:bb SRC=%s DST=%s LEN=60 TOS=0x00 TTL=63 ID=1 PROTO=%s SPT=40000 DPT=%d LEN=40\n", ts, src, dst, proto, dpt)
	}
	put(fileDrops, "-- Journal begins --\n"+
		drop(at["canary-start"][0]+5, "10.77.0.20", "192.0.2.1", "UDP", 9)+
		drop(at["protocols"][0]+5, "10.77.0.11", "198.51.100.3", "UDP", 53)+
		drop(at["protocols"][0]+6, "10.77.0.11", "198.51.100.3", "TCP", 53)+
		drop(at["protocols"][0]+7, "10.77.0.11", "203.0.113.53", "TCP", 853)+
		drop(at["canary-end"][0]+5, "10.77.0.20", "2001:db8::1", "UDP", 10))

	for _, c := range []string{"os22", "os26", "debian"} {
		put("check/"+c+".rc", "21\n")
		put("check/"+c+".out", "ctrlz-host: this is not Ubuntu 24.04\n")
		put("check/"+c+".before", "5f3a\n")
		put("check/"+c+".after", "5f3a\n")
	}
	put(fileInstall, "panel\t0\nnode1\t0\nnode2\t0\n")
	put(fileRepeat, "killed-run\t0\t1\nstopped-service\t0\t1\n")
	put(fileImagesAPI, "POST /v1.51/images/load\nPOST /v1.51/images/load\n")
	put(fileHeld, "before\t2.40.0-1~ubuntu.24.04~noble+vmlab1\nafter\t2.40.0-1~ubuntu.24.04~noble+vmlab1\n")
	put(fileCertApply, "ctrlz-cert-apply\t0\t0\t1\n")
	put(fileCertRenew, "ctrlz-cert-apply\t0\ttrue\t0\t5A0F\t5A0F\tfalse\n")
	put(fileTimers, "ctrlz-backup-wal.timer\tenabled\tactive\nctrlz-backup-base.timer\tenabled\tactive\n"+
		"ctrlz-backup-clickhouse.timer\tenabled\tactive\nctrlz-backup-nightly.timer\tenabled\tactive\n")
	put(fileIPv6, "fresh\tpanel\t0\t200\nfresh\t9443\t28\t000\nneighbours\texpired\t0\t0\nafter-expiry\tpanel\t0\t200\nafter-expiry\t9443\t28\t000\n")
	put(fileEnrolIP, "before\tfirst\t0\nbefore\town\t28\nbefore\tclient\t28\nafter\town\t0\nafter\tfirst\t28\nafter\tclient\t28\n")
	put(fileL13, goodL13Rows())
	put(fileL13UDP, goodL13UDP)
	put(fileL13Spoof, "a\t5000\t33\tsent=165000 failed=0\nb\t5000\t33\tsent=165000 failed=0\n"+
		"syn\t1000\t60\tsent=60000 failed=0\ndoq\t100\t60\tsent=6000 failed=0\ndoh3\t100\t60\tsent=6000 failed=0\n")
	identified := ""
	for _, s := range l13Sources {
		identified += s + "\t" + s + "\n"
	}
	put(fileL13Sources, identified)
	put(fileL13Ruleset, "table inet ctrlz_agent {\n\tchain prerouting {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\tip daddr 10.77.0.111 udp dport 53 notrack\n\t}\n}\n")
	accept := ""
	for i := 0; i < 4; i++ {
		for _, p := range []string{"dot", "doh", "doq"} {
			accept += "client\t" + p + "\tNOERROR\nhub\t" + p + "\tNOERROR\n"
		}
	}
	put(fileL13Accept, accept)
	protoRows := ""
	for _, p := range protocols {
		protoRows += p + "\tNOERROR\t" + want + "\n"
	}
	put(fileProtocols, protoRows)
	put(fileRebootAfter, protoRows)

	// T-005. node1 and node2 differ only in their addresses.
	var plan strings.Builder
	for _, n := range []struct{ name, host, dns, proxy string }{
		{"node1", "10.77.0.11", "10.77.0.111", "10.77.0.211"}, {"node2", "10.77.0.12", "10.77.0.112", "10.77.0.212"},
	} {
		for _, port := range []string{"53", "443", "853", "9444"} {
			fmt.Fprintf(&plan, "%s\ttcp\t%s\t%s\n", n.name, n.dns, port)
		}
		for _, port := range []string{"53", "443", "853"} {
			fmt.Fprintf(&plan, "%s\tudp\t%s\t%s\n", n.name, n.dns, port)
		}
		fmt.Fprintf(&plan, "%s\ttcp\t%s\t443\n", n.name, n.proxy)
		var ss strings.Builder
		for _, port := range []string{"53", "443", "853", "9444"} {
			fmt.Fprintf(&ss, "tcp   LISTEN 0 4096 %s:%s 0.0.0.0:*\n", n.dns, port)
		}
		for _, port := range []string{"53", "443", "853"} {
			fmt.Fprintf(&ss, "udp   UNCONN 0 0 %s:%s 0.0.0.0:*\n", n.dns, port)
		}
		fmt.Fprintf(&ss, "tcp   LISTEN 0 4096 %s:443 0.0.0.0:*\n", n.proxy)
		ss.WriteString("tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp   LISTEN 0 128 [::]:22 [::]:*\n")
		ss.WriteString("udp   UNCONN 0 0 0.0.0.0%eth0:68 0.0.0.0:*\nudp   UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\ntcp   LISTEN 0 4096 127.0.0.54:53 0.0.0.0:*\n")
		put("listeners/"+n.name+".ss", ss.String())
		var scan strings.Builder
		for _, a := range []string{n.host, n.dns, n.proxy} {
			fmt.Fprintf(&scan, "scanned\t%s\t65535\n%s\t22\n", a, a)
		}
		for _, port := range []string{"53", "443", "853", "9444"} {
			fmt.Fprintf(&scan, "%s\t%s\n", n.dns, port)
		}
		fmt.Fprintf(&scan, "%s\t443\n", n.proxy)
		put("listeners/scan-"+n.name+".tsv", scan.String())
	}
	put(fileExpectPorts, plan.String())

	put(fileHostFilter, "before\t0\t0\nrule\t1\t640\nremoved\t0\t420\n")
	put(fileLinuxDoT, "install\tok\nresolvectl\tok\nverify\tok\nuninstall\tok\n")
	imp := ""
	for i, k := range importedKinds {
		imp += fmt.Sprintf("%s\t%d\tactive\t-\n", k, i+2)
	}
	for _, k := range refusedKinds {
		imp += k + "\t0\trefused\tkind_refused\n"
	}
	put(fileImport, imp)
	put(fileRotation, "panel\t1\t2\nnode1\t1\t2\nnode2\t1\t2\n")
	// rc, whether anything changed, whether the tool said why: the usage error of a rotation with no --key ends 2, the refusal of a
	// root without this host's key ends 1.
	put(fileRotRefusals, "rotate-missing-option\t2\t0\t1\ninstall-without-host-key\t1\t0\t1\n")
	// case, rc of `ctrlz-node upgrade unbound`, version before, after, answers, then imported, accepted, fetched, rolled.
	put(fileUnbound, "upgrade\t0\t7\t8\t1\t1\t1\t1\t0\nrollback\t1\t8\t8\t1\t1\t1\t1\t1\n")
	put(fileAdminTerm, "reset-term\t1\t1\t0\t0\t0\n")
	put(fileUnboundRuns, goodUnboundProcs)
	put(fileUpReleases, "release\t0.1.1\nnext\t0.1.2\nnode\t202612171202\n")
	put(fileUpPanel, "before\t-\t0.1.1\t202612171201\t202612171201\t1\n"+
		"fail\t6\t0.1.1\t202612171201\t202612171202\t1\n"+
		"go\t0\t0.1.2\t202612171202\t202612171202\t1\n"+
		"rollback\t0\t0.1.1\t202612171202\t202612171202\t1\n")
	var up strings.Builder
	for i := 0; i < 40; i++ {
		second := "NOERROR"
		if i == 7 {
			second = "FAIL" // a node that restarts may miss a sample while the other one answers
		}
		fmt.Fprintf(&up, "%d\tNOERROR\t%s\n", at["panel-upgrade"][0]+int64(i)*2, second)
	}
	put(fileUpProbes, up.String())
	put(fileUpCut, "kill\t0\t0.1.2\t2\tdisabled\t1\n"+
		"kill-back\t0\t0.1.1\t-\tdisabled\t1\n"+
		"power\t0\t0.1.2\t2\tdisabled\t1\n"+
		"power-back\t0\t0.1.1\t-\tdisabled\t1\n")
	var cut strings.Builder
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&cut, "%d\tNOERROR\tNOERROR\n", at["upgrade-cut"][0]+int64(i)*2)
	}
	put(fileUpCutProbes, cut.String())
	put(filePositive, "publish-node1\tok\npublish-node2\tok\ndashboard-panel\tok\ndashboard-admin\tok\n")
	put(fileAlerts, "node_cannot_resolve\t2\nupdate_failed\t2\nupdate_stale\t1\n")

	// Power: probes every 10 s from the start of the step to 100 s after the power-on.
	for _, c := range []struct{ name, step string }{{"panel", "power-off-panel"}, {"primary", "power-off-primary"}} {
		s := at[c.step][0]
		off, on := s+10, s+200
		put("power/"+c.name+".marks", fmt.Sprintf("off\t%d\non\t%d\n", off, on))
		if c.name == "primary" {
			put(fileFailover, "withdrawn\t28\n")
		}
		var sr strings.Builder
		for ts := s; ts < on+100; ts += 10 {
			rc, ans := "NOERROR", want
			if c.name == "primary" && ts >= off && ts < off+3 {
				rc, ans = "SERVFAIL", "-"
			}
			fmt.Fprintf(&sr, "%d\tdot\t%s\t%s\n", ts, rc, ans)
		}
		put("power/"+c.name+".series", sr.String())
	}

	put(fileReboot, "panel\tb1\tb2\t70\t1\nnode1\tb3\tb4\t60\t1\nnode2\tb5\tb6\t61\t1\nclient\tb7\tb8\t40\t1\n")
	doctor := ""
	for i := 0; i < 12; i++ {
		doctor += fmt.Sprintf("ok  check %d\n", i)
	}
	put(fileDoctorRC, "0\n")
	put(fileDoctorOut, doctor)

	s := at["soak"]
	var pr, hb strings.Builder
	for ts := s[0]; ts <= s[1]; ts += 15 {
		fmt.Fprintf(&pr, "%d\tdot\tNOERROR\t%s\n", ts, want)
	}
	for ts := s[0]; ts <= s[1]; ts += 60 {
		fmt.Fprintf(&hb, "%d\tnode1\t1\n%d\tnode2\t1\n", ts, ts)
	}
	put(fileSoakProbes, pr.String())
	put(fileSoakBeat, hb.String())

	return dir, []string{"correct-horse-battery", "tok-0123456789abcdef"}
}
