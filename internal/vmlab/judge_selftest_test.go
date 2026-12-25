package vmlab

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each verdict must fail on the break it exists for, or a green vmlab job proves nothing. These tests run everywhere and
// never skip: they start from the log directory of a lab that behaved (labgen_test.go), change one thing, and require the
// verdicts to name it.

func TestJudgeLabAcceptsAGoodRun(t *testing.T) {
	dir, secrets := writeGoodLab(t)
	if p := judgeLab(dir, secrets); len(p) != 0 {
		t.Fatalf("a lab that behaved was refused:\n%s", strings.Join(p, "\n"))
	}
}

// mutate changes one file of the directory. A change that finds nothing to change is a bug of the test, not a pass.
type mutation struct {
	file     string
	old, new string // old "" appends new
}

func (m mutation) apply(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(m.file))
	b, err := os.ReadFile(p)
	if err != nil && m.old != "" && m.old != "*" {
		t.Fatalf("%s: %v", m.file, err)
	}
	s := string(b)
	switch {
	case m.old == "":
		s += m.new
	case m.old == "*": // replace the whole file
		s = m.new
	default:
		if !strings.Contains(s, m.old) {
			t.Fatalf("the mutation of %s finds %q nowhere: the test is stale", m.file, m.old)
		}
		s = strings.Replace(s, m.old, m.new, 1)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func dropLine(ts float64, src, dst, proto string, dpt int) string {
	return fmt.Sprintf("%.6f lab kernel: VMLAB-OUT IN=br-vmlab OUT= SRC=%s DST=%s PROTO=%s SPT=40000 DPT=%d\n", ts, src, dst, proto, dpt)
}

func TestJudgeLabRefusesEachBreak(t *testing.T) {
	const mid = 1_800_000_900.0 // inside the lab run, after boot
	cases := []struct {
		name string
		mut  []mutation
		want string
	}{
		// steps
		{"a step failed", []mutation{{fileSteps, "doctor\tok", "doctor\tfail"}}, "the step doctor ended"},
		{"a step was skipped", []mutation{{fileSteps, "listeners\tok", "listeners\tskip"}}, "the step listeners ended \"skip\""},
		{"a step is missing", []mutation{{fileSteps, "l13\tok\t1800000700\t1800000800\n", ""}}, "the step l13 was never run"},
		{"a step ran twice", []mutation{{fileSteps, "", "doctor\tok\t1800009000\t1800009001\n"}}, "doctor appears twice"},
		{"the budget of four hours is over", []mutation{{fileSteps, "", "late\tok\t1800005000\t1800020000\n"}}, "the budget is 240"},
		{"a step starts before the one above", []mutation{{fileSteps, "", "back\tok\t1800000001\t1800000002\n"}}, "starts before the step above"},

		// 11.5, the outside link
		{"the panel sent a packet out", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.10", "1.1.1.1", "UDP", 53)}}, "the panel sent a packet outside"},
		{"the panel sent over IPv6", []mutation{{fileDrops, "", dropLine(mid, "fd77:7a62:1::10", "2606:4700::1111", "TCP", 443)}}, "the panel sent a packet outside"},
		{"the client sent a packet out", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.20", "9.9.9.9", "TCP", 443)}}, "the client sent a packet outside"},
		// The canary addresses are exempt for the client's packet only (P6O15-r1-5).
		{"the panel sent to a canary address", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.10", "192.0.2.1", "UDP", 9)}}, "the panel sent a packet outside"},
		{"a node sent to a canary address over IPv6", []mutation{{fileDrops, "", dropLine(mid, "fd77:7a62:1::11", "2001:db8::1", "TCP", 443)}}, "the node1 sent a packet outside"},
		{"a node reached a stranger on 53", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.12", "1.1.1.1", "UDP", 53)}}, "the node2 sent a packet outside"},
		{"a node reached a root hint on the wrong port", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.11", "198.51.100.3", "TCP", 443)}}, "the node1 sent a packet outside"},
		{"a node used the other node's upstream", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.12", "203.0.113.53", "TCP", 853)}}, "the node2 sent a packet outside"},
		{"a node used an upstream over the wrong protocol", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.11", "203.0.113.53", "UDP", 853)}}, "the node1 sent a packet outside"},
		{"a packet from a machine that is not of the lab", []mutation{{fileDrops, "", dropLine(mid, "10.99.0.1", "198.51.100.3", "UDP", 53)}}, "which is no machine of the lab"},
		{"a line of the log cannot be read", []mutation{{fileDrops, "", "1800000900.1 lab kernel: VMLAB-OUT garbage\n"}}, "holds the mark and cannot be read"},
		{"the start canary never reached the log", []mutation{{fileDrops, "192.0.2.1", "192.0.2.2"}}, "canary-start never reached the log"},
		{"the end canary is missing", []mutation{{fileDrops, "2001:db8::1", "2001:db8::2"}}, "canary-end never reached the log"},
		{"the root hints are empty", []mutation{{fileRootHints, "*", "; empty\n"}}, "the root hints hold 0"},
		{"the panel asked a TLD server", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.10", "192.0.2.53", "UDP", 53)}}, "the panel sent a packet outside"},
		{"a node sent to a TLD server on another port", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.11", "192.0.2.53", "TCP", 443)}}, "the node1 sent a packet outside"},
		{"a node sent to an address next to a TLD server's", []mutation{{fileDrops, "", dropLine(mid, "10.77.0.11", "192.0.2.54", "UDP", 53)}}, "the node1 sent a packet outside"},
		{"a glue line is a network", []mutation{{fileGlue, "", "203.0.113.0/24\n"}}, "not one unicast address"},
		{"the glue list was not written", []mutation{{fileGlue, "*", ""}}, "outside/glue.tsv"},
		{"an allow row for the panel", []mutation{{fileAllow, "", "panel\ttcp\t443\t203.0.113.9\n"}}, "only a node may have one"},
		{"an allow row for any address", []mutation{{fileAllow, "", "node1\ttcp\t443\t0.0.0.0\n"}}, "not one unicast address"},
		{"an allow row with a port range", []mutation{{fileAllow, "", "node1\ttcp\t1-65535\t203.0.113.9\n"}}, "not one port"},
		{"an allow row with a network", []mutation{{fileAllow, "", "node1\ttcp\t443\t203.0.113.0/24\n"}}, "not one unicast address"},
		{"two machines share an address", []mutation{{fileMeta, "ADDR_client=10.77.0.20", "ADDR_client=10.77.0.10"}}, "is the address of both"},
		{"the lab never had KVM", []mutation{{fileMeta, "RUNNER_KVM=1", "RUNNER_KVM=0"}}, "RUNNER_KVM is not 1"},

		// install --check
		{"the check accepted a fake system", []mutation{{"check/os26.rc", "*", "0\n"}}, "os26: exit code"},
		{"the check refused with no reason", []mutation{{"check/debian.out", "*", "\n"}}, "debian: the refusal printed no reason"},
		{"the check changed a file", []mutation{{"check/os22.after", "*", "other\n"}}, "os22: the refused check changed files"},
		{"the check has no snapshot", []mutation{{"check/os22.before", "*", ""}}, "os22: no snapshot"},

		// install
		{"the install of a node failed", []mutation{{fileInstall, "node2\t0", "node2\t1"}}, "the install of node2 ended 1"},
		{"no install of the panel", []mutation{{fileInstall, "panel\t0\n", ""}}, "no install of panel"},
		{"the install again was not healthy", []mutation{{fileRepeat, "killed-run\t0\t1", "killed-run\t0\t0"}}, "not healthy after the install again over killed-run"},
		{"the install again failed", []mutation{{fileRepeat, "stopped-service\t0\t1", "stopped-service\t2\t1"}}, "install again over stopped-service ended 2"},
		{"the install again over a stopped service was not run", []mutation{{fileRepeat, "stopped-service\t0\t1\n", ""}}, "install again over stopped-service was not run"},

		// the panel installed from the release
		{"something asked Docker for an image", []mutation{{fileImagesAPI, "", "POST /v1.51/images/create\n"}}, "Docker was asked to fetch an image"},
		{"the log of Docker is empty", []mutation{{fileImagesAPI, "*", ""}}, "holds no image load"},
		{"the newer package was taken back", []mutation{{fileHeld, "after\t2.40.0-1~ubuntu.24.04~noble+vmlab1", "after\t2.40.0-1~ubuntu.24.04~noble"}}, "the newer package was"},
		{"the newer package was never made", []mutation{{fileHeld, "*", "before\tmissing\nafter\tmissing\n"}}, "the newer package was"},
		{"the certificate unit failed", []mutation{{fileCertApply, "apply\t0\t0", "apply\t1\t0"}}, "the certificate unit ended 1"},
		{"the certificate unit did nothing", []mutation{{fileCertApply, "apply\t0\t0\t1", "apply\t0\t0\t0"}}, "never got to its end"},
		{"the certificate unit saw no Caddy", []mutation{{fileCertApply, "apply\t0\t0", "apply\t0\t1"}}, "saw no Caddy 1 times"},
		{"the certificate unit was not run", []mutation{{fileCertApply, "*", ""}}, "the certificate unit was not run"},
		{"a backup timer is not enabled", []mutation{{fileTimers, "ctrlz-backup-base.timer\tenabled", "ctrlz-backup-base.timer\tdisabled"}}, "ctrlz-backup-base.timer is \"disabled\""},
		{"a backup timer was enabled and never started", []mutation{{fileTimers, "ctrlz-backup-wal.timer\tenabled\tactive", "ctrlz-backup-wal.timer\tenabled\tinactive"}}, "ctrlz-backup-wal.timer is \"enabled\" and \"inactive\""},
		{"a backup timer was not asked about", []mutation{{fileTimers, "ctrlz-backup-nightly.timer\tenabled\tactive\n", ""}}, "the timer of the nightly run was not asked about"},
		{"the hosts were not applied by hand", []mutation{{fileCertRenew, "apply\t0\ttrue", "apply\t1\ttrue"}}, "the apply of the hosts by hand ended 1"},
		{"nothing was pending before the renewal", []mutation{{fileCertRenew, "true", "false"}}, "nothing was pending"},
		{"the unit failed on the renewal", []mutation{{fileCertRenew, "true\t0", "true\t1"}}, "ended 1 on a renewed certificate"},
		{"443 still serves the old certificate", []mutation{{fileCertRenew, "5A0F\t5A0F", "5A0F\t77B2"}}, "443 serves the serial"},
		{"the renewal was not recorded", []mutation{{fileCertRenew, "5A0F\tfalse", "5A0F\ttrue"}}, "not recorded as applied"},
		{"no certificate was renewed", []mutation{{fileCertRenew, "*", ""}}, "no certificate was renewed"},
		// a stopped reset
		{"the one-off of the stopped reset was never seen", []mutation{{fileAdminTerm, "reset-term\t1\t1\t0\t0\t0", "reset-term\t0\t1\t0\t0\t0"}}, "was never seen"},
		{"the stopped reset ended 0", []mutation{{fileAdminTerm, "reset-term\t1\t1\t0\t0\t0", "reset-term\t1\t0\t0\t0\t0"}}, "the stopped reset ended 0"},
		{"the stopped reset left its container", []mutation{{fileAdminTerm, "reset-term\t1\t1\t0\t0\t0", "reset-term\t1\t1\t1\t0\t0"}}, "one-off admin containers left: 1"},
		{"the stopped reset left a password file", []mutation{{fileAdminTerm, "reset-term\t1\t1\t0\t0\t0", "reset-term\t1\t1\t0\t1\t0"}}, "new password files left: 1"},
		{"the stopped reset left its run directory", []mutation{{fileAdminTerm, "reset-term\t1\t1\t0\t0\t0", "reset-term\t1\t1\t0\t0\t1"}}, "run directories left: 1"},
		{"the stopped reset was not run", []mutation{{fileAdminTerm, "reset-term\t1\t1\t0\t0\t0\n", ""}}, "the stopped reset was not run"},

		// IPv6
		{"9443 answered the client over IPv6", []mutation{{fileIPv6, "fresh\t9443\t28\t000", "fresh\t9443\t0\t200"}}, "fresh 9443: rc 0"},
		{"9443 refused the client over IPv6 instead of dropping it", []mutation{{fileIPv6, "fresh\t9443\t28\t000", "fresh\t9443\t7\t000"}}, "fresh 9443: rc 7"},
		{"the second fetch is missing", []mutation{{fileIPv6, "after-expiry\tpanel\t0\t200\n", ""}}, "phase after-expiry"},
		{"the neighbour entries were not shown gone", []mutation{{fileIPv6, "neighbours\texpired\t0\t0\n", ""}}, "neighbour entries were gone"},
		{"the neighbours were still there", []mutation{{fileIPv6, "neighbours\texpired\t0\t0", "neighbours\texpired\t0\t3"}}, "neighbour entries were gone"},

		// the address of an enrolment
		{"9443 was open to the client", []mutation{{fileEnrolIP, "before\tclient\t28", "before\tclient\t0"}}, "before/client: curl ended 0"},
		{"the node's other address got in", []mutation{{fileEnrolIP, "before\town\t28", "before\town\t0"}}, "before/own: curl ended 0"},
		{"the bound address was shut out", []mutation{{fileEnrolIP, "after\town\t0", "after\town\t28"}}, "after/own: curl ended 28"},
		{"the old address stayed open", []mutation{{fileEnrolIP, "after\tfirst\t28", "after\tfirst\t0"}}, "after/first: curl ended 0"},
		{"the address was never tried", []mutation{{fileEnrolIP, "after\tclient\t28\n", ""}}, "after/client was not tried"},

		// the upgrades
		{"the free resolver kept the old binary", []mutation{{fileUnboundRuns, "upgrade\tctrlz-unbound-free\t1.19.2-1+1\t201\tok", "upgrade\tctrlz-unbound-free\t1.19.2-1+1\t201\tdeleted"}}, "ctrlz-unbound-free of the phase upgrade does not run"},
		{"the resolver was not restarted", []mutation{{fileUnboundRuns, "upgrade\tctrlz-unbound\t1.19.2-1+1\t200", "upgrade\tctrlz-unbound\t1.19.2-1+1\t100"}}, "ctrlz-unbound was not restarted by the upgrade"},
		{"the package did not change", []mutation{{fileUnboundRuns, "upgrade\tctrlz-unbound\t1.19.2-1+1", "upgrade\tctrlz-unbound\t1.19.2-1"}}, "the upgrade left the package of ctrlz-unbound"},
		{"the failed package stayed", []mutation{{fileUnboundRuns, "rollback\tctrlz-unbound\t1.19.2-1+1", "rollback\tctrlz-unbound\t1.19.2-1+2"}}, "after the forced failure the package of ctrlz-unbound"},
		{"a failing node did not stop the upgrade", []mutation{{fileUpPanel, "fail\t6\t", "fail\t0\t"}}, "fail: the exit code is 0"},
		{"the panel moved past a failing node", []mutation{{fileUpPanel, "fail\t6\t0.1.1", "fail\t6\t0.1.2"}}, "fail: the release is 0.1.2"},
		{"the rerun did not switch the panel", []mutation{{fileUpPanel, "go\t0\t0.1.2", "go\t0\t0.1.1"}}, "go: the release is 0.1.1"},
		{"the rollback did not go back", []mutation{{fileUpPanel, "rollback\t0\t0.1.1", "rollback\t0\t0.1.2"}}, "rollback: the release is 0.1.2"},
		{"the rollback was not run", []mutation{{fileUpPanel, "rollback\t0\t0.1.1\t202612171202\t202612171202\t1\n", ""}}, "the case rollback was not run"},
		{"both nodes were silent at once", []mutation{{fileUpProbes, "\tNOERROR\tFAIL\n", "\tFAIL\tFAIL\n"}}, "no node answered"},

		// a run that is cut
		{"a killed run stayed open", []mutation{{fileUpCut, "kill\t0\t", "kill\t31\t"}}, "kill: the exit code is 31"},
		{"a killed run was not finished", []mutation{{fileUpCut, "kill\t0\t0.1.2", "kill\t0\t0.1.1"}}, "kill: the release is 0.1.1"},
		{"the run was over before the kill", []mutation{{fileUpCut, "kill\t0\t0.1.2\t2", "kill\t0\t0.1.2\t1"}}, "kill: the unit took the run up 1 times"},
		{"the panel stayed down after the power cut", []mutation{{fileUpCut, "power\t0\t0.1.2\t2\tdisabled\t1", "power\t0\t0.1.2\t2\tdisabled\t0"}}, "power: the panel does not answer"},
		{"the unit stayed enabled after its run", []mutation{{fileUpCut, "kill\t0\t0.1.2\t2\tdisabled", "kill\t0\t0.1.2\t2\tenabled"}}, "kill: the unit of the run is enabled"},
		{"nothing took the run up after the boot", []mutation{{fileUpCut, "power\t0\t0.1.2\t2", "power\t0\t0.1.2\t0"}}, "power: the unit took the run up 0 times"},
		{"the way back after a cut run was closed", []mutation{{fileUpCut, "power-back\t0\t", "power-back\t8\t"}}, "power-back: the exit code is 8"},
		{"the power was never cut", []mutation{{fileUpCut, "power\t0\t0.1.2\t2\tdisabled\t1\n", ""}}, "the case power was not run"},
		{"the pair was silent while the panel was off", []mutation{{fileUpCutProbes, "\tNOERROR\tNOERROR\n", "\tFAIL\tFAIL\n"}}, "no node answered"},

		// L13
		{"the node limits a rate", []mutation{{fileL13Ruleset, "notrack\n", "notrack\n\t\tudp dport 53 limit rate 100/second accept\n"}}, "rate, quota or per-source rule"},
		{"the node drops by source", []mutation{{fileL13Ruleset, "notrack\n", "notrack\n\t\tip saddr 192.0.2.1 drop\n"}}, "rate, quota or per-source rule"},
		{"the ruleset is not the node's", []mutation{{fileL13Ruleset, "ctrlz_agent", "other"}}, "no table of the agent"},
		{"a source was never identified", []mutation{{fileL13Sources, "11.77.0.25\t11.77.0.25", "11.77.0.25\t-"}}, "11.77.0.25 was not identified"},
		// Run a of the good load holds 1800 ordinary queries: one lost passes, two do not.
		{"two UDP queries were lost", []mutation{{fileL13, "a\tordinary\t11.77.0.20\tTC\t0\tNXDOMAIN", "a\tordinary\t11.77.0.20\tTIMEOUT\t0\t-"}, {fileL13, "a\tordinary\t11.77.0.20\tTC\t0\tNXDOMAIN", "a\tordinary\t11.77.0.20\tTIMEOUT\t0\t-"}}, "neither an answer nor TC=1"},
		{"a UDP query was lost while the node dropped datagrams", []mutation{{fileL13, "a\tordinary\t11.77.0.20\tTC\t0\tNXDOMAIN", "a\tordinary\t11.77.0.20\tTIMEOUT\t0\t-"}, {fileL13UDP, "a\tafter\t7", "a\tafter\t9"}}, "InErrors 7 to 9"},
		{"the node's UDP counters were not read", []mutation{{fileL13UDP, "*", ""}}, "no UDP error counters"},
		{"a TCP retry got nothing", []mutation{{fileL13, "a\tordinary\t11.77.0.20\tTC\t0\tNXDOMAIN", "a\tordinary\t11.77.0.20\tTC\t0\tFAIL"}}, "the TCP retry after TC=1 got no answer"},
		{"a query L13 exempts was truncated", []mutation{{fileL13, "a\tns1\t11.77.0.20\tNOERROR\t1", "a\tns1\t11.77.0.20\tTC\t0"}}, "not answered over UDP"},
		{"a direct TCP query was refused", []mutation{{fileL13, "b\tdirect\t11.77.0.30\t-\t0\tNXDOMAIN", "b\tdirect\t11.77.0.30\t-\t0\tFAIL"}}, "a direct TCP query got no answer"},
		{"the direct load never came", []mutation{{fileL13, "b\tdirect\t11.77.0.30\t-\t0\tNXDOMAIN\n", ""}}, "holds 5999 direct queries"},
		{"the spoofed packets never left", []mutation{{fileL13Spoof, "sent=165000", "sent=10"}}, "the a flood sent 10"},
		{"no SYN flood", []mutation{{fileL13Spoof, "syn\t1000\t60\tsent=60000 failed=0\n", ""}}, "no syn flood"},
		{"the hub's DoQ was refused", []mutation{{fileL13Accept, "hub\tdoq\tNOERROR", "hub\tdoq\tFAIL"}}, "the hub's doq was not accepted"},

		// protocols
		{"one protocol is missing", []mutation{{fileProtocols, "doq\tNOERROR\t192.0.2.80\n", ""}}, "no good answer over doq"},
		{"a protocol answers the wrong address", []mutation{{fileProtocols, "doh\tNOERROR\t192.0.2.80", "doh\tNOERROR\t203.0.113.7"}}, "doh answered NOERROR"},
		{"a protocol timed out", []mutation{{fileProtocols, "dot\tNOERROR\t192.0.2.80", "dot\tTIMEOUT\t-"}}, "dot answered TIMEOUT"},
		{"after the reboot a protocol is gone", []mutation{{fileRebootAfter, "doh3\tNOERROR\t192.0.2.80\n", ""}}, "no good answer over doh3"},

		// listeners, T-005
		{"a node opened a port the plan does not name", []mutation{{"listeners/node1.ss", "", "tcp   LISTEN 0 4096 0.0.0.0:2375 0.0.0.0:*\n"}}, "node1 listens on tcp every address port 2375"},
		{"a node listens on the DNS_IP for a port outside the plan", []mutation{{"listeners/node2.ss", "", "udp   UNCONN 0 0 10.77.0.112:5353 0.0.0.0:*\n"}}, "node2 listens on udp 10.77.0.112 port 5353"},
		{"a planned listener is missing", []mutation{{"listeners/node1.ss", "udp   UNCONN 0 0 10.77.0.111:853 0.0.0.0:*\n", ""}}, "node1 does not listen on udp/10.77.0.111/853"},
		{"the plan leaves out DoQ", []mutation{{fileExpectPorts, "node1\tudp\t10.77.0.111\t853\n", ""}}, "leaves out udp 853"},
		{"the scan found an open port", []mutation{{"listeners/scan-node1.tsv", "", "10.77.0.111\t6379\n"}}, "10.77.0.111/6379 is open"},
		{"the scan missed a planned port", []mutation{{"listeners/scan-node2.tsv", "10.77.0.112\t9444\n", ""}}, "10.77.0.112/9444 is in the plan"},
		{"the scan never covered an address", []mutation{{"listeners/scan-node1.tsv", "scanned\t10.77.0.211\t65535\n", ""}}, "10.77.0.211 was never scanned"},
		{"the scan stopped early", []mutation{{"listeners/scan-node1.tsv", "scanned\t10.77.0.11\t65535", "scanned\t10.77.0.11\t1024"}}, "was scanned on 1024 ports"},
		{"SSH is open on the DNS_IP only through the host's own address", []mutation{{"listeners/scan-node2.tsv", "10.77.0.12\t22\n", ""}}, "10.77.0.12/22 is in the plan"},

		// host filter
		{"the fault never rose", []mutation{{fileHostFilter, "rule\t1\t640", "rule\t0\t640"}}, "phase rule the host_filter fault was 0"},
		{"the fault stayed after the rule was removed", []mutation{{fileHostFilter, "removed\t0\t420", "removed\t1\t420"}}, "phase removed the host_filter fault was 1"},
		{"the fault rose too late", []mutation{{fileHostFilter, "rule\t1\t640", "rule\t1\t5000"}}, "\"5000\" seconds"},
		{"the fault was there before the rule", []mutation{{fileHostFilter, "before\t0\t0", "before\t1\t0"}}, "phase before the host_filter fault was 1"},

		// the Linux client, imports, rotation, unbound
		{"the client script did not verify", []mutation{{fileLinuxDoT, "verify\tok", "verify\tfail"}}, "verify: fail"},
		{"a bundle kind was not imported", []mutation{{fileImport, "geoip\t4\tactive\t-\n", ""}}, "the kind geoip was not imported"},
		{"an import is failed", []mutation{{fileImport, "xray\t7\tactive", "xray\t7\tfailed"}}, "the kind xray is failed"},
		{"a reserved kind was accepted", []mutation{{fileImport, "certs\t0\trefused\tkind_refused", "certs\t3\tstaged\t-"}}, "the reserved kind certs ended staged"},
		// A harness call that failed before the panel saw the file is no refusal (P6O15-r1-3).
		{"a reserved kind never reached the panel", []mutation{{fileImport, "images\t0\trefused\tkind_refused", "images\t0\tnone\tstart_000"}}, "the reserved kind images ended none with \"start_000\""},
		{"a reserved kind failed for another reason", []mutation{{fileImport, "certs\t0\trefused\tkind_refused", "certs\t0\tfailed\tbad_file"}}, "the reserved kind certs ended failed with \"bad_file\""},
		{"the root did not move on a node", []mutation{{fileRotation, "node2\t1\t2", "node2\t2\t2"}}, "node2: the root went from 2 to 2"},
		{"the root of the panel is not recorded", []mutation{{fileRotation, "panel\t1\t2\n", ""}}, "no root version is recorded for panel"},
		{"a refused rotation was accepted", []mutation{{fileRotRefusals, "rotate-missing-option\t2\t0\t1", "rotate-missing-option\t0\t1\t0"}}, "rotate-missing-option ended 0, the refusal ends 2"},
		{"a refused install of a root changed the host", []mutation{{fileRotRefusals, "install-without-host-key\t1\t0\t1", "install-without-host-key\t1\t1\t1"}}, "changed something although it was refused"},
		// Another non-zero status is a slip of the lab: a missing tool is 127 and says nothing (P6O15-r1-3).
		{"a rotation refusal that is a missing tool", []mutation{{fileRotRefusals, "rotate-missing-option\t2\t0\t1", "rotate-missing-option\t127\t0\t0"}}, "rotate-missing-option ended 127, the refusal ends 2"},
		{"a refusal without its reason", []mutation{{fileRotRefusals, "install-without-host-key\t1\t0\t1", "install-without-host-key\t1\t0\t0"}}, "install-without-host-key: the tool did not give the reason"},
		{"a refusal row of the old shape", []mutation{{fileRotRefusals, "install-without-host-key\t1\t0\t1", "install-without-host-key\t1\t0"}}, "a refusal row has 3 fields"},
		{"the unbound upgrade changed nothing", []mutation{{fileUnbound, "upgrade\t0\t7\t8", "upgrade\t0\t8\t8"}}, "the upgrade left the version"},
		{"the rollback left the new packages", []mutation{{fileUnbound, "rollback\t1\t8\t8", "rollback\t1\t7\t8"}}, "rollback: the version is 8 after a rollback"},
		{"the forced failure ended 0", []mutation{{fileUnbound, "rollback\t1\t", "rollback\t0\t"}}, "a forced failure must not succeed"},
		{"the node did not answer after the rollback", []mutation{{fileUnbound, "rollback\t1\t8\t8\t1\t", "rollback\t1\t8\t8\t0\t"}}, "rollback: the node did not answer"},
		{"the rollback case was not run", []mutation{{fileUnbound, "rollback\t1\t8\t8\t1\t1\t1\t1\t1\n", ""}}, "the case rollback was not run"},
		// The rollback row of a lab where nothing was tried: the import was refused, so the version did not move, and the
		// fetch and the node's command were never reached (P6O15-r1-2).
		{"the rollback was never tried", []mutation{{fileUnbound, "rollback\t1\t8\t8\t1\t1\t1\t1\t1", "rollback\t-\t8\t8\t1\t0\t0\t0\t0"}}, "rollback: the upgrade command did not run"},
		{"the bad package was never imported", []mutation{{fileUnbound, "rollback\t1\t8\t8\t1\t1\t1\t1\t1", "rollback\t1\t8\t8\t1\t0\t1\t1\t1"}}, "rollback: the panel did not take the file"},
		{"the panel refused the fetch", []mutation{{fileUnbound, "rollback\t1\t8\t8\t1\t1\t1\t1\t1", "rollback\t1\t8\t8\t1\t1\t0\t1\t1"}}, "rollback: the panel did not accept the fetch"},
		{"the node never held the package", []mutation{{fileUnbound, "rollback\t1\t8\t8\t1\t1\t1\t1\t1", "rollback\t1\t8\t8\t1\t1\t1\t0\t1"}}, "rollback: the node did not report the file ready"},
		{"the command did not say it put the old set back", []mutation{{fileUnbound, "rollback\t1\t8\t8\t1\t1\t1\t1\t1", "rollback\t1\t8\t8\t1\t1\t1\t1\t0"}}, "rollback: the node did not say that the previous set is back"},

		// the positive checks of the panel row, the failover decision of the hub, the alerts
		{"the admin page is not served", []mutation{{filePositive, "dashboard-admin\tok", "dashboard-admin\tfail"}}, "dashboard-admin: fail"},
		{"a publish never reached a node", []mutation{{filePositive, "publish-node2\tok", "publish-node2\tfail"}}, "publish-node2: fail"},
		{"a positive check was not recorded", []mutation{{filePositive, "dashboard-panel\tok\n", ""}}, "dashboard-panel was not recorded"},
		{"the hub never withdrew the dead primary", []mutation{{fileFailover, "withdrawn\t28", "withdrawn\tnever"}}, "the hub never withdrew the powered-off primary"},
		{"the hub withdrew the dead primary too late", []mutation{{fileFailover, "withdrawn\t28", "withdrawn\t95"}}, "withdrew the powered-off primary after 95 seconds"},
		{"an alert nothing explains", []mutation{{fileAlerts, "", "host_filter\t1\n"}}, "of the kind host_filter are open"},
		{"a node alert at the end of the run", []mutation{{fileAlerts, "", "proxy_unreachable\t1\n"}}, "of the kind proxy_unreachable are open"},
		{"no node reports that it cannot resolve", []mutation{{fileAlerts, "node_cannot_resolve\t2\n", ""}}, "0 alert(s) of the kind node_cannot_resolve"},
		{"only one node reports that it cannot resolve", []mutation{{fileAlerts, "node_cannot_resolve\t2", "node_cannot_resolve\t1"}}, "1 alert(s) of the kind node_cannot_resolve"},

		// power, reboot, doctor, soak
		{"a probe failed while the panel was off", []mutation{{"power/panel.series", "1800001510\tdot\tNOERROR\t192.0.2.80", "1800001510\tdot\tSERVFAIL\t-"}}, "power-panel: 1 probes failed"},
		// The primary's step starts at 1800001800 and it is off from +10; the grace is F1's 90 seconds plus one prober cycle, so
		// only a failure after 1800001930 is held against the product (a probe at 1800001920 sits inside the grace, P6O15-r2-2).
		{"the primary did not fail over", []mutation{{"power/primary.series", "", "1800001955\tdot\tSERVFAIL\t-\n"}}, "power-primary"},
		{"the prober died while the panel was off", []mutation{{"power/panel.series", "*", "1800001510\tdot\tNOERROR\t192.0.2.80\n1800001600\tdot\tNOERROR\t192.0.2.80\n"}}, "the prober was silent"},
		{"the panel did not answer after it came back", []mutation{{"power/panel.series", "*", strings.Join(seriesTo(1800001500, 1800001690, "NOERROR", "192.0.2.80"), "")}}, "no good answer within 120 seconds"},
		{"a power-off outside its step", []mutation{{"power/panel.marks", "on\t1800001700", "on\t1800009999"}}, "outside its step"},
		{"a machine did not reboot", []mutation{{fileReboot, "node1\tb3\tb4", "node1\tb3\tb3"}}, "node1: the boot id did not change"},
		{"a machine was not rebooted", []mutation{{fileReboot, "client\tb7\tb8\t40\t1\n", ""}}, "client was not rebooted"},
		{"a machine came back late", []mutation{{fileReboot, "panel\tb1\tb2\t70", "panel\tb1\tb2\t900"}}, "back after \"900\""},
		{"services were down after a reboot", []mutation{{fileReboot, "node2\tb5\tb6\t61\t1", "node2\tb5\tb6\t61\t0"}}, "node2: its services were not up"},
		{"doctor exited 1", []mutation{{fileDoctorRC, "*", "1\n"}}, "ctrlz doctor exited"},
		{"a doctor row failed", []mutation{{fileDoctorOut, "ok  check 3", "FAIL check 3"}}, "a row failed"},
		{"doctor printed almost nothing", []mutation{{fileDoctorOut, "*", "ok\n"}}, "the output has 1 rows"},
		{"the soak was cut short", []mutation{{fileSteps, "soak\tok\t1800002600\t1800006260", "soak\tok\t1800002600\t1800003800"}}, "the soak lasted"},
		{"a soak probe failed", []mutation{{fileSoakProbes, "", "1800003000\tdot\tTIMEOUT\t-\n"}}, "1 of "},
		{"the soak prober went silent", []mutation{{fileSoakProbes, "*", "1800002600\tdot\tNOERROR\t192.0.2.80\n1800006260\tdot\tNOERROR\t192.0.2.80\n"}}, "no probe for"},
		{"a node died during the soak", []mutation{{fileSoakBeat, "", "1800003000\tnode2\t0\n"}}, "node2 was not alive"},
		{"the soak heartbeat is missing", []mutation{{fileSoakBeat, "*", ""}}, "heartbeat rows"},

		// files and secrets
		{"a file was never written", []mutation{{fileProtocols, "", ""}, {fileProtocols, "*", ""}}, "no good answer over plain"},
		{"a secret is in a log", []mutation{{"steps/install-panel.log", "*", "the password is correct-horse-battery\n"}}, "holds a secret value"},
		{"a private key is in a log", []mutation{{"steps/install-node1.log", "*", "-----BEGIN PRIVATE KEY-----\nabc\n"}}, "holds a private key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, secrets := writeGoodLab(t)
			for _, m := range tc.mut {
				m.apply(t, dir)
			}
			got := strings.Join(judgeLab(dir, secrets), "\n")
			if !strings.Contains(got, tc.want) {
				t.Fatalf("the judge did not name the break %q:\n%s", tc.want, got)
			}
		})
	}
}

// seriesTo makes good probe lines every 10 seconds.
func seriesTo(from, to int64, rcode, answer string) []string {
	var out []string
	for ts := from; ts <= to; ts += 10 {
		out = append(out, fmt.Sprintf("%d\tdot\t%s\t%s\n", ts, rcode, answer))
	}
	return out
}

// A missing file must be a failure and never a pass, for each file the judge reads.
func TestJudgeLabRefusesEveryMissingFile(t *testing.T) {
	dir, secrets := writeGoodLab(t)
	var files []string
	_ = filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			r, _ := filepath.Rel(dir, p)
			files = append(files, filepath.ToSlash(r))
		}
		return nil
	})
	if len(files) < 40 {
		t.Fatalf("the good lab has only %d files: the test would prove little", len(files))
	}
	for _, f := range files {
		t.Run(f, func(t *testing.T) {
			d, s := writeGoodLab(t)
			if err := os.Remove(filepath.Join(d, filepath.FromSlash(f))); err != nil {
				t.Fatal(err)
			}
			if p := judgeLab(d, s); len(p) == 0 {
				t.Fatalf("the judge passed a lab with %s missing", f)
			}
		})
	}
	_ = secrets
}

// Noise from the base image before the window opens and after the machines went down is outside the table, but a packet
// inside the window is not.
func TestJudgeLabLeavesTheEdgesOfTheWindowAlone(t *testing.T) {
	dir, secrets := writeGoodLab(t)
	Mutation := mutation{fileDrops, "", dropLine(1_800_000_001, "10.77.0.10", "91.189.91.157", "TCP", 80) + dropLine(1_800_030_000, "10.77.0.11", "1.1.1.1", "UDP", 53)}
	Mutation.apply(t, dir)
	if p := judgeLab(dir, secrets); len(p) != 0 {
		t.Fatalf("noise before the window and after the last step was judged:\n%s", strings.Join(p, "\n"))
	}
}

// A record at the very end of a node's window that is allowed stays allowed, in either family and with any case of the
// protocol: the kernel writes it in capitals.
func TestEgressTableAllowsExactlyWhatItNames(t *testing.T) {
	d, _ := writeGoodLab(t)
	b, _ := os.ReadFile(filepath.Join(d, fileMeta))
	m, _ := parseMeta(string(b))
	rl, _ := m.roleAddrs(allRoles)
	hints, _ := os.ReadFile(filepath.Join(d, fileRootHints))
	roots, _ := parseRootHints(string(hints))
	allow, _ := parseAllow("node1\ttcp\t853\t203.0.113.53\n")
	ok := func(src, dst, proto string, port int) bool {
		recs, p := parseDrops(dropLine(10, src, dst, proto, port))
		if len(p) != 0 {
			t.Fatal(p)
		}
		return len(judgeNoEgress(recs, rl, allow, roots, []netip.Addr{netip.MustParseAddr("192.0.2.53")}, 0, 100)) == 0
	}
	for _, tc := range []struct {
		src, dst, proto string
		port            int
		want            bool
	}{
		{"10.77.0.11", "198.51.100.1", "UDP", 53, true},
		{"fd77:7a62:1::11", "2001:db8:53::5", "TCP", 53, true},
		{"10.77.0.11", "203.0.113.53", "TCP", 853, true},
		{"10.77.0.11", "198.51.100.1", "UDP", 5353, false},
		{"10.77.0.11", "198.51.100.14", "UDP", 53, false},
		{"10.77.0.10", "198.51.100.1", "UDP", 53, false}, // the panel has no root-hint allowance
		{"10.77.0.20", "198.51.100.1", "UDP", 53, false}, // nor has the client
		{"10.77.0.11", "198.51.100.1", "ICMP", 0, false},
		{"10.77.0.11", "192.0.2.53", "UDP", 53, true},  // glue of the root zone: a node's own recursion
		{"10.77.0.10", "192.0.2.53", "UDP", 53, false}, // never the panel
		{"10.77.0.20", "192.0.2.53", "TCP", 53, false}, // never the client
		{"10.77.0.11", "192.0.2.54", "UDP", 53, false}, // and no other address
	} {
		if got := ok(tc.src, tc.dst, tc.proto, tc.port); got != tc.want {
			t.Errorf("%s -> %s %s/%d: allowed=%v, want %v", tc.src, tc.dst, tc.proto, tc.port, got, tc.want)
		}
	}
}

func TestParseSSReadsEveryShapeOfALocalAddress(t *testing.T) {
	got, p := parseSS("tcp LISTEN 0 4096 [::]:22 [::]:*\n" +
		"udp UNCONN 0 0 0.0.0.0%eth0:68 0.0.0.0:*\n" +
		"udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n" +
		"tcp LISTEN 0 4096 [fd77:7a62:1::111]:853 [::]:*\n" +
		"tcp LISTEN 0 4096 [::1]:25 [::]:*\n" +
		"tcp LISTEN 0 4096 *:9100 *:*\n")
	if len(p) != 0 {
		t.Fatal(p)
	}
	want := []listener{{"tcp", "", 22}, {"udp", "", 68}, {"tcp", "fd77:7a62:1::111", 853}, {"tcp", "", 9100}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, p := parseSS("tcp LISTEN nonsense\n"); len(p) == 0 {
		t.Fatal("a line of ss that cannot be read was skipped")
	}
}

// Thousands of packets of one kind are a count and ten lines, so that the one packet of another kind is still to be read.
func TestEgressFindingsOfOneKindAreCounted(t *testing.T) {
	roles := map[netip.Addr]string{netip.MustParseAddr("10.77.0.11"): "node1", netip.MustParseAddr("10.77.0.10"): rolePanel}
	text := &strings.Builder{}
	for i := 0; i < 500; i++ {
		text.WriteString(dropLine(10, "10.77.0.11", "203.0.113.9", "UDP", 53))
	}
	text.WriteString(dropLine(10, "10.77.0.10", "203.0.113.9", "TCP", 443))
	text.WriteString(dropLine(10, "10.77.0.11", "203.0.113.9", "TCP", 80))
	recs, p := parseDrops(text.String())
	if len(p) != 0 {
		t.Fatal(p)
	}
	var hints []netip.Addr
	for i := 1; i <= 13; i++ {
		hints = append(hints, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
	}
	got := judgeNoEgress(recs, roles, nil, hints, nil, 0, 100)
	all := strings.Join(got, "\n")
	if len(got) != egressShown+3 {
		t.Fatalf("%d findings, want %d lines of the flood, its count and the two others:\n%s", len(got), egressShown, all)
	}
	for _, want := range []string{"the node1, udp/53: 500 packets", "the panel sent a packet outside", "tcp/80"} {
		if !strings.Contains(all, want) {
			t.Errorf("the findings lack %q:\n%s", want, all)
		}
	}
}

// The backup timers run from the install on and the upgrade step types `ctrlz backup init` on a panel that has no off-site
// machine. So backup_no_recipient is true only until that step, and what is open when the soak ends is backup_no_offsite alone.
// Mutations caught: leave it out (every complete run fails); allow backup_no_recipient again (a `backup init` whose recipients
// never reached the status row passes); allow the whole backup_ prefix (a stale status, a late WAL or base passes).
func TestOfTheBackupAlertsOfALabOnlyTheMissingOffsiteIsExpected(t *testing.T) {
	if p := judgeAlerts([][]string{{"backup_no_offsite", "1"}}); len(p) != 0 {
		t.Errorf("the backups of a lab stay on the panel, and the judge says %v", p)
	}
	for _, k := range []string{"backup_no_recipient", "backup_status_stale", "backup_wal_late", "backup_base_late", "backup_verify_failed", "upgrade_failed"} {
		if p := judgeAlerts([][]string{{k, "1"}}); len(p) != 1 {
			t.Errorf("%s: %d findings, want 1: %v", k, len(p), p)
		}
	}
}

// The lab registry has no New Domains, so one filter is unavailable on every lab panel that released a version.
// Mutations caught: leave the kind out (every complete run fails); allow any count of it.
func TestOfTheUnavailableFiltersOfALabOnlyOneIsExpected(t *testing.T) {
	if p := judgeAlerts([][]string{{"catalog_filter_unavailable", "1"}}); len(p) != 0 {
		t.Errorf("New Domains is unavailable in a lab, and the judge says %v", p)
	}
	for _, r := range [][]string{{"catalog_filter_unavailable", "2"}, {"catalog_change_held", "1"}, {"catalog_build_failed", "1"}} {
		if p := judgeAlerts([][]string{r}); len(p) != 1 {
			t.Errorf("%v: %d findings, want 1: %v", r, len(p), p)
		}
	}
}

// The lab's first set of the domain replaces the placeholder's zone CA, once. An NTS alert is not expected: the install
// restarts chrony on the hub's leaf. Mutations caught: leave the kind out; allow any count of it; allow nts_leaf_written.
func TestOfTheZoneCAAlertsOfALabOnlyTheFirstDomainIsExpected(t *testing.T) {
	if p := judgeAlerts([][]string{{"zone_ca_reissued", "1"}}); len(p) != 0 {
		t.Errorf("the lab set its domain once, and the judge says %v", p)
	}
	for _, r := range [][]string{{"zone_ca_reissued", "2"}, {"nts_leaf_written", "1"}} {
		if p := judgeAlerts([][]string{r}); len(p) != 1 {
			t.Errorf("%v: %d findings, want 1: %v", r, len(p), p)
		}
	}
}
