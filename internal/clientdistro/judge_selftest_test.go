package clientdistro

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each verdict of the distribution test must fail on the break it exists for, or a green job proves nothing. Every row
// below is a good input that passes and a broken one that is refused with a reason that names the break.

func TestJudgesPassGoodRunsAndRefuseEachBreak(t *testing.T) {
	good := func(mode string) labCounts {
		var c labCounts
		if mode == "doh" {
			c.DoH = [2]int64{5, 0}
		} else {
			c.DoT = [2]int64{5, 0}
		}
		return c
	}
	for _, mode := range []string{"dot", "doh"} {
		if p := judgePrimaryFirst(mode, good(mode)); len(p) != 0 {
			t.Errorf("%s: a healthy run was refused: %v", mode, p)
		}
	}
	for _, tc := range []struct {
		name string
		mode string
		mod  func(*labCounts)
		want string
	}{
		{"the fallback took a query", "dot", func(c *labCounts) { c.DoT[1] = 1 }, "main address is not first"},
		{"the fallback took a DoH query", "doh", func(c *labCounts) { c.DoH[1] = 2 }, "main address is not first"},
		{"nothing reached the primary", "dot", func(c *labCounts) { c.DoT[0] = 0 }, "never used the main address"},
		{"the other transport was used", "dot", func(c *labCounts) { c.DoH[0] = 1 }, "other mode"},
		{"a wrong DoH path", "doh", func(c *labCounts) { c.BadPath[0] = 1 }, "not the one of the setup code"},
	} {
		c := good(tc.mode)
		tc.mod(&c)
		if p := strings.Join(judgePrimaryFirst(tc.mode, c), "|"); !strings.Contains(p, tc.want) {
			t.Errorf("%s: judgePrimaryFirst said %q, want a problem with %q", tc.name, p, tc.want)
		}
	}

	// The start-up probe of dnscrypt-proxy may ask the fallback once while the install runs; the six queries after it may not.
	probe := good("doh")
	probe.DoH[fallbackNode] = 1
	if p := judgeInstallCheck("doh", probe); len(p) != 0 {
		t.Errorf("a start-up probe of the fallback was refused in the check of the install: %v", p)
	}
	if p := judgePrimaryFirst("doh", probe); len(p) == 0 {
		t.Error("a query on the fallback was let through in the six queries")
	}
	dotProbe := good("dot")
	dotProbe.DoT[fallbackNode] = 1
	if p := judgeInstallCheck("dot", dotProbe); len(p) == 0 {
		t.Error("the DoT check of the install let a query on the fallback through")
	}
	silent := good("doh")
	silent.DoH[primaryNode] = 0
	silent.Plain[fallbackNode] = 1
	if p := strings.Join(judgeInstallCheck("doh", silent), "|"); !strings.Contains(p, "never used the main address") || !strings.Contains(p, "plain") {
		t.Errorf("the check of the install missed a silent primary and a plain query: %q", p)
	}

	if p := judgeNoPlain(labCounts{}); len(p) != 0 {
		t.Errorf("silent plain servers were refused: %v", p)
	}
	for _, i := range []int{primaryNode, fallbackNode} {
		var c labCounts
		c.Plain[i] = 1
		if p := judgeNoPlain(c); len(p) != 1 {
			t.Errorf("one plain query on node %d was not found: %v", i, p)
		}
	}
	if p := judgeNoEncryptedQuery(labCounts{Hellos: [2]int64{3, 3}}); len(p) != 0 {
		t.Errorf("handshakes alone were taken for queries: %v", p)
	}
	for _, mod := range []func(*labCounts){
		func(c *labCounts) { c.DoT[0] = 1 }, func(c *labCounts) { c.DoT[1] = 1 },
		func(c *labCounts) { c.DoH[0] = 1 }, func(c *labCounts) { c.DoH[1] = 1 },
	} {
		var c labCounts
		mod(&c)
		if p := judgeNoEncryptedQuery(c); len(p) != 1 {
			t.Errorf("a query after a handshake that had to fail was not found: %+v", c)
		}
	}
}

func TestSnapshotJudgeFindsALeftoverAndALostFile(t *testing.T) {
	before := "dir /etc/systemd\nresolv link ../run/systemd/resolve/stub-resolv.conf\nunit /etc/systemd/system/a.service f 644 \n"
	if p := judgeSnapshots(before, before); len(p) != 0 {
		t.Errorf("equal snapshots: %v", p)
	}
	p := strings.Join(judgeSnapshots(before, before+"tree /etc/ctrlz d 700 root:root \n"), "|")
	if !strings.Contains(p, "left behind: tree /etc/ctrlz") {
		t.Errorf("a leftover directory was not found: %q", p)
	}
	p = strings.Join(judgeSnapshots(before, strings.Replace(before, "resolv link ../run/systemd/resolve/stub-resolv.conf", "resolv file abc", 1)), "|")
	if !strings.Contains(p, "lost: resolv link") || !strings.Contains(p, "left behind: resolv file") {
		t.Errorf("a changed resolv.conf was not found: %q", p)
	}
	// Equal sets of lines with a different count is still a difference.
	if p := judgeSnapshots("a\nb", "a\nb\nb"); len(p) == 0 {
		t.Error("a repeated line was taken for no change")
	}
}

func TestSecretJudgeNamesEachPlaceThatHoldsTheToken(t *testing.T) {
	token := randomHex(t, 16)
	if p := judgeSecret(token, map[string]string{"the journal": "all quiet", "the process list": "dnscrypt-proxy -config /run/credentials/x"}); len(p) != 0 {
		t.Errorf("a clean machine was refused: %v", p)
	}
	p := judgeSecret(token, map[string]string{
		"the journal":      `Post "https://h/` + token + `": dial tcp: refused`,
		"the process list": "x " + token,
		"the status":       "fine",
	})
	if len(p) != 2 || !strings.Contains(p[0], "journal") || !strings.Contains(p[1], "process list") {
		t.Errorf("the places that hold the token: %v", p)
	}
}

func TestListenerJudgeAllowsTheStubAndTheLoopbackClientOnly(t *testing.T) {
	ok := "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\ntcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nudp UNCONN 0 0 127.0.0.54:53 0.0.0.0:*\ntcp LISTEN 0 4096 127.0.0.54:53 0.0.0.0:*\nudp UNCONN 0 0 127.0.53.53:53 0.0.0.0:*\ntcp LISTEN 0 4096 127.0.53.53:53 0.0.0.0:*\nudp UNCONN 0 0 127.0.53.54:53 0.0.0.0:*\ntcp LISTEN 0 4096 127.0.53.54:53 0.0.0.0:*\n"
	if p := judgeListeners(ok); len(p) != 0 {
		t.Errorf("a good set of listeners was refused: %v", p)
	}
	if p := judgeListeners(ok + "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n"); len(p) != 1 {
		t.Errorf("a listener on every address was not found: %v", p)
	}
	if p := judgeListeners(ok + "tcp LISTEN 0 1 [::]:53 [::]:*\n"); len(p) != 1 {
		t.Errorf("a listener on every IPv6 address was not found: %v", p)
	}
	if p := judgeListeners(ok + "udp UNCONN 0 0 127.0.0.55:53 0.0.0.0:*\n"); len(p) != 1 {
		t.Errorf("a listener on another loopback address was not found: %v", p)
	}
	if p := judgeListeners("udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n"); len(p) != 2 {
		t.Errorf("two missing DoH clients were not found: %v", p)
	}
	if p := judgeListeners("udp UNCONN 0 0 127.0.53.53:53 0.0.0.0:*\n"); len(p) != 1 || !strings.Contains(p[0], "127.0.53.54") {
		t.Errorf("a missing fallback client was not found: %v", p)
	}
}

func TestDoHSupportedFollowsTheScriptsRule(t *testing.T) {
	for v, want := range map[string]bool{
		"2.0.45": false, "2.0.9": false, "1.9.4": false,
		"2.1.0": true, "2.1.5": true, "2.2.1": true, "3.0.0": true,
		"": true, "dev": true, "x.y": true, "2.1.5 (go)": true,
	} {
		if got := dohSupported(v); got != want {
			t.Errorf("dohSupported(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestAnswerNodeNamesTheNodeThatAnswered(t *testing.T) {
	addr := [2]string{"192.0.2.10", "192.0.2.11"}
	for out, want := range map[string]int{
		"x.verify.dns.ctrlz-lab.org: 192.0.2.10                    -- link: eth0": primaryNode,
		"x.verify.dns.ctrlz-lab.org: 192.0.2.11                    -- link: eth0": fallbackNode,
		"x.verify.dns.ctrlz-lab.org: 203.0.113.9":                                 -1,
		"": -1,
		// 192.0.2.101 is not the primary, whatever it starts with.
		"x: 192.0.2.101": -1,
	} {
		if got := answerNode(out, addr); got != want {
			t.Errorf("answerNode(%q) = %d, want %d", out, got, want)
		}
	}
}

func TestCodeShapeJudgeRefusesWhatTheScriptRefuses(t *testing.T) {
	cfg := labConfig{Host: "h.dns.ctrlz-lab.org"}
	good := `{"v":1,"host":"h.dns.ctrlz-lab.org","primary":"192.0.2.10","fallback":"192.0.2.11","ca_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}`
	if err := checkCodeShape(good, false, cfg); err != nil {
		t.Errorf("a good code: %v", err)
	}
	for name, doc := range map[string]string{
		"a new line":       strings.Replace(good, `"v":1,`, "\"v\":1,\n", 1),
		"an unknown key":   strings.Replace(good, `"v":1`, `"v":1,"x":"y"`, 1),
		"a missing key":    strings.Replace(good, `"fallback":"192.0.2.11",`, "", 1),
		"a bare backslash": strings.Replace(good, `MIIB`, `MI\IB`, 1),
		"an odd character": strings.Replace(good, `"v":1`, `"v":1,"host":"a'b"`, 1),
		"another host":     strings.Replace(good, "h.dns", "g.dns", 1),
	} {
		if checkCodeShape(doc, false, cfg) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if checkCodeShape(good, true, cfg) == nil {
		t.Error("a DoH code with no doh_path was accepted")
	}
}

// The table of the distributions is the spec's list, and each row is usable by the scripts.
func TestDistributionTableHoldsTheSpecsSixDistributions(t *testing.T) {
	want := []string{"ubuntu-22.04", "ubuntu-24.04", "debian-12", "debian-13", "fedora-44", "fedora-45"}
	var got []string
	seen := map[string]bool{}
	for _, d := range loadDistros(t) {
		got = append(got, d.ID)
		if seen[d.ID] {
			t.Errorf("%s twice", d.ID)
		}
		seen[d.ID] = true
		if d.ID != d.Image+"-"+d.Tag {
			t.Errorf("%s: the id is not image-tag (%s-%s)", d.ID, d.Image, d.Tag)
		}
		switch d.Family {
		case "debian", "fedora":
		default:
			t.Errorf("%s: family %q has no package commands in boot.sh", d.ID, d.Family)
		}
		if !strings.HasPrefix(d.Init, "/") || !strings.HasPrefix(d.Bundle, "/") {
			t.Errorf("%s: init and bundle are absolute paths", d.ID)
		}
		if d.Resolv != "stub" && d.Resolv != "file" {
			t.Errorf("%s: resolv %q", d.ID, d.Resolv)
		}
		// boot.sh leaves the package out by itself only where apt says the release has none, so only a Debian row may claim that.
		if d.NoDnscrypt != "" && d.Family != "debian" {
			t.Errorf("%s: no_dnscrypt is supported for the debian family only", d.ID)
		}
		// A real distribution's bundle is the one its CA tool writes, so a row cannot name another family's.
		if (d.Family == "fedora") != strings.HasPrefix(d.Bundle, "/etc/pki/") {
			t.Errorf("%s: bundle %s is not of its family", d.ID, d.Bundle)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("the distributions are %v, the spec (13.8) names %v", got, want)
	}
}

func TestImageCheckPairsADigestWithItsOwnDistributionOnly(t *testing.T) {
	d := distroByID(t, "debian-12")
	digest := "@sha256:" + strings.Repeat("a", 64)
	if err := checkImage(d, "debian:12"+digest); err != nil {
		t.Errorf("the right image was refused: %v", err)
	}
	for _, ref := range []string{"", "debian:12", "debian:latest", "debian:12@sha256:abc", "debian:13" + digest, "ubuntu:12" + digest, "DEBIAN:12" + digest} {
		if checkImage(d, ref) == nil {
			t.Errorf("%q was accepted", ref)
		}
	}
}

// What the verdicts read from the script's output is in the script. A reworded message turns this red here, and not as a
// red job on six distributions.
func TestTheHarnessReadsWordsTheScriptPrints(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "client", "ctrlz-linux.sh"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, w := range []string{
		"dnscrypt-proxy is not installed", "the last step that failed: ", "is too old", "the check failed", "run again with --trust-ca", "done. This machine", "not installed", "dry run, nothing is written",
		"ctrlz-linux: removed", "mode=$MODE", "zz-ctrlz.conf", "ctrlz-doh.toml", "ctrlz-doh.service", "ctrlz-doh-fallback", "127.0.53.53", "127.0.53.54", "--link-stub", "DNSOverTLS=yes",
		"return 3", "Domains=~.", "an earlier install is removed first", "has its own DNS server", "is read after the drop-in of Ctrl Z", "return 4", "DNSStubListener=yes",
	} {
		if !strings.Contains(src, w) {
			t.Errorf("scripts/client/ctrlz-linux.sh no longer holds %q, which scenario_test.go reads", w)
		}
	}
}

func TestJudgeResolvedRestoredSeesEveryServerTheScriptWrites(t *testing.T) {
	addr := [2]string{defaultPrimary, defaultFallback}
	if p := judgeResolvedRestored("Global\n  DNS Servers: 172.31.99.1\nLink 2 (eth0)\n", addr); len(p) != 0 {
		t.Errorf("the machine of before was refused: %v", p)
	}
	for _, left := range []string{defaultPrimary + "#" + labHost, defaultFallback, "127.0.53.53", "127.0.53.54"} {
		if len(judgeResolvedRestored("Global\n  DNS Servers: "+left+"\n", addr)) == 0 {
			t.Errorf("%s left in resolved was not seen", left)
		}
	}
}

func TestHostSetupAndTheTestAgreeOnTheLabAddresses(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "client", "distro", "host-setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{defaultPrimary, defaultFallback} {
		if !strings.Contains(string(b), ":-"+a+"}") {
			t.Errorf("host-setup.sh does not default to %s, the address the test starts its nodes on", a)
		}
	}
}

func TestJudgeUnprivilegedRefusesARootClient(t *testing.T) {
	status := func(uid, gid, eff, prm, amb, bnd string) string {
		return "Uid:\t" + uid + "\nGid:\t" + gid + "\nCapPrm:\t" + prm + "\nCapEff:\t" + eff + "\nCapBnd:\t" + bnd + "\nCapAmb:\t" + amb + "\n"
	}
	const bind = "0000000000000400"
	dyn := "61234\t61234\t61234\t61234"
	if p := judgeUnprivileged(status(dyn, dyn, bind, bind, bind, bind)); len(p) != 0 {
		t.Errorf("the dynamic user with the one capability was refused: %v", p)
	}
	for name, tc := range map[string]struct{ in, want string }{
		"root, as the fourth run had it":  {status("0\t0\t0\t0", "0\t0\t0\t0", bind, bind, bind, bind), "runs as root"},
		"a root saved id":                 {status("61234\t61234\t0\t61234", dyn, bind, bind, bind, bind), "uid"},
		"a root group":                    {status(dyn, "0\t0\t0\t0", bind, bind, bind, bind), "gid"},
		"every capability":                {status(dyn, dyn, "000001ffffffffff", bind, bind, bind), "CapEff"},
		"a bounding set that is not ours": {status(dyn, dyn, bind, bind, bind, "000001ffffffffff"), "CapBnd"},
		"no capability, port 53 fails":    {status(dyn, dyn, "0000000000000000", bind, bind, bind), "CapEff"},
		"an empty status":                 {"", "no Uid line"},
	} {
		if p := strings.Join(judgeUnprivileged(tc.in), "|"); !strings.Contains(p, tc.want) {
			t.Errorf("%s: %q, want a problem with %q", name, p, tc.want)
		}
	}
}

// The rows that skip DoH are the ones the table names with a reason, and DoH runs on the three distributions that can: if one of
// those moved into a skip the DoH cells would turn into a green refusal there, which is the silent weakening this test stops.
func TestDoHIsExercisedWhereTheTableSaysItCan(t *testing.T) {
	skipped, exercised := skippedDoH(loadDistros(t))
	for id, why := range skipped {
		if len(why) < 20 {
			t.Errorf("%s: the reason for skipping DoH is %q, which says nothing", id, why)
		}
		t.Logf("DoH is skipped on %s: %s", id, why)
	}
	want := []string{"debian-13", "fedora-44", "fedora-45"}
	if strings.Join(exercised, ",") != strings.Join(want, ",") {
		t.Errorf("DoH is exercised on %v, want %v: a row moved to or from a skip, which is a change of what the job proves (record it in the spec, 13.8)", exercised, want)
	}
	for _, id := range []string{"ubuntu-22.04", "ubuntu-24.04", "debian-12"} {
		if skipped[id] == "" {
			t.Errorf("%s has no reason to skip DoH in distros.json", id)
		}
	}
}
