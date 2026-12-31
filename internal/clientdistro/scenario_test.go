package clientdistro

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLinuxScriptOnADistribution is spec p7-admin-ops 13.8 (T-367): the real scripts/client/ctrlz-linux.sh on a real
// distribution, in a container with systemd as process 1, against the lab of lab_test.go. One job runs it per
// distribution (CTRLZ_DISTRO_ID), after scripts/client/distro/host-setup.sh as root and with the image of the row pulled by
// digest (CTRLZ_DISTRO_IMAGE).
//
// What each scenario guards, in the words of the spec:
//
//	main address first         the primary node takes every query while it is healthy; the fallback none
//	no query on the plain one  not one query reaches a plain server, in a good run, a failover, a stop or a refusal
//	resolution ends            with both encrypted services stopped (the plain port still answering) every query fails
//	files of before            after uninstall, and after a failed install undoes itself, the footprint is the one of
//	                           before the script ran, /etc/resolv.conf and /etc/ctrlz-ca included; --trust-ca never changes the
//	                           trust store of the system
//	wrong certificate          a certificate of an unknown authority, one for another name, and a good one whose CA the
//	                           machine was not told to trust, are each refused before any query is sent
//	a link with its own DNS    a link given a DNS server (the plain port of a node) and the domain "~." or a search domain
//	                           would be asked beside the script's servers: the install is refused with no query sent, and
//	                           `status` reports such a link when it turns up later
//	a drop-in of its own DNS   a drop-in of systemd-resolved with a DNS server (the plain port of a node) that is read before
//	                           the script's is cleared by it; one read after it would add its server to the list: the install
//	                           is refused naming the file, and `status` reports one that turns up later
//
// The skip below is the by-design one of a shard that has no Docker: shardrun lists this test, with CTRLZ_DISTRO_TEST=1
// turning the rule off in the job that must not skip it.
func TestLinuxScriptOnADistribution(t *testing.T) {
	if os.Getenv("CTRLZ_DISTRO_TEST") != "1" {
		t.Skip("CTRLZ_DISTRO_TEST is not 1: this test boots a systemd container of a distribution, so only the job distro runs it")
	}
	// The boot and the install each wait up to 15 minutes and ten scenarios follow, so go test's default of 10 minutes
	// would end the run with a bare panic that names no scenario. Say what the job must set instead.
	if dl, ok := t.Deadline(); ok && time.Until(dl) < minDistroBudget {
		t.Fatalf("this test needs go test -timeout %s or more (the job distro sets it), and the deadline is in %s", minDistroBudget*3/2, time.Until(dl).Round(time.Second))
	}
	d := distroByID(t, os.Getenv("CTRLZ_DISTRO_ID"))
	image := imageFor(t, d)
	primary, fallback := getenvDefault("CTRLZ_DISTRO_PRIMARY", defaultPrimary), getenvDefault("CTRLZ_DISTRO_FALLBACK", defaultFallback)
	l := startLab(t, labConfig{
		Zone: labZone, Host: labHost, Addr: [2]string{primary, fallback}, Listen: [2]string{primary, fallback},
		DoTPort: 853, DoHPort: 443, PlainPort: 53, Token: randomHex(t, 16),
	})

	m := startMachine(t, d, image)
	m.prepare(d)
	m.reach(l.cfg.Addr)
	m.put(filepath.Join(repoRoot(t), "scripts", "client", "ctrlz-linux.sh"), "/root/ctrlz-linux.sh", "644")
	m.putData("/root/code-dot.txt", "600", []byte(l.setupCode(false)+"\n"))
	m.putData("/root/code-doh.txt", "600", []byte(l.setupCode(true)+"\n"))

	e := &env{t: t, d: d, m: m, lab: l}
	e.before = e.snapshot()
	e.bundle = e.bundleSum()
	// Which TLS library systemd-resolved is built with decides how it is told of a private CA (GnuTLS reads no variable).
	t.Logf("%s: the TLS libraries of systemd-resolved: %q", d.ID, strings.TrimSpace(m.run(time.Minute, resolvedTLSLibraries).out))
	e.version = strings.TrimSpace(m.run(time.Minute, "dnscrypt-proxy -version 2>/dev/null | head -n 1").out)
	t.Logf("%s: dnscrypt-proxy %q, systemd %s", d.ID, e.version, strings.TrimSpace(m.run(time.Minute, "systemctl --version | head -n 1").out))
	// The row says whether the release has a dnscrypt-proxy package; the machine must agree, so a package that went missing
	// (or appeared) is a finding and not a silent skip.
	if have := m.run(time.Minute, "command -v dnscrypt-proxy").rc == 0; have == (d.NoDnscrypt != "") {
		t.Fatalf("%s: dnscrypt-proxy installed is %v, but distros.json says no_dnscrypt = %q; fix the row or the boot", d.ID, have, d.NoDnscrypt)
	}
	// The same for the 2.1 floor, in both directions: a Fedora or Debian 13 package that reads as older (or an Ubuntu one that
	// reads as newer) is a finding, not a DoH cell that turns into a green refusal.
	if d.NoDnscrypt == "" && (d.DohFloorSkip != "") != !dohSupported(e.version) {
		t.Fatalf("%s: dnscrypt-proxy reports %q, which is supported for DoH: %v, but distros.json says doh_floor_skip = %q; fix the row or the package", d.ID, e.version, dohSupported(e.version), d.DohFloorSkip)
	}
	if why, _ := e.dohRefusal(); why != "" {
		t.Logf("%s: DoH is NOT exercised on this distribution: %s; doh-lifecycle holds the refusal and the other two DoH scenarios skip", d.ID, why)
	} else {
		t.Logf("%s: DoH is exercised (lifecycle, failover, wrong certificate)", d.ID)
	}

	for _, sc := range []struct {
		name string
		run  func(*env)
	}{
		{"dot-lifecycle", func(e *env) { e.lifecycle(false) }},
		{"dot-failover-and-stop", func(e *env) { e.failover(false) }},
		{"dot-wrong-certificate", func(e *env) { e.wrongCertificates(false) }},
		{"dot-link-dns", func(e *env) { e.linkDNS(false) }},
		{"dot-dropin-dns", func(e *env) { e.dropinDNS(false) }},
		{"doh-lifecycle", func(e *env) { e.lifecycle(true) }},
		{"doh-failover-and-stop", func(e *env) { e.failover(true) }},
		{"doh-wrong-certificate", func(e *env) { e.wrongCertificates(true) }},
		{"doh-link-dns", func(e *env) { e.linkDNS(true) }},
		{"doh-dropin-dns", func(e *env) { e.dropinDNS(true) }},
	} {
		t.Run(sc.name, func(t *testing.T) {
			se := *e
			se.t = t
			se.m = &machine{t: t, name: m.name}
			se.clean()
			t.Cleanup(se.tidy)
			sc.run(&se)
		})
	}
}

// minDistroBudget is the least time left on the test's deadline at its start that the run is given a fair chance in.
const minDistroBudget = 40 * time.Minute

// The lab addresses are the ones host-setup.sh puts on the loopback device (TestHostSetupAndTheTestAgreeOnTheLabAddresses).
const (
	defaultPrimary  = "192.0.2.10"
	defaultFallback = "192.0.2.11"
	labZone         = "dns.ctrlz-lab.org"
	labHost         = "abcdefghijklmnopqrstuvwxyz." + labZone
)

func getenvDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// env is a distribution under test.
type env struct {
	t       *testing.T
	d       distro
	m       *machine
	lab     *lab
	before  string // the footprint of the script before anything ran
	version string // dnscrypt-proxy -version
	bundle  string // the hash of the distribution's file of roots before anything ran
}

const resolvedTLSLibraries = "ldd /usr/lib/systemd/systemd-resolved /lib/systemd/systemd-resolved 2>/dev/null | grep -oE 'lib(ssl|gnutls)[^ ]*' | sort -u"

func (e *env) bundleSum() string {
	e.t.Helper()
	r := e.m.run(time.Minute, "sha256sum < "+e.d.Bundle)
	if r.rc != 0 {
		e.t.Fatalf("hashing %s: exit %d\n%s", e.d.Bundle, r.rc, clip(r.out))
	}
	return r.out
}

// strangerNameRefused holds the system's trust to T367-S1-2: a certificate the zone's CA signs for www.example.com, by its
// common name, is refused by a program that reads the system's store. The same certificate passes with the CA named, so
// the refusal is that of the store and not of the certificate.
func (e *env) strangerNameRefused() {
	e.t.Helper()
	e.m.putData("/root/stranger.pem", "600", e.lab.certs.strangerLeaf(e.t))
	const verify = "openssl verify -purpose sslserver -verify_hostname www.example.com "
	if r := e.m.run(time.Minute, verify+"-CAfile /etc/ctrlz-ca/ctrlz-zone-ca.pem /root/stranger.pem 2>&1"); r.rc != 0 {
		e.t.Errorf("the control fails, so the check below proves nothing: exit %d\n%s", r.rc, clip(r.out))
	}
	if r := e.m.run(time.Minute, verify+"/root/stranger.pem 2>&1"); r.rc == 0 {
		e.t.Errorf("the system's trust accepts a certificate of the zone's CA for www.example.com:\n%s", clip(r.out))
	}
}

// dohRefusal says why the script must refuse --doh on this machine, and the words its refusal carries; why is empty where it
// must not refuse. A release with no dnscrypt-proxy package, and one whose package is older than 2.1, cannot run the mode: the
// lifecycle then holds the refusal (nothing written, nothing sent) and the other DoH scenarios skip with the reason.
func (e *env) dohRefusal() (why, words string) {
	if e.d.NoDnscrypt != "" {
		return "this release has no dnscrypt-proxy package (" + e.d.NoDnscrypt + ")", "is not installed"
	}
	if e.d.DohFloorSkip != "" {
		return fmt.Sprintf("dnscrypt-proxy %q is older than 2.1 (%s)", e.version, e.d.DohFloorSkip), "too old"
	}
	return "", ""
}

func modeName(doh bool) string {
	if doh {
		return "doh"
	}
	return "dot"
}

// snapshotScript lists what the script can touch: the directories it creates and fills (with every file's hash and mode),
// the unit and link files of systemd (files and links only, because systemd makes its own .wants directories), the
// resolver link, and the CA anchor directories of the four distribution families.
const snapshotScript = `
{
for d in /etc/systemd/resolved.conf.d /etc/systemd/system/systemd-resolved.service.d /etc/NetworkManager/conf.d /etc/ctrlz /etc/ctrlz-ca /var/lib/ctrlz-linux /usr/local/share/ca-certificates /etc/pki/ca-trust/source/anchors /etc/ca-certificates/trust-source/anchors /etc/pki/trust/anchors; do
  if [ -e "$d" ]; then find "$d" -printf 'tree %p %y %m %u:%g %l\n'; find "$d" -type f -exec sha256sum {} + ; else echo "absent $d"; fi
done
find /etc/systemd -maxdepth 1 -type d -printf 'dir %p\n'
find /etc/systemd/system \( -type f -o -type l \) -printf 'unit %p %y %m %l\n'
if [ -L /etc/resolv.conf ]; then echo "resolv link $(readlink /etc/resolv.conf)"; else echo "resolv file $(sha256sum < /etc/resolv.conf)"; fi
find /etc/ssl/certs /etc/pki/ca-trust/source -name 'ctrlz*' -printf 'cafile %p\n' 2>/dev/null
} | sort
`

func (e *env) snapshot() string {
	e.t.Helper()
	r := e.m.run(2*time.Minute, snapshotScript)
	if r.rc != 0 {
		e.t.Fatalf("the snapshot of the machine failed (%d): %s", r.rc, clip(r.out))
	}
	return r.out
}

// problems reports what a judge found, with what the lab saw.
func (e *env) problems(what string, ps []string) {
	e.t.Helper()
	if len(ps) > 0 {
		e.t.Errorf("%s:\n  %s\nthe lab saw:\n%s", what, strings.Join(ps, "\n  "), e.lab.events())
	}
}

// want fails the test (and stops it: later steps depend on this one) when a command did not end as expected.
func (e *env) want(r result, rc int, what string) {
	e.t.Helper()
	if r.rc != rc {
		e.t.Fatalf("%s: exit status %d, want %d\n%s\nthe lab saw:\n%s", what, r.rc, rc, clip(r.out), e.lab.events())
	}
}

func (e *env) script(args string) result {
	return e.m.run(10*time.Minute, "sh /root/ctrlz-linux.sh "+args)
}

// install runs `install` with the setup code on standard input, the way the guide tells a user to.
func (e *env) install(doh bool, flags ...string) result {
	args := []string{"install"}
	if doh {
		args = append(args, "--doh")
	}
	if e.d.Resolv == "file" {
		// Debian does not ship the resolved stub as /etc/resolv.conf, so the script must be told to link it.
		args = append(args, "--link-stub")
	}
	args = append(args, flags...)
	return e.m.run(15*time.Minute, "sh /root/ctrlz-linux.sh "+strings.Join(args, " ")+" < /root/code-"+modeName(doh)+".txt")
}

// query asks the machine's resolver for a name nobody asked before, so no cache answers it.
func (e *env) query() result {
	name := randomHex(e.t, 8) + ".verify." + e.lab.cfg.Zone
	return e.m.run(3*time.Minute, "timeout 90 resolvectl query --legend=no "+name)
}

// queryOK asks until one answer comes, for a client that needs a moment to see that a node is gone.
func (e *env) queryOK(tries int) (result, bool) {
	var r result
	for i := 0; i < tries; i++ {
		if r = e.query(); r.rc == 0 {
			return r, true
		}
		time.Sleep(2 * time.Second)
	}
	return r, false
}

// caTrusted says whether the lab's CA is in the distribution's bundle of roots: one line of its PEM body is looked for.
func (e *env) caTrusted() bool {
	lines := strings.Split(strings.TrimSpace(e.lab.certs.caPEM), "\n")
	if len(lines) < 5 {
		e.t.Fatal("the lab CA PEM is too short")
	}
	r := e.m.run(time.Minute, "grep -cF '"+lines[3]+"' "+e.d.Bundle)
	if r.rc > 1 {
		e.t.Fatalf("looking for the lab CA in %s: exit %d\n%s", e.d.Bundle, r.rc, clip(r.out))
	}
	return r.rc == 0
}

// fileMode is "mode:owner" of a path, or "absent".
func (e *env) fileMode(path string) string {
	r := e.m.run(time.Minute, "stat -c '%a:%U' "+path+" 2>/dev/null || echo absent")
	return strings.TrimSpace(r.out)
}

// clean returns the machine and the lab to the state before any scenario: nothing installed, every service up, the good
// certificate, the counters at zero. A machine that does not come back to its first snapshot stops the run, because every
// verdict after it would be about a dirty machine.
func (e *env) clean() {
	e.t.Helper()
	_ = e.script("uninstall")
	e.lab.setMode(certGood)
	e.lab.startSecure(e.t)
	e.lab.reset()
	if now := e.snapshot(); now != e.before {
		e.t.Fatalf("the machine is not back to its first state:\n  %s", strings.Join(judgeSnapshots(e.before, now), "\n  "))
	}
}

// tidy is clean without the verdict: it runs when a scenario has ended, whatever way, and leaves the machine for the next
// one, which judges it.
func (e *env) tidy() {
	_ = e.script("uninstall")
	e.lab.setMode(certGood)
	e.lab.startSecure(e.t)
	e.lab.reset()
}

// leaks are the texts of a machine that must not hold the DoH path token.
func (e *env) leaks(named map[string]string) map[string]string {
	for k, script := range map[string]string{
		"the process list":             "ps -eo args",
		"the unit as systemd shows it": "systemctl show ctrlz-doh.service ctrlz-doh-fallback.service -p ExecStart -p ExecStartPre -p Environment 2>&1",
		"the journal":                  "journalctl --no-pager -o cat 2>&1",
	} {
		named[k] = e.m.run(3*time.Minute, script).out
	}
	return named
}

// afterUninstall judges the machine once the script has been removed.
func (e *env) afterUninstall(r result, doh bool) {
	e.t.Helper()
	e.want(r, 0, "uninstall")
	if !strings.Contains(r.out, "removed") {
		e.t.Errorf("uninstall did not say it removed anything:\n%s", clip(r.out))
	}
	e.problems("files after uninstall", judgeSnapshots(e.before, e.snapshot()))
	if e.caTrusted() {
		e.t.Error("the lab CA is in the system's trust store after uninstall")
	}
	e.resolvedRestored("after uninstall")
	if doh {
		for _, u := range []string{"ctrlz-doh.service", "ctrlz-doh-fallback.service"} {
			if a := strings.TrimSpace(e.m.run(time.Minute, "systemctl is-active "+u).out); a == "active" {
				e.t.Errorf("the DoH client %s is still running after uninstall", u)
			}
		}
	}
	if s := e.script("status"); s.rc != 3 || !strings.Contains(s.out, "not installed") {
		e.t.Errorf("status after uninstall: exit %d, %q (want 3 and not installed)", s.rc, clip(s.out))
	}
	e.problems("plain DNS after uninstall", judgeNoPlain(e.lab.counts()))
}

// resolvedRestored fails when resolved still has a server the script wrote. The DoH drop-in names only the two loopback
// clients, never a node, and a machine left with them after their units are gone has no DNS at all.
func (e *env) resolvedRestored(when string) {
	e.t.Helper()
	r := e.m.run(time.Minute, "resolvectl status")
	if r.rc != 0 {
		e.t.Errorf("resolvectl status %s: exit %d\n%s", when, r.rc, clip(r.out))
		return
	}
	for _, p := range judgeResolvedRestored(r.out, e.lab.cfg.Addr) {
		e.t.Errorf("%s %s:\n%s", p, when, clip(r.out))
	}
}

// lifecycle: dry run, install, a second install over it, verify, queries, status, uninstall.
func (e *env) lifecycle(doh bool) {
	t := e.t
	mode := modeName(doh)
	places := map[string]string{}

	if why, words := e.dohRefusal(); doh && why != "" {
		// The distribution cannot run the mode: the refusal must come before a file is written.
		r := e.install(true, "--trust-ca")
		if r.rc == 0 || !strings.Contains(r.out, words) {
			t.Fatalf("%s, and the script must refuse --doh with %q; exit %d\n%s", why, words, r.rc, clip(r.out))
		}
		e.problems("files after a refused install", judgeSnapshots(e.before, e.snapshot()))
		e.problems("queries after a refused install", append(judgeNoPlain(e.lab.counts()), judgeNoEncryptedQuery(e.lab.counts())...))
		return
	}

	dry := e.install(doh, "--trust-ca", "--dry-run")
	e.want(dry, 0, "install --dry-run")
	if !strings.Contains(dry.out, "dry run") {
		t.Errorf("--dry-run did not say so:\n%s", clip(dry.out))
	}
	places["the output of --dry-run"] = dry.out
	e.problems("files after --dry-run", judgeSnapshots(e.before, e.snapshot()))
	c := e.lab.counts()
	e.problems("traffic of --dry-run", append(judgeNoPlain(c), judgeNoEncryptedQuery(c)...))

	inst := e.install(doh, "--trust-ca")
	e.wantInstall(inst, doh)
	if !strings.Contains(inst.out, "done.") {
		t.Errorf("install did not end with done:\n%s", clip(inst.out))
	}
	places["the output of install"] = inst.out
	// The script's own verification already asked: it must have asked the main address, and only it.
	c = e.lab.counts()
	e.problems("the queries of the install's own check", judgeInstallCheck(mode, c))
	if e.caTrusted() || e.bundleSum() != e.bundle {
		t.Error("--trust-ca changed the system's trust store: the CA is for the DNS client alone")
	}
	e.strangerNameRefused()
	// A second install over the first, on the real systemd: it removes the first (units, resolved, CA) and writes again,
	// and the uninstall at the end must still give back the machine of before the first.
	again := e.install(doh, "--trust-ca")
	e.wantInstall(again, doh)
	if !strings.Contains(again.out, "an earlier install is removed first") {
		t.Errorf("the second install did not say that it removed the first:\n%s", clip(again.out))
	}
	places["the output of the second install"] = again.out
	e.checkWritten(doh)

	e.lab.reset()
	for i := 0; i < 6; i++ {
		q := e.query()
		if q.rc != 0 {
			t.Fatalf("query %d failed (%d):\n%s\nthe lab saw:\n%s", i, q.rc, clip(q.out), e.lab.events())
		}
		if n := answerNode(q.out, e.lab.cfg.Addr); n != primaryNode {
			t.Errorf("query %d was answered by node %d (-1 is neither), want the primary:\n%s", i, n, clip(q.out))
		}
	}
	c = e.lab.counts()
	e.problems("six queries on a healthy pair", append(judgePrimaryFirst(mode, c), judgeNoPlain(c)...))

	st := e.script("status")
	e.want(st, 0, "status")
	if !strings.Contains(st.out, "installed") || !strings.Contains(st.out, "mode="+mode) {
		t.Errorf("status does not show an installed %s:\n%s", mode, clip(st.out))
	}
	places["the output of status"] = st.out
	e.rootsWrittenAtStart(doh)

	if doh {
		e.problems("the DoH path token", judgeSecret(e.lab.cfg.Token, e.leaks(places)))
	}
	un := e.script("uninstall")
	places["the output of uninstall"] = un.out
	e.afterUninstall(un, doh)
	if doh {
		e.problems("the DoH path token after uninstall", judgeSecret(e.lab.cfg.Token, e.leaks(places)))
	}
}

// rootsWrittenAtStart holds the client's unit to writing its file of roots again when it starts, on the real systemd: a
// line added by hand is gone after a restart, so a root the distribution removes is gone at the next start too.
func (e *env) rootsWrittenAtStart(doh bool) {
	e.t.Helper()
	unit := "systemd-resolved.service"
	if doh {
		unit = "ctrlz-doh.service"
	}
	const stale = "# stale"
	e.want(e.m.run(time.Minute, "echo '"+stale+"' >>/etc/ctrlz-ca/roots.pem"), 0, "writing into the client's file of roots")
	// A restart counts toward the start limit of the unit, and the scenario has restarted it already.
	e.want(e.m.run(2*time.Minute, "systemctl reset-failed "+unit+" >/dev/null 2>&1; systemctl restart "+unit), 0, "restarting "+unit)
	if r := e.m.run(time.Minute, "grep -cxF '"+stale+"' /etc/ctrlz-ca/roots.pem"); r.rc != 1 {
		// The unit ignores a failure of that step (its "-"), so what it did is read from the files and the journal.
		why := e.m.run(time.Minute, "ls -ln /etc/ctrlz-ca; grep -c 'BEGIN CERTIFICATE' /etc/ctrlz-ca/roots.pem; journalctl -u "+unit+" --no-pager -n 15 -o cat 2>&1 | sed -E 's#[0-9a-f]{32}#<token>#g'")
		e.t.Errorf("%s started without writing its file of roots again: exit %d, %q\n%s", unit, r.rc, clip(r.out), clip(why.out))
	}
}

// checkWritten judges the files of a good install: modes, the strict TLS line, the order of the two addresses, the DoH
// client's loopback address.
func (e *env) checkWritten(doh bool) {
	t := e.t
	// Active now is not active after a reboot: the units the script enables itself must be enabled. systemd-resolved is not
	// looked at here: prepare() enables it, so it would prove nothing about the script, which refuses one that is not enabled.
	var units []string
	if doh {
		units = []string{"ctrlz-doh.service", "ctrlz-doh-fallback.service"}
	}
	for _, u := range units {
		if s := strings.TrimSpace(e.m.run(time.Minute, "systemctl is-enabled "+u).out); s != "enabled" {
			t.Errorf("%s is %q, want enabled: it would not run after a reboot", u, s)
		}
	}
	for path, want := range map[string]string{"/etc/ctrlz-ca": "755:root", "/etc/ctrlz-ca/ctrlz-zone-ca.pem": "644:root", "/etc/ctrlz-ca/roots.pem": "644:root", "/etc/ctrlz-ca/refresh-roots.sh": "644:root"} {
		if got := e.fileMode(path); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
	// The zone's CA and the roots of the system, so a zone that gets a public certificate keeps working.
	if r := e.m.run(time.Minute, "grep -c 'BEGIN CERTIFICATE' /etc/ctrlz-ca/roots.pem"); r.rc != 0 || strings.TrimSpace(r.out) == "1" {
		t.Errorf("the client's file of roots holds no root of the system: exit %d, %q", r.rc, clip(r.out))
	}
	if !doh {
		// What the running resolver was started with, which is what the drop-in is for.
		r := e.m.run(time.Minute, "tr '\\0' '\\n' </proc/$(systemctl show -p MainPID --value systemd-resolved)/environ | grep '^SSL_CERT_FILE='")
		if strings.TrimSpace(r.out) != "SSL_CERT_FILE=/etc/ctrlz-ca/roots.pem" {
			t.Errorf("systemd-resolved runs with %q, want the client's file of roots", clip(r.out))
		}
	}
	if got := e.fileMode("/etc/systemd/resolved.conf.d/zz-ctrlz.conf"); got != "644:root" {
		t.Errorf("the resolved drop-in is %s, want 644:root", got)
	}
	body := e.m.run(time.Minute, "cat /etc/systemd/resolved.conf.d/zz-ctrlz.conf").out
	if strings.Contains(body, "opportunistic") {
		t.Errorf("the drop-in names opportunistic TLS:\n%s", body)
	}
	if !doh {
		want := "DNS=" + e.lab.cfg.Addr[primaryNode] + "#" + e.lab.cfg.Host + " " + e.lab.cfg.Addr[fallbackNode] + "#" + e.lab.cfg.Host
		for _, line := range []string{"DNSOverTLS=yes", "Domains=~.", "FallbackDNS=", "DNSStubListener=yes", want} {
			if !strings.Contains(body, line+"\n") {
				t.Errorf("the DoT drop-in lacks the line %q:\n%s", line, body)
			}
		}
		return
	}
	for path, want := range map[string]string{
		"/etc/ctrlz":                                     "700:root",
		"/etc/ctrlz/ctrlz-doh.toml":                      "600:root",
		"/etc/ctrlz/ctrlz-doh-fallback.toml":             "600:root",
		"/etc/systemd/system/ctrlz-doh.service":          "644:root",
		"/etc/systemd/system/ctrlz-doh-fallback.service": "644:root",
	} {
		if got := e.fileMode(path); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
	for _, u := range []string{"ctrlz-doh.service", "ctrlz-doh-fallback.service"} {
		if a := strings.TrimSpace(e.m.run(time.Minute, "systemctl is-active "+u).out); a != "active" {
			t.Errorf("the DoH client %s is %q, want active", u, a)
		}
	}
	// The client parses remote TLS, HTTP and DNS data, so it must not be root (T367-S1-1): uid 0 reads every root-owned 0600
	// file with no capability at all. The main process of each unit has no id of 0 (real, effective, saved, file system) and
	// no capability but the one that binds port 53 (CAP_NET_BIND_SERVICE is bit 10, 0x400).
	for _, u := range []string{"ctrlz-doh.service", "ctrlz-doh-fallback.service"} {
		r := e.m.run(time.Minute, "pid=$(systemctl show -p MainPID --value "+u+"); [ -n \"$pid\" ] && [ \"$pid\" != 0 ] || { echo no-main-process; exit 1; }; awk '/^(Uid|Gid|CapEff|CapPrm|CapBnd|CapAmb):/' /proc/$pid/status")
		if r.rc != 0 {
			t.Errorf("the main process of %s could not be read: %s", u, clip(r.out))
			continue
		}
		for _, p := range judgeUnprivileged(r.out) {
			t.Errorf("%s: %s\n%s", u, p, clip(r.out))
		}
	}
	e.problems("the listeners of the DoH client", judgeListeners(e.m.run(time.Minute, "ss -H -lntu").out))
}

// failover: the primary stops, then the fallback too.
func (e *env) failover(doh bool) {
	t := e.t
	mode := modeName(doh)
	if why, _ := e.dohRefusal(); doh && why != "" {
		t.Skipf("%s, which the script refuses; doh-lifecycle holds that check", why)
	}
	// Every command's output is searched for the DoH path token at the end, as in the lifecycle: an error line of
	// status or uninstall with a node down is where a script would print the URL.
	places := map[string]string{}
	inst := e.install(doh, "--trust-ca")
	e.wantInstall(inst, doh)
	places["the output of install"] = inst.out
	e.lab.reset()

	e.lab.stopSecure(primaryNode)
	r, ok := e.queryOK(6)
	if !ok {
		t.Fatalf("with the primary stopped the fallback must still answer, and no query did (%d):\n%s\nthe lab saw:\n%s", r.rc, clip(r.out), e.lab.events())
	}
	if n := answerNode(r.out, e.lab.cfg.Addr); n != fallbackNode {
		t.Errorf("with the primary stopped the answer came from node %d (-1 is neither), want the fallback:\n%s", n, clip(r.out))
	}
	places["the output of a query with the primary stopped"] = r.out
	c := e.lab.counts()
	used := c.DoT
	if doh {
		used = c.DoH
	}
	if used[fallbackNode] == 0 {
		t.Errorf("the fallback node got no %s query while the primary was stopped", mode)
	}
	e.problems("a failover to the second node", judgeNoPlain(c))

	// Both stopped: the plain port of each node still answers, so any answer would mean the client went around TLS.
	e.lab.stopSecure(fallbackNode)
	e.lab.reset()
	for i := 0; i < 2; i++ {
		q := e.query()
		places["the output of a query with both nodes stopped"] += q.out
		if q.rc == 0 {
			t.Errorf("a query was answered with both encrypted services stopped (a plain server would answer it):\n%s\nthe lab saw:\n%s", clip(q.out), e.lab.events())
		}
	}
	c = e.lab.counts()
	e.problems("both nodes stopped", append(judgeNoPlain(c), judgeNoEncryptedQuery(c)...))
	if doh {
		e.problems("the DoH path token after failures", judgeSecret(e.lab.cfg.Token, e.leaks(copyPlaces(places))))
	}

	// status must still work on a machine whose resolver is down, and uninstall must still restore everything.
	st := e.script("status")
	places["the output of status with both nodes stopped"] = st.out
	e.want(st, 0, "status with both nodes stopped")
	e.lab.startSecure(t)
	un := e.script("uninstall")
	places["the output of uninstall"] = un.out
	e.afterUninstall(un, doh)
	if doh {
		e.problems("the DoH path token after uninstall", judgeSecret(e.lab.cfg.Token, e.leaks(places)))
	}
}

// copyPlaces keeps the texts gathered so far apart from the ones leaks adds, so the same map can be judged again later.
func copyPlaces(m map[string]string) map[string]string {
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// wrongCertificates: an install against nodes whose certificate the machine must refuse is undone and no query is sent.
func (e *env) wrongCertificates(doh bool) {
	t := e.t
	if why, _ := e.dohRefusal(); doh && why != "" {
		t.Skipf("%s, which the script refuses; doh-lifecycle holds that check", why)
	}
	for _, tc := range []struct {
		name  string
		mode  certMode
		flags []string
		hint  string
	}{
		{"an authority the machine does not know", certForeign, []string{"--trust-ca"}, ""},
		{"a name that is not the node's", certWrongName, []string{"--trust-ca"}, ""},
		{"a good certificate and a CA nobody trusted", certGood, nil, "--trust-ca"},
	} {
		e.clean()
		e.lab.setMode(tc.mode)
		r := e.install(doh, tc.flags...)
		if r.rc == 0 {
			t.Errorf("%s: install succeeded against a certificate it must refuse\n%s", tc.name, clip(r.out))
		}
		if !strings.Contains(r.out, "the check failed") {
			t.Errorf("%s: install did not end in its failed check:\n%s", tc.name, clip(r.out))
		}
		if tc.hint != "" && !strings.Contains(r.out, tc.hint) {
			t.Errorf("%s: the refusal does not name %s:\n%s", tc.name, tc.hint, clip(r.out))
		}
		c := e.lab.counts()
		e.problems(tc.name+": queries sent to a node with a certificate to refuse", append(judgeNoEncryptedQuery(c), judgeNoPlain(c)...))
		// What the failed install's own undo left is judged before anything else touches the machine: diagnose runs the install
		// again and ends in an uninstall, so judged after it the footprint would be that of a manual uninstall, and a leftover
		// of the failed install (the manifest of the first run on ubuntu-24.04) would be hidden exactly where something is
		// already red.
		e.problems(tc.name+": files after the failed install", judgeSnapshots(e.before, e.snapshot()))
		e.resolvedRestored("after the failed install (" + tc.name + ")")
		if e.caTrusted() {
			t.Errorf("%s: the lab CA stayed in the trust store after the failed install", tc.name)
		}
		if doh {
			e.problems(tc.name+": the DoH path token", judgeSecret(e.lab.cfg.Token, e.leaks(map[string]string{"the output of install": r.out})))
		}
		// DoH too: the first run (50591749960) passed all three DoH cells on three distributions while dnscrypt-proxy rejected
		// its stamp and never started, because a refusal that happens before any connection was not told from a refused certificate.
		if c.Hellos[primaryNode]+c.Hellos[fallbackNode] == 0 {
			t.Errorf("%s: the resolver never reached a node, so the refusal says nothing about the certificate\n%s", tc.name, clip(r.out))
			t.Logf("%s: the machine after the install was run again with --keep:\n%s", tc.name, e.diagnose(doh, tc.flags...))
		}
		e.lab.setMode(certGood)
	}
}

// linkDNS: a network hands a link of the machine its own DNS server (here the plain port of the primary node, so a query
// that leaked is counted) together with "~." the way NetworkManager does for the default route, or with a search domain the
// way DHCP does. The containers have neither, so resolvectl gives the settings to the link of the default route.
func (e *env) linkDNS(doh bool) {
	t := e.t
	if why, _ := e.dohRefusal(); doh && why != "" {
		t.Skipf("%s, which the script refuses; doh-lifecycle holds that check", why)
	}
	r := e.m.run(time.Minute, "ip -o route show default | awk '{ print $5; exit }'")
	link := strings.TrimSpace(r.out)
	if r.rc != 0 || link == "" {
		t.Fatalf("no link with a default route (%d):\n%s", r.rc, clip(r.out))
	}
	revert := func() { _ = e.m.run(time.Minute, "resolvectl revert "+link) }
	t.Cleanup(revert)
	plant := func(domain string) {
		t.Helper()
		e.want(e.m.run(time.Minute, "resolvectl dns "+link+" "+e.lab.cfg.Addr[primaryNode]+" && resolvectl domain "+link+" '"+domain+"'"), 0,
			"giving "+link+" a DNS server and the domain "+domain)
	}
	refusal := "link " + link + " has its own DNS server"

	for _, domain := range []string{"~.", "bank.example"} {
		e.clean()
		plant(domain)
		in := e.install(doh, "--trust-ca")
		if in.rc == 0 || !strings.Contains(in.out, refusal) {
			t.Errorf("%s with %s: exit %d, want a refusal naming the link\n%s", link, domain, in.rc, clip(in.out))
		}
		e.problems("plain DNS with a competing link ("+domain+")", judgeNoPlain(e.lab.counts()))
		e.problems("files after the refused install ("+domain+")", judgeSnapshots(e.before, e.snapshot()))
		// The link's own server is the primary node, so it is taken away before resolved is judged.
		revert()
		e.resolvedRestored("after the refused install (" + domain + ")")
	}

	// A link that turns up after a good install, as on a laptop that joins another network.
	e.clean()
	e.wantInstall(e.install(doh, "--trust-ca"), doh)
	plant("~.")
	if st := e.script("status"); st.rc != 4 || !strings.Contains(st.out, refusal) {
		t.Errorf("status with a competing link: exit %d, want 4 and the link\n%s", st.rc, clip(st.out))
	}
	revert()
	e.afterUninstall(e.script("uninstall"), doh)
}

// dropinDNS: the owner of a machine already has a drop-in of systemd-resolved with a DNS server of its own (here the plain
// port of the primary node, so a query that reached it is counted). One read before the script's is cleared by its empty
// DNS=, and the machine asks the two nodes only. One read after it would add its server to the list, which resolved moves to
// when the nodes stop answering, so the install is refused naming the file. The earlier file also turns the stub listener
// off, a common way to free port 53: programs would then read the upstream servers from resolv.conf, so the script's own
// drop-in turns it on again.
func (e *env) dropinDNS(doh bool) {
	t := e.t
	if why, _ := e.dohRefusal(); doh && why != "" {
		t.Skipf("%s, which the script refuses; doh-lifecycle holds that check", why)
	}
	const dir, earlier, later = "/etc/systemd/resolved.conf.d", "dns_servers.conf", "zzz-other.conf"
	// The footprint holds this directory, so one made here is taken away again.
	made := e.m.run(time.Minute, "test -d "+dir).rc != 0
	plant := func(name string, more ...string) {
		t.Helper()
		body := strings.Join(append([]string{"[Resolve]", "DNS=" + e.lab.cfg.Addr[primaryNode]}, more...), `\n`)
		e.want(e.m.run(time.Minute, "mkdir -p "+dir+" && printf '"+body+`\n' > `+dir+"/"+name), 0, "planting "+name)
	}
	const restart = "systemctl reset-failed systemd-resolved; systemctl restart systemd-resolved"
	remove := func() { _ = e.m.run(time.Minute, "rm -f "+dir+"/"+earlier+" "+dir+"/"+later+"; "+restart) }
	removeDir := func() {
		if made {
			_ = e.m.run(time.Minute, "rmdir "+dir+" 2>/dev/null")
		}
	}
	// Runs before tidy: a scenario that stopped half way leaves no planted file and no directory of its own.
	t.Cleanup(func() { remove(); _ = e.script("uninstall"); removeDir() })

	e.clean()
	plant(earlier, "DNSStubListener=no")
	// In force before the install, as on a machine that has had it for a while.
	e.want(e.m.run(time.Minute, restart), 0, "restarting resolved with "+earlier)
	e.wantInstall(e.install(doh, "--trust-ca"), doh)
	if q := e.query(); q.rc != 0 {
		t.Errorf("with %s cleared by the script's drop-in a query failed (%d):\n%s", earlier, q.rc, clip(q.out))
	}
	// What programs read and how they look a name up, not only what resolved answers over IPC.
	if r := e.m.run(time.Minute, "awk '$1 == \"nameserver\" { print $2 }' /etc/resolv.conf"); strings.TrimSpace(r.out) != "127.0.0.53" {
		t.Errorf("with DNSStubListener=no in %s programs read other resolvers than the stub:\n%s", earlier, clip(r.out))
	}
	if r := e.m.run(3*time.Minute, "getent ahosts "+randomHex(t, 8)+".verify."+e.lab.cfg.Zone); r.rc != 0 || answerNode(r.out, e.lab.cfg.Addr) != primaryNode {
		t.Errorf("the lookup programs make did not reach the primary node (%d):\n%s", r.rc, clip(r.out))
	}
	e.problems("plain DNS beside a drop-in read before the script's", judgeNoPlain(e.lab.counts()))

	// A file that turns up after a good install, read after the script's.
	plant(later)
	if st := e.script("status"); st.rc != 4 || !strings.Contains(st.out, later+" is read after") {
		t.Errorf("status with %s: exit %d, want 4 and the file\n%s", later, st.rc, clip(st.out))
	}
	// Both go before the uninstall, so that what resolved holds after it is what the machine had before.
	remove()
	un := e.script("uninstall")
	removeDir()
	e.afterUninstall(un, doh)

	e.clean()
	plant(later)
	in := e.install(doh, "--trust-ca")
	if in.rc == 0 || !strings.Contains(in.out, later+" is read after the drop-in of Ctrl Z") {
		t.Errorf("%s: exit %d, want a refusal naming the file\n%s", later, in.rc, clip(in.out))
	}
	e.problems("plain DNS with a drop-in read after the script's", judgeNoPlain(e.lab.counts()))
	remove()
	removeDir()
	e.problems("files after the refused install ("+later+")", judgeSnapshots(e.before, e.snapshot()))
	e.resolvedRestored("after the refused install (" + later + ")")
}

// wantInstall ends the scenario when an install that must succeed did not, and says what the machine looked like: the script
// undoes a failed install, so without this the job log holds only "the check failed" and the lab's empty list.
func (e *env) wantInstall(r result, doh bool) {
	e.t.Helper()
	if r.rc == 0 {
		return
	}
	d := e.diagnose(doh, "--trust-ca")
	e.t.Fatalf("install --trust-ca: exit status %d, want 0\n%s\nthe lab saw:\n%s\nthe machine after the install was run again with --keep:\n%s", r.rc, clip(r.out), e.lab.events(), d)
}

// diagnose runs the install once more with --keep, so the files, the unit and the resolver are still there to look at, and
// collects what a person debugging a red cell asks first: what resolved shows, whether the client unit runs and what it
// logged, what listens, whether openssl on the machine trusts the node's certificate through the machine's own store, and
// what the lab counted. It then uninstalls, so the next scenario starts clean. The DoH path token is cut out of every line.
func (e *env) diagnose(doh bool, flags ...string) string {
	e.t.Helper()
	again := e.install(doh, append(append([]string{}, flags...), "--keep")...)
	host, primary := e.lab.cfg.Host, e.lab.cfg.Addr[primaryNode]
	var b strings.Builder
	fmt.Fprintf(&b, "install --keep again: exit %d\n%s\n", again.rc, clip(again.out))
	for _, cmd := range []struct{ title, sh string }{
		{"resolvectl status", "resolvectl status 2>&1 | head -n 40"},
		{"resolvectl query", "timeout 30 resolvectl query --legend=no diag." + e.lab.cfg.Zone + " 2>&1 | head -n 5"},
		{"systemd-resolved", "systemctl status systemd-resolved --no-pager 2>&1 | head -n 12; journalctl -u systemd-resolved --no-pager -n 30 -o cat 2>&1"},
		{"the DoH client units", "for u in ctrlz-doh.service ctrlz-doh-fallback.service; do systemctl status $u --no-pager 2>&1 | head -n 12; journalctl -u $u --no-pager -n 20 -o cat 2>&1; done"},
		{"dnscrypt-proxy -check", "for f in /etc/ctrlz/ctrlz-doh.toml /etc/ctrlz/ctrlz-doh-fallback.toml; do if [ -f $f ]; then dnscrypt-proxy -check -config $f 2>&1 | head -n 10; fi; done"},
		// The unit's log is fatal lines only (log_level 6, because the lower levels carry the request URL and the token), so
		// a client that starts and then cannot reach a node says nothing there. This runs the same configuration for a few
		// seconds with every level on, on another loopback address, in a copy that is removed again; the 32 hex digits of the
		// token are cut out of the output below.
		{"dnscrypt-proxy, every log level, 12 seconds", "if [ -f /etc/ctrlz/ctrlz-doh.toml ]; then t=$(mktemp); sed -e \"s/^log_level = .*/log_level = 0/\" -e \"s/^listen_addresses = .*/listen_addresses = ['127.0.53.99:53']/\" /etc/ctrlz/ctrlz-doh.toml >$t; timeout 12 dnscrypt-proxy -config $t 2>&1 | head -n 40; rm -f $t; fi"},
		// The units are DynamicUser services that read a 0400 copy of the configuration, made by a root-run ExecStartPre in their
		// runtime directory (names, owners and modes are shown, the content never). A client that stops with "Unable to load the
		// configuration file" has a copy that is missing or not owned by the service's uid, and these lines say which.
		{"the runtime copies of the configuration", "ls -ldn /run/ctrlz-doh /run/ctrlz-doh-fallback 2>&1; ls -ln /run/ctrlz-doh /run/ctrlz-doh-fallback 2>&1"},
		{"the units' own account", "systemctl show ctrlz-doh.service ctrlz-doh-fallback.service -p DynamicUser -p User -p MainPID -p Result -p ExecMainStatus -p ExecStartPre -p CapabilityBoundingSet 2>&1"},
		{"the system bus", "ls -l /run/dbus 2>&1 | head -n 5; systemctl is-active dbus.socket dbus.service dbus-broker.service dbus-daemon.service 2>&1"},
		{"listeners", "ss -H -lntu 2>&1"},
		{"what the DNS client trusts", "ls -ln /etc/ctrlz-ca; grep -c 'BEGIN CERTIFICATE' /etc/ctrlz-ca/roots.pem; systemctl show systemd-resolved -p Environment -p BindReadOnlyPaths; " + resolvedTLSLibraries},
		{"openssl, DoT port, the client's file of roots", "echo | timeout 20 openssl s_client -CAfile /etc/ctrlz-ca/roots.pem -connect " + primary + ":853 -servername " + host + " -verify_hostname " + host + " 2>&1 | grep -E 'Verif|verify|error|Protocol' | head -n 8"},
		{"openssl, DoH port, the client's file of roots", "echo | timeout 20 openssl s_client -CAfile /etc/ctrlz-ca/roots.pem -connect " + primary + ":443 -servername " + host + " -verify_hostname " + host + " -alpn h2 2>&1 | grep -E 'Verif|verify|error|Protocol|ALPN' | head -n 8"},
		{"the trust files", "ls -l " + e.d.Bundle + " /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs /etc/pki/tls/cert.pem 2>&1 | head -n 12"},
	} {
		out := e.m.run(2*time.Minute, "( "+cmd.sh+" ) 2>&1 | sed -E 's#[0-9a-f]{32}#<token>#g'").out
		fmt.Fprintf(&b, "--- %s\n%s\n", cmd.title, clip(out))
	}
	_ = e.script("uninstall")
	return b.String()
}
