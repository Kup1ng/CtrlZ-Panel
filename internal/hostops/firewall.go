package hostops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// Paths are the places of the panel host (p6-ops 3.3, 9.5). A test gives a scratch tree.
type Paths struct {
	EtcDir       string // /etc/ctrlz
	FirewallFile string // /etc/ctrlz/firewall.nft
	HostFile     string // /etc/ctrlz/firewall.conf
	ComposeEnv   string // /etc/ctrlz/compose.env
	NftablesConf string // /etc/nftables.conf
	FallbackFile string // /usr/local/lib/ctrlz/firewall-fallback.nft
	ChronyAllow  string // /etc/chrony/ctrlz-nodes.d/ctrlz.conf
	ChronyConf   string // /etc/chrony/chrony.conf
	HostFwDir    string // /srv/ctrlz/hostfw
	SecretsDir   string // /srv/ctrlz/secrets
	StateDir     string // /var/lib/ctrlz-host
	LockPath     string // /run/ctrlz-firewall.lock
	HostLockPath string // /run/ctrlz-host.lock
	RestorePath  string // /var/lib/ctrlz-ops/restore.json
	ResolvConf   string // /run/systemd/resolve/resolv.conf
}

// DefaultPaths are the real places.
func DefaultPaths() Paths {
	return Paths{
		EtcDir: "/etc/ctrlz", FirewallFile: "/etc/ctrlz/firewall.nft", HostFile: HostFilePath, ComposeEnv: "/etc/ctrlz/compose.env",
		NftablesConf: "/etc/nftables.conf", FallbackFile: "/usr/local/lib/ctrlz/firewall-fallback.nft",
		ChronyAllow: "/etc/chrony/ctrlz-nodes.d/ctrlz.conf", ChronyConf: "/etc/chrony/chrony.conf", HostFwDir: hostfw.Dir, SecretsDir: "/srv/ctrlz/secrets",
		StateDir: "/var/lib/ctrlz-host", LockPath: "/run/ctrlz-firewall.lock", HostLockPath: hostlock.DefaultPath,
		RestorePath: hostlock.DefaultRestorePath, ResolvConf: "/run/systemd/resolve/resolv.conf",
	}
}

// FirewallEnv is what `firewall apply` reads from outside, replaced in tests.
type FirewallEnv struct {
	Paths Paths
	Run   Runner
	Now   func() time.Time
	// Lab lets the probe sets hold private addresses (a lab build only).
	Lab bool
	// Release says CTRLZ_VERSION is set: host_firewall then also stands while the state is missing or stale.
	Release bool
	// Interfaces lists the interface names that exist now (net.Interfaces in the real run).
	Interfaces func() ([]string, error)
	// WorkerCreated reports the creation time of the running worker container; running is false when there is none. Recreate
	// recreates it with the files of 9.2. Both are the compose script's (internal/hostexec); nil leaves the worker alone.
	WorkerCreated func(ctx context.Context) (created time.Time, running bool, err error)
	Recreate      func(ctx context.Context) error
	// Log receives one line per event: never a value of an input.
	Log      func(string)
	LockWait time.Duration
	// Acquire takes a lock file and returns its release; nil is hostlock (flock, Linux only). A test on another system gives its own.
	Acquire func(ctx context.Context, path, command string, wait time.Duration) (release func(), err error)
}

func hostlockAcquire(ctx context.Context, path, command string, wait time.Duration) (func(), error) {
	l, err := hostlock.Acquire(ctx, path, command, wait)
	if err != nil {
		return nil, err
	}
	return func() { _ = l.Release() }, nil
}

// Exit codes of `firewall apply`: a render that fails nft -c or does not load, and the lock not taken within 45 s, are the only
// failures. A bad input value is a recorded failure with exit 0, because a typing error must not keep Docker down.
const (
	FirewallOK     = 0
	FirewallFailed = 1
)

const (
	hostLockCmd = "ctrlz firewall apply"
	applyBound  = 30 * time.Second
	chronyEvery = time.Minute
	// recreateBound is the time the worker's recreate may take: the worker's stop grace of 45 s, then create and start. The unit's
	// TimeoutStartSec (150 s) holds the 30 s of the nft work and this.
	recreateBound = 100 * time.Second
)

// ApplyFirewall is `ctrlz firewall apply` (p6-ops 9.5). It takes /run/ctrlz-firewall.lock for its whole length, ends itself within
// 30 s, renders the file from its three inputs, loads it in one transaction when the text is new or the loaded table is not the one
// last loaded, checks the policy of both chains, keeps the other files of the section and records firewall.json.
func ApplyFirewall(ctx context.Context, env FirewallEnv) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Log == nil {
		env.Log = func(string) {}
	}
	if env.LockWait == 0 {
		env.LockWait = 45 * time.Second
	}
	if env.Acquire == nil {
		env.Acquire = hostlockAcquire
	}
	release, err := env.Acquire(ctx, env.Paths.LockPath, hostLockCmd, env.LockWait)
	if err != nil {
		env.Log("the firewall lock was not taken")
		return FirewallFailed
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, applyBound)
	defer cancel()
	a := &applyRun{env: env, ctx: ctx, now: env.Now()}
	code := a.run()
	return code
}

type applyRun struct {
	env   FirewallEnv
	ctx   context.Context
	now   time.Time
	st    hostfw.State
	fails []string
	owner ownerFunc // nil is ownerOf

	hashes, hashesOld map[string]string
}

func (a *applyRun) fail(f string) { a.fails = append(a.fails, f) }

func (a *applyRun) failAll(fs []InputFailure) {
	for _, f := range fs {
		a.fail(f.String())
	}
}

func (a *applyRun) run() int {
	p := a.env.Paths
	a.st = readState(p.StateDir)
	if a.st.InputChanged == nil {
		a.st.InputChanged = map[string]time.Time{}
	}

	// Inputs. A value that does not parse is left out and the rest is loaded.
	hostText, _ := os.ReadFile(p.HostFile)
	host, hfails := ParseHostFile(string(hostText))
	a.failAll(hfails)
	a.noteChange("firewall.conf", hostText)
	var resolvers []byte
	for _, r := range host.Resolvers {
		resolvers = append(resolvers, r.String()+"\n"...)
	}
	a.noteChange("resolvers", resolvers)

	proxyText, perr := os.ReadFile(filepath.Join(p.SecretsDir, "egress_proxy")) // a file that is not there yet is empty
	if perr != nil && !errors.Is(perr, os.ErrNotExist) {
		a.fail("egress_proxy: not readable")
	}
	proxy, err := ParseProxy(string(proxyText))
	if err != nil {
		a.fail(err.Error())
		proxy = netip.AddrPort{}
	}
	a.noteChange("egress_proxy", proxyText)

	sets := a.nodeSets()
	var ifs []string
	if a.env.Interfaces != nil {
		ifs, err = a.env.Interfaces()
		if err != nil {
			a.fail("interfaces: not listed")
		}
	}
	in := RenderInput{Host: host, Nodes: sets.Nodes, Sources9443: sets.Sources9443, Probes: sets.Probes, RoleProbes: sets.RoleProbes,
		Proxy: proxy, DockerIfs: ifs}
	text := Render(in)

	a.keepFile(p.FallbackFile, []byte(Fallback()), 0o644, "fallback file")
	a.keepFile(p.NftablesConf, []byte("include \""+p.FirewallFile+"\"\n"), 0o644, "nftables.conf")
	if !a.loadTable(text) {
		return FirewallFailed
	}
	a.maskCheck()

	// chrony's allow file from the same set.
	a.chrony(sets.Nodes)
	if _, err := a.env.Run.Run(a.ctx, "sysctl", "-w", "net.mptcp.enabled=0"); err != nil {
		a.fail("sysctl: net.mptcp.enabled was not set to 0")
	}
	a.units()
	a.network(host)
	a.workerDNS(host)
	a.save()
	return FirewallOK
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// inputsFile holds the hash of each input as it was at the last run, in a file of root alone: firewall.json is read by the worker,
// and a hash of a proxy line that carries credentials must not be there. Only the name and the time of a change reach firewall.json.
const inputsFile = "firewall-inputs.json"

// noteChange records the time of the last change of an input, by name and never a value.
func (a *applyRun) noteChange(name string, value []byte) {
	if a.hashes == nil {
		a.hashes = map[string]string{}
		if b, err := os.ReadFile(filepath.Join(a.env.Paths.EtcDir, inputsFile)); err == nil {
			_ = json.Unmarshal(b, &a.hashes)
		}
		a.hashesOld = map[string]string{}
		for k, v := range a.hashes {
			a.hashesOld[k] = v
		}
	}
	d := sha(value)
	if prev, seen := a.hashesOld[name]; seen && prev != d {
		a.st.InputChanged[name] = a.now
	}
	a.hashes[name] = d
}

func (a *applyRun) saveHashes() {
	if a.hashes == nil {
		return
	}
	b, err := json.Marshal(a.hashes)
	if err != nil {
		return
	}
	if err := os.MkdirAll(a.env.Paths.EtcDir, 0o755); err == nil {
		_ = WriteAtomic(a.env.Paths.EtcDir, inputsFile, b, 0o600, nil)
	}
}

// nodeSets reads nodes.json through os.Root with the flags of 6.2 item 8, judges it, and keeps the sets of the last good file when
// this one is refused. A stale file keeps its sets and does not become the last good one.
func (a *applyRun) nodeSets() hostfw.Sets {
	b, err := bundleroot.New(a.env.Paths.HostFwDir).ReadFile(hostfw.FileName, hostfw.MaxBytes)
	var sets hostfw.Sets
	switch {
	case errors.Is(err, os.ErrNotExist):
		// No file: the sets are empty (9.5), so 9443, 4460 and 123 are closed. The kept-sets rule belongs to a file that is refused
		// or stale, not to one that is gone: a wiped directory must close what the file opened, and the forgotten sets are not
		// brought back by a later refused file either.
		a.st.Sets = nil
		return hostfw.Sets{}
	case err != nil:
		a.fail("nodes.json: not a regular file within its limit")
		return a.kept()
	}
	s, written, perr := hostfw.Parse(b, a.env.Lab)
	if perr != nil {
		var re *hostfw.RuleError
		if errors.As(perr, &re) {
			a.fail(re.Rule)
		}
		return a.kept()
	}
	sets = s
	if !hostfw.Fresh(written, a.now) {
		// A restore stops the worker, so a stale file is no failure: keep its sets.
		return sets
	}
	a.st.Sets = &hostfw.File{Nodes: strs(s.Nodes), Sources9443: strs(s.Sources9443), Probes: strs(s.Probes), RoleProbes: strs(s.RoleProbes), WrittenAt: written}
	return sets
}

// kept is the sets of the last accepted file.
func (a *applyRun) kept() hostfw.Sets {
	if a.st.Sets == nil {
		return hostfw.Sets{}
	}
	b, err := json.Marshal(a.st.Sets)
	if err != nil {
		return hostfw.Sets{}
	}
	s, _, err := hostfw.Parse(b, true)
	if err != nil {
		return hostfw.Sets{}
	}
	return s
}

func strs(in []netip.Addr) []string {
	out := make([]string, len(in))
	for i, a := range in {
		out[i] = a.String()
	}
	return out
}

// keepFile puts a file back when it differs, a link or another owner included (fileKept), written as a render is (p6-ops 9.5).
func (a *applyRun) keepFile(path string, want []byte, mode os.FileMode, what string) {
	if fileKept(a.owner, path, want, mode) {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		a.fail(what + ": not written")
		return
	}
	if err := WriteAtomic(filepath.Dir(path), filepath.Base(path), want, mode, nil); err != nil {
		a.fail(what + ": not written")
	}
}

func listingSHA(b []byte) string { return sha(b) }

// firewallFileMode is the mode of firewall.nft (p6-ops 3.3, 9.5): the render holds the egress proxy's address and port and every node's
// address, which `nft list` shows to root alone. The boot unit and `nft -f` run as root, so nothing else needs to read it.
const firewallFileMode os.FileMode = 0o600

// loadTable writes the render when it is new (after `nft -c -f`), loads it in one transaction when the text changed or the loaded
// table is not the one last loaded, and then checks both chains for policy drop; a table that fails the check is replaced by the
// fallback and the run fails. It reports false when the run must end with FirewallFailed (the state is saved first).
func (a *applyRun) loadTable(text string) bool {
	p := a.env.Paths
	cur, _ := os.ReadFile(p.FirewallFile)
	changed := string(cur) != text
	if changed {
		if err := os.MkdirAll(p.EtcDir, 0o755); err != nil {
			a.fail("firewall.nft: not written")
			a.save()
			return false
		}
		check := func(tmp string) error {
			_, err := a.env.Run.Run(a.ctx, "nft", "-c", "-f", tmp)
			return err
		}
		if err := WriteAtomic(p.EtcDir, filepath.Base(p.FirewallFile), []byte(text), firewallFileMode, check); err != nil {
			// The last good file stays. A text that does not pass nft -c is the one exit that is not 0.
			a.fail("firewall.nft: the render did not pass nft -c")
			a.save()
			return false
		}
	}
	if !changed {
		// A file an earlier release wrote 0644 is brought to the mode of 3.3 without a rewrite.
		if st, err := os.Stat(p.FirewallFile); err == nil && st.Mode().Perm() != firewallFileMode {
			_ = os.Chmod(p.FirewallFile, firewallFileMode)
		}
	}
	listing, lerr := a.env.Run.Run(a.ctx, "nft", "-s", "-n", "list", "table", "inet", Table)
	same := lerr == nil && listingSHA(listing) == a.st.ListingSHA256
	if !same && !changed && a.st.ListingSHA256 != "" {
		// The text is the one loaded last time and the table is not: something else changed it (a flush, another tool).
		a.st.TableChangedAt = a.now
		a.fail("the loaded table was changed by something else")
	}
	if changed || !same {
		if _, err := a.env.Run.Run(a.ctx, "nft", "-f", p.FirewallFile); err != nil {
			a.fail("firewall.nft: the load failed")
			// One nft transaction is atomic: a failed load leaves the table that was loaded before it. While that table is at
			// policy drop it is the last good one (p6-ops 9.5), and the fallback, which opens no published port, would only
			// close the panel and the nodes' services for a load error nft -c did not predict. The fallback is for a host that
			// has no table at policy drop. The cleared listing makes the next run try the new file again.
			if !a.policyDrop() {
				a.loadFallback()
			}
			a.st.ListingSHA256 = ""
			a.save()
			return false
		}
		listing, lerr = a.env.Run.Run(a.ctx, "nft", "-s", "-n", "list", "table", "inet", Table)
		if lerr != nil {
			a.fail("the loaded table could not be listed")
		} else {
			a.st.ListingSHA256 = listingSHA(listing)
		}
	}
	if !a.policyDrop() {
		a.fail("the loaded table is not at policy drop on both chains")
		a.loadFallback()
		a.save()
		return false
	}
	return true
}

func (a *applyRun) policyDrop() bool {
	for _, c := range []string{"input", "forward"} {
		out, err := a.env.Run.Run(a.ctx, "nft", "list", "chain", "inet", Table, c)
		if err != nil || !strings.Contains(string(out), "policy drop") {
			return false
		}
	}
	return true
}

func (a *applyRun) loadFallback() {
	if _, err := a.env.Run.Run(a.ctx, "nft", "-f", a.env.Paths.FallbackFile); err != nil {
		a.fail("the fallback file did not load")
	}
	// The next run loads the render again: the kept listing is no longer what is loaded.
	a.st.ListingSHA256 = ""
}

// maskCheck holds nftables.service masked: it would flush the ruleset at boot.
func (a *applyRun) maskCheck() {
	out, _ := a.env.Run.Run(a.ctx, "systemctl", "is-enabled", "nftables.service")
	if strings.TrimSpace(string(out)) != "masked" {
		if _, err := a.env.Run.Run(a.ctx, "systemctl", "mask", "nftables.service"); err != nil {
			a.fail("nftables.service is not masked")
			return
		}
		a.fail("nftables.service was not masked")
	}
}

// chrony writes the allow file from the node set and restarts a running chrony at most once a minute, never starting one and
// never waiting (at boot this run sits ahead of chrony, which reads the file when it starts).
func (a *applyRun) chrony(nodes []netip.Addr) {
	p := a.env.Paths
	want := ChronyAllowText(nodes)
	cur, _ := os.ReadFile(p.ChronyAllow)
	if string(cur) != want {
		if err := os.MkdirAll(filepath.Dir(p.ChronyAllow), 0o755); err != nil {
			a.fail("chrony allow file: not written")
			return
		}
		if err := WriteAtomic(filepath.Dir(p.ChronyAllow), filepath.Base(p.ChronyAllow), []byte(want), 0o644, nil); err != nil {
			a.fail("chrony allow file: not written")
			return
		}
		a.st.ChronyRestartPending = true
	}
	if !a.st.ChronyRestartPending {
		return
	}
	if a.chronyRestartRecent() {
		return // a newer text within the minute waits for the first run after it, which the timer gives
	}
	if _, err := a.env.Run.Run(a.ctx, "systemctl", "try-restart", "--no-block", "chrony.service"); err == nil {
		a.st.ChronyRestartedAt = a.now
		a.st.ChronyRestartPending = false
	}
}

// chronyRestartRecent says a chrony restart was queued within the last minute. The time is the wall clock saved in firewall.json, and
// chrony's job is to step that clock, often backwards: a restart time later than now was recorded while the clock was ahead, so it is
// stale, not recent. Taking it as recent would stop restarts and the judgement until the clock caught up (O10-r3-2, O10-r3-3).
func (a *applyRun) chronyRestartRecent() bool {
	d := a.now.Sub(a.st.ChronyRestartedAt)
	return d >= 0 && d < chronyEvery
}

func (a *applyRun) active(unit string) bool {
	_, err := a.env.Run.Run(a.ctx, "systemctl", "is-active", "--quiet", unit)
	return err == nil
}

// firewallStarters are the units that start the run of the firewall once a host is up: a changed node file, and every minute.
func firewallStarters() []string { return []string{"ctrlz-firewall.path", "ctrlz-firewall.timer"} }

// units makes sure the path unit and the timer run, and chrony is active, once multi-user.target is reached. The first run of a boot
// sits in sysinit.target and that of an install comes before anything started the two, so it may find them inactive; recording that would
// hold host_firewall for 24 hours after every reboot and install (O10-r1-3). Once the system is up, an inactive unit is started and
// judged again, and only one that will not start is a failure: install enables the units and runs this once, before they ever ran.
func (a *applyRun) units() {
	if !a.active("multi-user.target") {
		return
	}
	for _, u := range firewallStarters() {
		if a.active(u) {
			continue
		}
		_, _ = a.env.Run.Run(a.ctx, "systemctl", "start", u)
		if !a.active(u) {
			a.fail(u + " was not active")
		}
	}
	// A restart this run (or one a few seconds ago) queued with --no-block is still going on: systemctl is-active exits non-zero for
	// "deactivating" and "activating" too, so judging now would record a failure after every ordinary node change (O10-r2-2).
	// Within the minute chrony is not judged; the timer's next run after it is.
	if a.chronyIsOurs() && !a.chronyRestartRecent() && !a.active("chrony.service") {
		a.fail("chrony.service is not active")
	}
}

// chronyIsOurs says the install has written chrony's configuration. Until then chrony is the distribution's package, held inactive by
// policy-rc.d (host-debs.sh) and restarted by the install's last step, so the run of install step 4 and the ExecStartPre run of
// `enable --now docker` both find it down. One recorded failure holds host_firewall for 24 hours (State.Standing), so a fresh install
// would raise the alert and `ctrlz doctor` would fail its first smoke. Judged from the file that step writes, so a host whose
// chrony went down after the install is still a failure.
func (a *applyRun) chronyIsOurs() bool {
	p := a.env.Paths.ChronyConf
	if p == "" {
		return false
	}
	b, err := readCapped(p, 1<<20)
	return err == nil && strings.HasPrefix(string(b), chronyConfHeader)
}

// network runs the address, route and resolver checks, but only once network-online.target is active.
func (a *applyRun) network(h HostFile) {
	if !a.active("network-online.target") {
		return
	}
	ns, err := ReadNet(a.ctx, a.env.Run)
	if err != nil {
		a.fail("network: the live state was not read")
		return
	}
	a.failAll(CheckNet(h, ns, a.liveResolvers()))
}

func (a *applyRun) liveResolvers() []netip.Addr {
	b, err := os.ReadFile(a.env.Paths.ResolvConf)
	if err != nil {
		return nil
	}
	return ParseResolvConf(string(b))
}

// ParseResolvConf returns the nameserver addresses of a resolv.conf.
func ParseResolvConf(text string) []netip.Addr {
	var out []netip.Addr
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[0] == "nameserver" {
			if ad, err := netip.ParseAddr(strings.SplitN(f[1], "%", 2)[0]); err == nil {
				out = append(out, ad)
			}
		}
	}
	return out
}

// workerDNS renders the CTRLZ_WORKER_DNS lines of compose.env and recreates a worker created before the last change of the pinned
// resolvers or of egress_proxy. Both run under the lock of 9.7, tried without waiting, and not while a restore is open, so a
// service a restore stopped is never started and an install, an upgrade or a restore that holds the lock never has compose.env
// replaced under its own read-modify-write (O10-r1-12). A run that does not get the lock leaves both to the next.
func (a *applyRun) workerDNS(h HostFile) {
	p := a.env.Paths
	lines, pinned := WorkerDNSLines(h.Resolvers)
	if !pinned {
		a.fail("resolvers: none is pinned in the host file")
	}
	hl, err := a.env.Acquire(a.ctx, p.HostLockPath, hostLockCmd, 0)
	if err != nil {
		return
	}
	defer hl()
	if open, _ := hostlock.RestoreOpen(p.RestorePath); open {
		return
	}
	envText, err := os.ReadFile(p.ComposeEnv)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		a.fail("compose.env: not readable")
		return
	}
	if len(envText) == 0 && errors.Is(err, os.ErrNotExist) {
		return // before the first install there is no environment file to keep
	}
	next, changed := ReplaceEnvLines(string(envText), lines)
	if changed {
		if err := WriteAtomic(filepath.Dir(p.ComposeEnv), filepath.Base(p.ComposeEnv), []byte(next), 0o644, nil); err != nil {
			a.fail("compose.env: not written")
			return
		}
	}
	if a.env.WorkerCreated == nil || a.env.Recreate == nil {
		return
	}
	if _, err := a.env.Run.Run(a.ctx, "systemctl", "is-active", "--quiet", "docker.service"); err != nil {
		return
	}
	created, running, err := a.env.WorkerCreated(a.ctx)
	if err != nil || !running {
		return
	}
	last := a.st.InputChanged["resolvers"]
	if t := a.st.InputChanged["egress_proxy"]; t.After(last) {
		last = t
	}
	if last.IsZero() || !created.Before(last) {
		return
	}
	// The recreate stops the worker (stop_grace_period 45 s), so it has a bound of its own and is not cut with the 30 s of the
	// nft work: a kill half way leaves the old worker removed and the new one not started, and nothing starts it before someone
	// runs compose (O10-r1-13). Nothing is left to run it when the nft work used the whole bound: the next run does.
	if a.ctx.Err() != nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(a.ctx), recreateBound)
	defer cancel()
	if err := a.env.Recreate(rctx); err != nil {
		a.fail("the worker was not recreated")
		return
	}
	a.env.Log("the worker was recreated for a changed resolver or proxy")
}

// save writes firewall.json.
func (a *applyRun) save() {
	a.saveHashes()
	a.st.CheckedAt = a.now
	a.st.Failures = append([]string(nil), a.fails...)
	if a.st.Failures == nil {
		a.st.Failures = []string{}
	}
	if len(a.fails) > 0 {
		a.st.LastFailureAt = a.now
		for _, f := range a.fails {
			a.env.Log("failure: " + f)
		}
	}
	b, err := json.Marshal(a.st)
	if err != nil {
		return
	}
	if err := os.MkdirAll(a.env.Paths.StateDir, 0o755); err != nil {
		return
	}
	if err := WriteAtomic(a.env.Paths.StateDir, "firewall.json", b, 0o644, nil); err != nil {
		a.env.Log("firewall.json: not written")
	}
}

func readState(dir string) hostfw.State {
	var st hostfw.State
	b, err := os.ReadFile(filepath.Join(dir, "firewall.json"))
	if err != nil || len(b) > 1<<20 {
		return st
	}
	if json.Unmarshal(b, &st) != nil {
		return hostfw.State{}
	}
	return st
}
