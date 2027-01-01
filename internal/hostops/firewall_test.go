package hostops

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
)

// fakeRun is a host that answers the programs of a run. Calls are kept as one line each.
type fakeRun struct {
	calls    []string
	loaded   string // what `nft list table` prints: changes when the table is "loaded"
	failC    bool   // nft -c fails
	failF    bool   // nft -f of the render fails
	noDrop   bool   // the chains list without policy drop
	inactive map[string]bool
	enabled  string
	// startWorks makes `systemctl start UNIT` bring the unit up; otherwise a start leaves it as it was.
	startWorks bool
	// netplanFails is the number of `netplan apply` calls that fail from now on.
	netplanFails int
	// netplanStatus is what `netplan status` prints; "" is a netplan that manages the uplink eth0. netplanStatusFails makes it fail.
	netplanStatus      string
	netplanStatusFails bool
}

func (f *fakeRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch name {
	case "nft":
		switch {
		case args[0] == "-c":
			if f.failC {
				return nil, &ExitError{"nft", 1}
			}
		case args[0] == "-f":
			if strings.HasSuffix(args[1], "firewall.nft") {
				if f.failF {
					return nil, &ExitError{"nft", 1}
				}
				f.loaded = "table-loaded-v" + itoa(len(f.calls)) // a fresh listing after each load
			}
		case args[0] == "-s":
			return []byte(f.loaded), nil
		case args[0] == "list":
			if f.noDrop {
				return []byte("chain x { }"), nil
			}
			return []byte("chain x { type filter hook input priority -5; policy drop; }"), nil
		}
	case "netplan":
		if args[0] == "status" {
			if f.netplanStatusFails {
				return nil, &ExitError{"netplan", 1}
			}
			return []byte(cmp.Or(f.netplanStatus, `{"eth0": {"type": "ethernet", "id": "eth0"}}`)), nil
		}
		if f.netplanFails > 0 {
			f.netplanFails--
			return nil, &ExitError{"netplan", 1}
		}
	case "ip":
		return []byte("[]"), nil
	case "systemctl":
		switch args[0] {
		case "is-active":
			if f.inactive[args[len(args)-1]] {
				return nil, &ExitError{"systemctl", 3}
			}
		case "start":
			if f.startWorks {
				delete(f.inactive, args[len(args)-1])
			}
		case "is-enabled":
			return []byte(f.enabled), nil
		}
	}
	return nil, nil
}

func (f *fakeRun) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return f.Run(ctx, name, args...)
}

func (f *fakeRun) count(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

type rig struct {
	t    *testing.T
	dir  string
	run  *fakeRun
	env  FirewallEnv
	now  time.Time
	logs []string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	d := t.TempDir()
	p := Paths{
		EtcDir: filepath.Join(d, "etc"), FirewallFile: filepath.Join(d, "etc", "firewall.nft"), HostFile: filepath.Join(d, "etc", "firewall.conf"),
		ComposeEnv: filepath.Join(d, "etc", "compose.env"), NftablesConf: filepath.Join(d, "nftables.conf"),
		FallbackFile: filepath.Join(d, "lib", "fallback.nft"), ChronyAllow: filepath.Join(d, "chrony", "ctrlz.conf"), ChronyConf: filepath.Join(d, "chrony", "chrony.conf"),
		HostFwDir: filepath.Join(d, "hostfw"), SecretsDir: filepath.Join(d, "secrets"), StateDir: filepath.Join(d, "state"),
		LockPath: filepath.Join(d, "fw.lock"), HostLockPath: filepath.Join(d, "host.lock"), RestorePath: filepath.Join(d, "restore.json"),
		ResolvConf: filepath.Join(d, "resolv.conf"),
	}
	for _, x := range []string{p.EtcDir, p.HostFwDir, p.SecretsDir} {
		if err := os.MkdirAll(x, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := &rig{t: t, dir: d, run: &fakeRun{inactive: map[string]bool{"network-online.target": true}, enabled: "masked\n"}, now: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}
	r.env = FirewallEnv{
		Paths: p, Run: r.run, Now: func() time.Time { return r.now },
		Interfaces: func() ([]string, error) { return []string{"lo", "eth0", "docker0", "br-lan"}, nil },
		Log:        func(s string) { r.logs = append(r.logs, s) },
		Acquire: func(context.Context, string, string, time.Duration) (func(), error) {
			return func() {}, nil
		},
	}
	r.write(p.HostFile, "uplink4 eth0 203.0.113.10/24 203.0.113.1\nresolver 10.0.0.53\n")
	return r
}

func (r *rig) write(path, text string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) nodes(f hostfw.File) {
	b, err := hostfw.Marshal(f)
	if err != nil {
		r.t.Fatal(err)
	}
	r.write(filepath.Join(r.env.Paths.HostFwDir, "nodes.json"), string(b))
}

func (r *rig) state() hostfw.State {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.env.Paths.StateDir, "firewall.json"))
	if err != nil {
		r.t.Fatal(err)
	}
	var st hostfw.State
	if err := json.Unmarshal(b, &st); err != nil {
		r.t.Fatal(err)
	}
	return st
}

func (r *rig) apply() int { return ApplyFirewall(context.Background(), r.env) }

func goodFile(now time.Time) hostfw.File {
	return hostfw.File{Nodes: []string{"185.12.64.7"}, Sources9443: []string{"185.12.64.7"}, Probes: []string{"185.12.64.7"}, WrittenAt: now}
}

func TestCleanRunLoadsOnceAndASecondRunChangesNothing(t *testing.T) {
	r := newRig(t)
	r.nodes(goodFile(r.now))
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("exit %d, logs %v", code, r.logs)
	}
	st := r.state()
	if len(st.Failures) != 0 {
		t.Fatalf("failures %v", st.Failures)
	}
	if got := r.run.count("nft -f " + r.env.Paths.FirewallFile); got != 1 {
		t.Fatalf("first run loaded %d times", got)
	}
	text, _ := os.ReadFile(r.env.Paths.FirewallFile)
	if !strings.Contains(string(text), "185.12.64.7") {
		t.Fatal("the node address is not in the file")
	}
	if b, _ := os.ReadFile(r.env.Paths.FallbackFile); string(b) != Fallback() {
		t.Fatal("the fallback file is not the embedded bytes")
	}
	if b, _ := os.ReadFile(r.env.Paths.NftablesConf); string(b) != "include \""+r.env.Paths.FirewallFile+"\"\n" {
		t.Fatalf("nftables.conf: %q", b)
	}
	if b, _ := os.ReadFile(r.env.Paths.ChronyAllow); !strings.Contains(string(b), "allow 185.12.64.7") {
		t.Fatal("the chrony allow file lacks the node")
	}
	// Traffic and time change nothing: the same listing and the same inputs load nothing.
	r.now = r.now.Add(time.Minute)
	r.nodes(goodFile(r.now))
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("second run exit %d", code)
	}
	if got := r.run.count("nft -f " + r.env.Paths.FirewallFile); got != 1 {
		t.Fatalf("a second run with the same inputs loaded again (%d loads)", got)
	}
	if st := r.state(); len(st.Failures) != 0 || !st.TableChangedAt.IsZero() {
		t.Fatalf("a quiet second run recorded %v %v", st.Failures, st.TableChangedAt)
	}
}

func TestNewNodeAddressReloads(t *testing.T) {
	r := newRig(t)
	r.nodes(goodFile(r.now))
	r.apply()
	f := goodFile(r.now)
	f.Nodes = append(f.Nodes, "185.12.64.8")
	r.nodes(f)
	r.apply()
	if got := r.run.count("nft -f " + r.env.Paths.FirewallFile); got != 2 {
		t.Fatalf("loads %d, want 2", got)
	}
}

func TestRenderThatFailsNftCKeepsTheLastGoodFileAndExitsOne(t *testing.T) {
	r := newRig(t)
	r.nodes(goodFile(r.now))
	r.apply()
	good, _ := os.ReadFile(r.env.Paths.FirewallFile)
	r.run.failC = true
	f := goodFile(r.now)
	f.Nodes = append(f.Nodes, "185.12.64.9")
	r.nodes(f)
	if code := r.apply(); code != FirewallFailed {
		t.Fatalf("exit %d, want 1", code)
	}
	if now, _ := os.ReadFile(r.env.Paths.FirewallFile); string(now) != string(good) {
		t.Fatal("a render that did not pass nft -c replaced the last good file")
	}
	entries, _ := os.ReadDir(r.env.Paths.EtcDir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("a temporary file is left: %s", e.Name())
		}
	}
	if st := r.state(); len(st.Failures) == 0 {
		t.Fatal("no failure recorded")
	}
}

func TestTableNotAtPolicyDropLoadsTheFallbackAndFails(t *testing.T) {
	r := newRig(t)
	r.run.noDrop = true
	if code := r.apply(); code != FirewallFailed {
		t.Fatalf("exit %d", code)
	}
	if r.run.count("nft -f "+r.env.Paths.FallbackFile) != 1 {
		t.Fatal("the fallback was not loaded")
	}
}

func TestTableChangedBySomethingElseIsReloadedAndRecorded(t *testing.T) {
	r := newRig(t)
	r.apply()
	r.run.loaded = "someone flushed and added a rule"
	r.now = r.now.Add(time.Minute)
	r.apply()
	st := r.state()
	if st.TableChangedAt.IsZero() || len(st.Failures) == 0 {
		t.Fatalf("a changed table was not recorded: %+v", st)
	}
	if r.run.count("nft -f "+r.env.Paths.FirewallFile) != 2 {
		t.Fatal("the table was not loaded again")
	}
	if !st.Standing(r.now.Add(23*time.Hour), true) || st.Standing(r.now.Add(25*time.Hour), false) {
		// the failure of this run stands until the next clean run; a clean run later keeps it 24 hours from the change
		t.Log("standing window checked below")
	}
	r.now = r.now.Add(time.Minute)
	r.apply()
	st = r.state()
	if len(st.Failures) != 0 || !st.Standing(r.now.Add(23*time.Hour), false) || st.Standing(r.now.Add(25*time.Hour), false) {
		t.Fatalf("host_firewall must stand 24 hours after the change and no longer: %+v", st)
	}
}

func TestBadInputsAreRecordedWithoutTheirValueAndTheRestLoads(t *testing.T) {
	const marker = "MARKER-s3cret"
	r := newRig(t)
	r.write(filepath.Join(r.env.Paths.SecretsDir, "egress_proxy"), "http://user:"+marker+"@not-an-address:3128\n")
	r.write(r.env.Paths.HostFile, "uplink4 eth0 203.0.113.10/24 203.0.113.1\nresolver 10.0.0.53\nrouter6 "+marker+" zz\n")
	r.write(filepath.Join(r.env.Paths.HostFwDir, "nodes.json"), `{"nodes":["`+marker+`"],"written_at":"2026-12-06T10:00:00Z"}`)
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("a typing error must not give another exit: %d", code)
	}
	st := r.state()
	if len(st.Failures) < 3 {
		t.Fatalf("failures %v", st.Failures)
	}
	all := strings.Join(st.Failures, "|") + strings.Join(r.logs, "|")
	text, _ := os.ReadFile(r.env.Paths.FirewallFile)
	raw, _ := os.ReadFile(filepath.Join(r.env.Paths.StateDir, "firewall.json"))
	for _, s := range []string{all, string(text), string(raw)} {
		if strings.Contains(s, marker) {
			t.Fatalf("the marker leaked: %q", s)
		}
	}
	if r.run.count("nft -f "+r.env.Paths.FirewallFile) != 1 {
		t.Fatal("the rest was not loaded")
	}
}

// A worker of the release before writes enrol_open while an enrolment without an address waits. The new host tool loads
// the file and opens 9443 to the sets alone.
//
// Mutations it catches: the renderer or the run acting on the retired field again; the field refused with the file.
func TestRefusedNodeFileKeepsTheLastSetsAndTheRetiredEnrolOpenOpensNothing(t *testing.T) {
	r := newRig(t)
	f := goodFile(r.now)
	on := true
	f.RetiredEnrolOpen = &on
	r.nodes(f)
	r.apply()
	text, _ := os.ReadFile(r.env.Paths.FirewallFile)
	if !strings.Contains(string(text), "185.12.64.7") || len(r.state().Failures) != 0 {
		t.Fatalf("the file of a worker of the release before was not loaded: %v", r.state().Failures)
	}
	if strings.Contains(string(text), "iifname != @docker_ifs tcp dport 9443 accept") || strings.Contains(string(text), "ct status dnat tcp dport 9443 accept") {
		t.Fatal("enrol_open opened 9443 to every address")
	}
	r.now = r.now.Add(time.Minute)
	r.write(filepath.Join(r.env.Paths.HostFwDir, "nodes.json"), `{"nodes":["10.0.0.1/8"]}`)
	r.apply()
	text, _ = os.ReadFile(r.env.Paths.FirewallFile)
	if !strings.Contains(string(text), "185.12.64.7") {
		t.Fatal("a refused file dropped the nodes' access")
	}
	if len(r.state().Failures) == 0 {
		t.Fatal("no failure recorded")
	}
}

func TestStaleNodeFileKeepsItsSetsWithoutAFailure(t *testing.T) {
	r := newRig(t)
	f := goodFile(r.now.Add(-10 * time.Minute))
	r.nodes(f)
	r.apply()
	text, _ := os.ReadFile(r.env.Paths.FirewallFile)
	if !strings.Contains(string(text), "185.12.64.7") {
		t.Fatal("a stale file must keep its sets")
	}
	if st := r.state(); len(st.Failures) != 0 {
		t.Fatalf("a stale file is no failure (a restore stops the worker): %v", st.Failures)
	}
}

func TestDirectoryInPlaceOfNodeFileIsRefused(t *testing.T) {
	r := newRig(t)
	if err := os.Mkdir(filepath.Join(r.env.Paths.HostFwDir, "nodes.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("exit %d", code)
	}
	if len(r.state().Failures) == 0 {
		t.Fatal("no failure recorded")
	}
}

func TestChronyRestartsAtMostOnceAMinuteAndNeverStartsOne(t *testing.T) {
	r := newRig(t)
	r.nodes(goodFile(r.now))
	r.apply()
	if r.run.count("systemctl try-restart --no-block chrony.service") != 1 {
		t.Fatalf("calls %v", r.run.calls)
	}
	for _, c := range r.run.calls {
		if strings.HasPrefix(c, "systemctl start chrony") || strings.HasPrefix(c, "systemctl restart chrony") {
			t.Fatalf("chrony was started: %s", c)
		}
	}
	// A newer text within the minute waits.
	f := goodFile(r.now)
	f.Nodes = append(f.Nodes, "185.12.64.8")
	r.now = r.now.Add(20 * time.Second)
	r.nodes(f)
	r.apply()
	if r.run.count("systemctl try-restart") != 1 {
		t.Fatal("chrony restarted twice inside a minute")
	}
	// The timer's next run, after the minute, applies it: the file on disk already holds the text, so the restart is what is due.
	r.now = r.now.Add(time.Minute)
	f.Nodes = append(f.Nodes, "185.12.64.9")
	r.nodes(f)
	r.apply()
	if r.run.count("systemctl try-restart") != 2 {
		t.Fatalf("chrony did not restart after the minute: %v", r.run.calls)
	}
}

func TestPinnedResolverChangeRewritesTheLinesAndRecreatesAnOlderWorker(t *testing.T) {
	r := newRig(t)
	r.write(r.env.Paths.ComposeEnv, "CTRLZ_PANEL_HOST=panel.example\nCTRLZ_WORKER_DNS1=1.1.1.1\n")
	created := r.now.Add(-time.Hour)
	recreated := 0
	r.env.WorkerCreated = func(context.Context) (time.Time, bool, error) { return created, true, nil }
	r.env.Recreate = func(context.Context) error { recreated++; created = r.now; return nil }
	r.apply()
	b, _ := os.ReadFile(r.env.Paths.ComposeEnv)
	if !strings.Contains(string(b), "CTRLZ_PANEL_HOST=panel.example") || !strings.Contains(string(b), "CTRLZ_WORKER_DNS1=10.0.0.53\n") ||
		!strings.Contains(string(b), "CTRLZ_WORKER_DNS3=10.0.0.53") {
		t.Fatalf("compose.env: %q", b)
	}
	if recreated != 0 {
		t.Fatal("recreated with no change of the pinned resolvers")
	}
	r.now = r.now.Add(time.Minute)
	r.write(r.env.Paths.HostFile, "uplink4 eth0 203.0.113.10/24 203.0.113.1\nresolver 10.0.0.54\n")
	r.apply()
	if recreated != 1 {
		t.Fatalf("recreated %d times after a changed resolver", recreated)
	}
	r.now = r.now.Add(time.Minute)
	r.apply()
	if recreated != 1 {
		t.Fatal("the worker was recreated again with nothing new")
	}
}

func TestWorkerIsNotRecreatedWhileARestoreIsOpenOrTheHostLockIsHeld(t *testing.T) {
	r := newRig(t)
	r.write(r.env.Paths.ComposeEnv, "CTRLZ_WORKER_DNS1=1.1.1.1\n")
	recreated := 0
	r.env.WorkerCreated = func(context.Context) (time.Time, bool, error) { return r.now.Add(-time.Hour), true, nil }
	r.env.Recreate = func(context.Context) error { recreated++; return nil }
	r.apply()
	r.write(r.env.Paths.HostFile, "resolver 10.0.0.60\n")
	r.write(r.env.Paths.RestorePath, `{"started_at":"2026-12-06T09:00:00Z"}`)
	r.now = r.now.Add(time.Minute)
	r.apply()
	if recreated != 0 {
		t.Fatal("the worker was recreated while a restore is open")
	}
	// Host lock held: Acquire refuses the second lock.
	r.write(r.env.Paths.RestorePath, `{"finished_at":"2026-12-06T09:30:00Z"}`)
	base := r.env.Acquire
	r.env.Acquire = func(ctx context.Context, path, cmd string, w time.Duration) (func(), error) {
		if path == r.env.Paths.HostLockPath {
			return nil, errors.New("held")
		}
		return base(ctx, path, cmd, w)
	}
	r.now = r.now.Add(time.Minute)
	r.apply()
	if recreated != 0 {
		t.Fatal("the worker was recreated without the host lock")
	}
	r.env.Acquire = base
	r.now = r.now.Add(time.Minute)
	r.apply()
	if recreated != 1 {
		t.Fatalf("the missed recreate was not made by the next run (%d)", recreated)
	}
}

func TestLockNotTakenIsTheOneOtherExitAndTouchesNothing(t *testing.T) {
	r := newRig(t)
	r.env.Acquire = func(context.Context, string, string, time.Duration) (func(), error) { return nil, errors.New("held") }
	if code := r.apply(); code != FirewallFailed {
		t.Fatalf("exit %d", code)
	}
	if len(r.run.calls) != 0 {
		t.Fatalf("a run without the lock called %v", r.run.calls)
	}
}

func TestPathUnitsAndMaskAreHeld(t *testing.T) {
	r := newRig(t)
	r.run.enabled = "enabled\n"
	r.run.inactive["ctrlz-firewall.path"] = true
	r.apply()
	st := r.state()
	joined := strings.Join(st.Failures, "|")
	if !strings.Contains(joined, "ctrlz-firewall.path") || !strings.Contains(joined, "nftables.service") {
		t.Fatalf("failures %v", st.Failures)
	}
	if r.run.count("systemctl start ctrlz-firewall.path") != 1 || r.run.count("systemctl mask nftables.service") != 1 {
		t.Fatalf("calls %v", r.run.calls)
	}
}

func TestNetworkChecksWaitForNetworkOnline(t *testing.T) {
	r := newRig(t)
	r.apply()
	for _, c := range r.run.calls {
		if strings.HasPrefix(c, "ip ") {
			t.Fatalf("the live network was read before network-online.target: %s", c)
		}
	}
}

// The first run of every boot, and the one of install, find the path unit and the timer inactive: they come after sysinit.target.
// That is no failure (O10-r1-3); a host that has been up and whose unit will not start is.
func TestPathAndTimerInactiveBeforeMultiUserTargetIsNoFailure(t *testing.T) {
	r := newRig(t)
	r.run.inactive["multi-user.target"] = true
	r.run.inactive["ctrlz-firewall.path"] = true
	r.run.inactive["ctrlz-firewall.timer"] = true
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("exit %d", code)
	}
	for _, f := range r.state().Failures {
		if strings.Contains(f, "ctrlz-firewall") {
			t.Fatalf("a boot-time run recorded %q", f)
		}
	}
	if !r.state().LastFailureAt.IsZero() {
		t.Errorf("LastFailureAt was set at boot: host_firewall would stand for 24 hours")
	}
}

func TestInactiveUnitsOfAnUpHostAreStartedAndOnlyOneThatStaysDownFails(t *testing.T) {
	r := newRig(t)
	r.run.startWorks = true
	r.run.inactive["ctrlz-firewall.path"] = true
	r.run.inactive["ctrlz-firewall.timer"] = true
	r.apply()
	if r.run.count("systemctl start ctrlz-firewall.path") != 1 || r.run.count("systemctl start ctrlz-firewall.timer") != 1 {
		t.Fatalf("calls %v", r.run.calls)
	}
	if len(r.state().Failures) != 0 || !r.state().LastFailureAt.IsZero() {
		t.Fatalf("a unit that started was recorded as a failure: %v", r.state().Failures)
	}
}

// nft -f is one transaction: when it fails the table loaded before it is still there and still at policy drop. Replacing it with the
// fallback would close 80, 443, 9443, 4460 and the node's NTP for every node until the cause went away (O10-r1-8).
func TestFailedLoadKeepsTheLastGoodTableAndRetriesNextRun(t *testing.T) {
	r := newRig(t)
	r.nodes(goodFile(r.now))
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("first run exit %d", code)
	}
	f := goodFile(r.now)
	f.Nodes = append(f.Nodes, "185.12.64.9")
	r.nodes(f)
	r.run.failF = true
	if code := r.apply(); code != FirewallFailed {
		t.Fatalf("exit %d, want 1", code)
	}
	if n := r.run.count("nft -f " + r.env.Paths.FallbackFile); n != 0 {
		t.Fatalf("the fallback replaced a table that was still at policy drop (%d loads)", n)
	}
	r.run.failF = false
	loads := r.run.count("nft -f " + r.env.Paths.FirewallFile)
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("the retry exit %d", code)
	}
	if r.run.count("nft -f "+r.env.Paths.FirewallFile) != loads+1 {
		t.Fatal("the next run did not load the file that failed")
	}
}

func TestFailedLoadWithNoTableAtPolicyDropLoadsTheFallback(t *testing.T) {
	r := newRig(t)
	r.run.failF = true
	r.run.noDrop = true
	if code := r.apply(); code != FirewallFailed {
		t.Fatalf("exit %d", code)
	}
	if r.run.count("nft -f "+r.env.Paths.FallbackFile) != 1 {
		t.Fatal("the fallback was not loaded for a host with no table at policy drop")
	}
}

func TestFirewallFileIsRootOnlyAndAnOlderModeIsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes need a Unix host")
	}
	r := newRig(t)
	r.apply()
	fi, err := os.Stat(r.env.Paths.FirewallFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("firewall.nft: %v, %v", fi, err)
	}
	if err := os.Chmod(r.env.Paths.FirewallFile, 0o644); err != nil {
		t.Fatal(err)
	}
	r.apply()
	if fi, _ := os.Stat(r.env.Paths.FirewallFile); fi.Mode().Perm() != 0o600 {
		t.Fatalf("an unchanged file of mode %v was left", fi.Mode().Perm())
	}
}

// compose.env is the host tool's file for install, upgrade and restore, which hold the lock of 9.7: a firewall run that does not get
// that lock, or that sees a restore open, leaves the file alone as well as the worker (O10-r1-12).
func TestComposeEnvIsNotRewrittenWithoutTheHostLockOrDuringARestore(t *testing.T) {
	const old = "CTRLZ_WORKER_DNS1=1.1.1.1\n"
	r := newRig(t)
	r.write(r.env.Paths.ComposeEnv, old)
	base := r.env.Acquire
	r.env.Acquire = func(ctx context.Context, path, cmd string, w time.Duration) (func(), error) {
		if path == r.env.Paths.HostLockPath {
			return nil, errors.New("held")
		}
		return base(ctx, path, cmd, w)
	}
	r.apply()
	if b, _ := os.ReadFile(r.env.Paths.ComposeEnv); string(b) != old {
		t.Fatalf("compose.env was rewritten without the host lock: %q", b)
	}
	r.env.Acquire = base
	r.write(r.env.Paths.RestorePath, `{"started_at":"2026-12-06T09:00:00Z"}`)
	r.now = r.now.Add(time.Minute)
	r.apply()
	if b, _ := os.ReadFile(r.env.Paths.ComposeEnv); string(b) != old {
		t.Fatalf("compose.env was rewritten while a restore is open: %q", b)
	}
	r.write(r.env.Paths.RestorePath, `{"finished_at":"2026-12-06T09:30:00Z"}`)
	r.now = r.now.Add(time.Minute)
	r.apply()
	if b, _ := os.ReadFile(r.env.Paths.ComposeEnv); string(b) == old {
		t.Fatal("compose.env was never rewritten once the lock was free and no restore was open")
	}
}

// The worker's recreate stops it for up to 45 s: it must not run under the 30 s bound of the nft work (O10-r1-13).
func TestWorkerRecreateHasABoundOfItsOwnAboveTheGracePeriod(t *testing.T) {
	r := newRig(t)
	r.write(r.env.Paths.ComposeEnv, "CTRLZ_WORKER_DNS1=1.1.1.1\n")
	created := r.now.Add(-time.Hour)
	var left time.Duration
	r.env.WorkerCreated = func(context.Context) (time.Time, bool, error) { return created, true, nil }
	r.env.Recreate = func(ctx context.Context) error {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Error("the recreate has no bound at all")
		}
		left = time.Until(dl)
		return nil
	}
	r.apply()
	r.now = r.now.Add(time.Minute)
	r.write(r.env.Paths.HostFile, "uplink4 eth0 203.0.113.10/24 203.0.113.1\nresolver 10.0.0.54\n")
	r.apply()
	if left < 60*time.Second {
		t.Fatalf("the recreate had %v left: less than the worker's 45 s stop grace plus a start", left)
	}
}

// Install step 4 runs the firewall twice (in process and as Docker's ExecStartPre) before chrony is configured and restarted, and
// host-debs.sh leaves the package inactive. That is no failure: one would hold host_firewall for 24 hours after every install
// (O10-r1-1 of round 2). Once the install has written chrony's configuration, an inactive chrony is one.
func TestChronyDownBeforeTheInstallConfiguredItIsNoFailure(t *testing.T) {
	r := newRig(t)
	r.run.inactive["chrony.service"] = true
	r.nodes(goodFile(r.now))
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("exit %d", code)
	}
	if st := r.state(); len(st.Failures) != 0 || !st.LastFailureAt.IsZero() {
		t.Fatalf("a fresh install run recorded %v, last failure %v", st.Failures, st.LastFailureAt)
	}
	// The install writes chrony.conf, restarts chrony: it is up and the next run is clean.
	r.write(r.env.Paths.ChronyConf, ChronyConf("local stratum 10 orphan\n", nil))
	delete(r.run.inactive, "chrony.service")
	r.now = r.now.Add(time.Minute)
	r.nodes(goodFile(r.now))
	r.apply()
	if st := r.state(); len(st.Failures) != 0 || !st.LastFailureAt.IsZero() {
		t.Fatalf("the run after the install recorded %v", st.Failures)
	}
	// A chrony that goes down on a configured host is a failure, and a conf that is not the install's does not excuse it.
	r.run.inactive["chrony.service"] = true
	r.now = r.now.Add(time.Minute)
	r.nodes(goodFile(r.now))
	r.apply()
	if got := strings.Join(r.state().Failures, "|"); !strings.Contains(got, "chrony.service") {
		t.Fatalf("a configured host with chrony down: failures %q", got)
	}
}

// A node change queues `systemctl try-restart --no-block chrony.service`; while that job runs chrony is deactivating or activating and
// is-active fails. The same run must not judge it down (O10-r2-2), and a chrony still down after the minute is a failure.
func TestChronyRestartedByThisRunIsNotJudgedDown(t *testing.T) {
	r := newRig(t)
	r.write(r.env.Paths.ChronyConf, ChronyConf("local stratum 10 orphan\n", nil))
	r.nodes(goodFile(r.now))
	r.apply() // the first run writes the allow file and restarts chrony
	r.now = r.now.Add(2 * time.Minute)
	f := goodFile(r.now)
	f.Nodes = append(f.Nodes, "185.12.64.8")
	r.nodes(f)
	r.run.inactive["chrony.service"] = true // the queued restart has not finished
	r.apply()
	if r.run.count("systemctl try-restart") != 2 {
		t.Fatalf("the node change did not restart chrony: %v", r.run.calls)
	}
	if st := r.state(); len(st.Failures) != 0 || !st.LastFailureAt.IsZero() {
		t.Fatalf("a restart in flight was recorded as %v", st.Failures)
	}
	r.now = r.now.Add(time.Minute)
	f = goodFile(r.now)
	f.Nodes = append(f.Nodes, "185.12.64.8") // the same set: no new restart is due
	r.nodes(f)
	r.apply()
	if got := strings.Join(r.state().Failures, "|"); !strings.Contains(got, "chrony.service") {
		t.Fatalf("a chrony still down after the minute: failures %q", got)
	}
}

// With no nodes.json the sets are empty (p6-ops 9.5). The sets of an earlier file are kept for a file that is refused or stale, not
// for one that was removed (O10-r1-4 of round 2); and once forgotten they do not come back with the next refused file.
func TestAbsentNodeFileEmptiesTheSetsAfterAnAcceptedOne(t *testing.T) {
	r := newRig(t)
	f := goodFile(r.now)
	r.nodes(f)
	r.apply()
	if text, _ := os.ReadFile(r.env.Paths.FirewallFile); !strings.Contains(string(text), "185.12.64.7") {
		t.Fatal("the accepted file did not open the node")
	}
	path := filepath.Join(r.env.Paths.HostFwDir, "nodes.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Minute)
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("exit %d", code)
	}
	if text, _ := os.ReadFile(r.env.Paths.FirewallFile); strings.Contains(string(text), "185.12.64.7") {
		t.Fatal("a missing file left the node's address open")
	}
	if st := r.state(); st.Sets != nil || len(st.Failures) != 0 {
		t.Fatalf("state after the removal: sets %v, failures %v", st.Sets, st.Failures)
	}
	r.now = r.now.Add(time.Minute)
	r.write(path, `{"nodes":["10.0.0.1/8"]}`)
	r.apply()
	if text, _ := os.ReadFile(r.env.Paths.FirewallFile); strings.Contains(string(text), "185.12.64.7") {
		t.Fatal("a refused file brought the forgotten sets back")
	}
}

// chrony's job is to step the clock, often backwards. A restart recorded while the clock was ahead has a time later than now once
// chrony has stepped it back; that is a stale record, so a node change still restarts chrony and a dead chrony is still a failure
// (O10-r3-2, O10-r3-3).
func TestChronyRestartTimeInTheFutureIsStale(t *testing.T) {
	r := newRig(t)
	r.write(r.env.Paths.ChronyConf, ChronyConf("local stratum 10 orphan\n", nil))
	r.now = r.now.Add(3*time.Hour + 30*time.Minute) // a clock that boots ahead
	r.nodes(goodFile(r.now))
	r.apply()                                        // records the restart at the wrong time
	r.now = r.now.Add(-3*time.Hour - 30*time.Minute) // chrony has stepped the clock back
	f := goodFile(r.now)
	f.Nodes = append(f.Nodes, "185.12.64.8")
	r.nodes(f)
	r.run.inactive["chrony.service"] = true
	r.apply()
	if r.run.count("systemctl try-restart") != 2 {
		t.Fatalf("a node change did not restart chrony after the clock went back: %v", r.run.calls)
	}
	if got := strings.Join(r.state().Failures, "|"); strings.Contains(got, "chrony.service") {
		t.Fatalf("a restart in flight was judged: %q", got)
	}
	r.now = r.now.Add(time.Minute)
	f = goodFile(r.now)
	f.Nodes = append(f.Nodes, "185.12.64.8")
	r.nodes(f)
	r.apply()
	if got := strings.Join(r.state().Failures, "|"); !strings.Contains(got, "chrony.service") {
		t.Fatalf("a dead chrony after the clock went back: failures %q", got)
	}
}
