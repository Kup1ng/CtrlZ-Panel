package hostops

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// scheduled is the table of p7-admin-ops 9.1: each backup run, the time its timer fires, and whether it is one of the daily runs.
func scheduled() []struct {
	run, when string
	daily     bool
} {
	return []struct {
		run, when string
		daily     bool
	}{
		{"wal", "*-*-* *:*:00", false},
		{"base", "*-*-* 01:30:00 Asia/Tehran", true},
		{"clickhouse", "*-*-* 04:30:00 Asia/Tehran", true},
		{"nightly", "*-*-* 03:00:00 Asia/Tehran", true},
	}
}

// Mutation: a wrong time or no time zone on a timer, a daily timer without Persistent= (a server that was off at 01:30 takes no base
// that day), a unit without --timer (it gives up on the host lock after ten seconds and fails on a panel with no `backup init`), a
// restore condition on the wal unit (no segment is archived while a restore is open), or a minute unit that starts Docker.
func TestBackupUnitsHoldTheScheduleOf91(t *testing.T) {
	for _, s := range scheduled() {
		svc, timer := "ctrlz-backup-"+s.run+".service", "ctrlz-backup-"+s.run+".timer"
		has(t, timer, "OnCalendar="+s.when)
		has(t, timer, "Unit="+svc)
		has(t, timer, "WantedBy=timers.target")
		has(t, svc, "Type=oneshot")
		has(t, svc, "ExecStart=/usr/local/sbin/ctrlz backup run "+s.run+" --timer")
		lacks(t, svc, "RemainAfterExit")
		lacks(t, svc, "Requires=")
		if s.daily {
			has(t, timer, "Persistent=true")
			has(t, svc, "ExecCondition=/usr/local/sbin/ctrlz restore-closed")
		} else {
			lacks(t, svc, "ExecCondition")
		}
	}
}

// releaseHost is host/ of an unpacked release: the tool beside units/.
func releaseHost(t *testing.T, tool string) string {
	t.Helper()
	host := filepath.Join(t.TempDir(), "host")
	copyTree(t, unitsDir, filepath.Join(host, "units"))
	if err := os.WriteFile(filepath.Join(host, "ctrlz"), []byte(tool), 0o755); err != nil {
		t.Fatal(err)
	}
	return host
}

func scratchHostPaths(t *testing.T) HostPaths {
	t.Helper()
	d := t.TempDir()
	return HostPaths{
		Tool: filepath.Join(d, "sbin", "ctrlz"), SystemdDir: filepath.Join(d, "systemd"), FallbackFile: filepath.Join(d, "lib", "fb.nft"),
		StateDir: filepath.Join(d, "state"), OpsDir: filepath.Join(d, "ops"),
	}
}

func wantTimersRunning(t *testing.T, calls []string) {
	t.Helper()
	reload := slices.Index(calls, "systemctl daemon-reload")
	for _, s := range scheduled() {
		want := "systemctl enable --now ctrlz-backup-" + s.run + ".timer"
		if i := slices.Index(calls, want); i < 0 || i < reload {
			t.Errorf("%q is not made after the reload: %v", want, calls)
		}
		for _, c := range calls {
			if strings.HasSuffix(c, "ctrlz-backup-"+s.run+".service") {
				t.Errorf("a backup service is enabled or started itself: %q", c)
			}
		}
	}
}

// X6 (p7-admin-ops 13): every timer of 9.1 is enabled after an install. ApplyHost is what step 4 of `install` calls, with Panel false
// for `install --restore`, whose host needs its backups as soon as the restore ends.
//
// Mutation: enabling from a fixed list that lacks a backup timer, `enable` without --now (no backup until the next reboot), or not
// making /var/lib/ctrlz-ops (the minute run cannot take its catalog lock and writes an error every time).
func TestX6EveryBackupTimerIsEnabledAfterInstall(t *testing.T) {
	for _, panel := range []bool{true, false} {
		hp := scratchHostPaths(t)
		run := &recRun{}
		if err := ApplyHost(context.Background(), ApplyHostInput{HostDir: releaseHost(t, "tool"), Paths: hp, Run: wrapRun{run}, Panel: panel}); err != nil {
			t.Fatal(err)
		}
		wantTimersRunning(t, run.calls)
		fi, err := os.Stat(hp.OpsDir)
		if err != nil || !fi.IsDir() {
			t.Fatalf("the state directory of the backups was not made: %v", err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Errorf("the state directory has mode %04o", fi.Mode().Perm())
		}
	}
}

// `ctrlz upgrade` runs the ApplyHost of the tool in use over the files of the new release, so a timer only the new release knows has
// to be enabled all the same. Mutation: enableUnits naming its timers instead of reading them from the release.
func TestApplyHostEnablesATimerThisToolDoesNotKnow(t *testing.T) {
	host := releaseHost(t, "tool")
	for name, body := range map[string]string{
		"ctrlz-later.service": "[Service]\nType=oneshot\nExecStart=/bin/true\n",
		"ctrlz-later.timer":   "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n",
	} {
		if err := os.WriteFile(filepath.Join(host, "units", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := &recRun{}
	if err := ApplyHost(context.Background(), ApplyHostInput{HostDir: host, Paths: scratchHostPaths(t), Run: wrapRun{run}, Panel: true}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(run.calls, "systemctl enable --now ctrlz-later.timer") {
		t.Fatalf("the new timer is not running: %v", run.calls)
	}
}

// systemctlRun records the systemctl calls of an upgrade and hands every other program to the kit's runner.
type systemctlRun struct {
	Runner
	calls []string
}

func (r *systemctlRun) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" {
		r.calls = append(r.calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	return r.Runner.Run(ctx, name, args...)
}

// X6: every timer of 9.1 is enabled after an upgrade, and the tool they run is the newer release's. The whole upgrade runs with the
// real ApplyHost over a host that an older release, one with no backup units, was applied to.
//
// Mutation: an upgrade that skips ApplyHost or passes it the release in use, or an enable list without the backup timers.
func TestX6EveryBackupTimerIsEnabledAfterAnUpgrade(t *testing.T) {
	k := newUpKit(t)
	hp := scratchHostPaths(t)
	older := releaseHost(t, "tool-26.11.0")
	for _, s := range scheduled() {
		for _, suffix := range []string{".service", ".timer"} {
			if err := os.Remove(filepath.Join(older, "units", "ctrlz-backup-"+s.run+suffix)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := ApplyHost(context.Background(), ApplyHostInput{HostDir: older, Paths: hp, Run: wrapRun{&recRun{}}, Panel: true}); err != nil {
		t.Fatal(err)
	}
	units, err := readUnits(unitsDir)
	if err != nil {
		t.Fatal(err)
	}
	files := upFiles(k.tk, "26.12.0", "26.11.0", 178, true)
	files["host/ctrlz"] = "tool-26.12.0"
	for n, b := range units {
		files["host/units/"+n] = string(b)
	}
	k.archive = k.tk.k.releaseArchiveAt(t, files, installNow.Add(-2*time.Hour), 1)
	run := &systemctlRun{Runner: k.env.Run}
	k.env.Run, k.env.Paths, k.env.ApplyHost = run, hp, nil
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	wantTimersRunning(t, run.calls)
	if b, _ := os.ReadFile(hp.Tool); string(b) != "tool-26.12.0" {
		t.Errorf("the tool the timers run is %q, not the newer release's", b)
	}
	for _, s := range scheduled() {
		if _, err := os.Stat(filepath.Join(hp.SystemdDir, "ctrlz-backup-"+s.run+".timer")); err != nil {
			t.Errorf("the %s timer was not written: %v", s.run, err)
		}
	}
}

// The unit files are read by systemd and not by this package, so systemd judges them: its parser over every unit and every calendar
// expression. The tool is not installed where this runs, so the copies name /bin/true in its place.
//
// Mutation: a misspelt time zone or directive (systemd drops the line with a warning and the timer never fires), or a timer whose
// service is missing.
func TestHostUnitsPassSystemdAnalyze(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd-analyze is Linux's")
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		// A skip on the runner would read as a pass of the one check that is not a fake.
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal("no systemd-analyze on the runner")
		}
		t.Skip("no systemd-analyze on this machine")
	}
	units, err := readUnits(unitsDir)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var paths []string
	stand := strings.NewReplacer("/usr/local/sbin/ctrlz", "/bin/true", "/usr/sbin/nft", "/bin/true")
	for n, b := range units {
		if !strings.HasPrefix(n, "ctrlz-backup-") && !strings.HasPrefix(n, "ctrlz-firewall") {
			continue
		}
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(stand.Replace(string(b))), 0o644); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	if want := 2*len(scheduled()) + 4; len(paths) != want {
		t.Fatalf("%d units read, want %d: a service and a timer for each of the %d backup runs, and the four of the firewall", len(paths), want, len(scheduled()))
	}
	slices.Sort(paths)
	out, err := exec.Command("systemd-analyze", append([]string{"verify", "--man=no", "--recursive-errors=no"}, paths...)...).CombinedOutput()
	if err != nil {
		t.Errorf("systemd-analyze verify: %v\n%s", err, out)
	}
	// A directive or a value systemd cannot read is a warning that leaves the exit code 0.
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, dir) || strings.Contains(l, "ctrlz-backup-") || strings.Contains(l, "ctrlz-firewall") {
			t.Errorf("systemd says: %s", l)
		}
	}
	for _, s := range scheduled() {
		if out, err := exec.Command("systemd-analyze", "calendar", s.when).CombinedOutput(); err != nil {
			t.Errorf("systemd-analyze calendar %q: %v\n%s", s.when, err, out)
		}
	}
}

// systemd itself orders the firewall's units in one boot with a unit that stands where cloud-init.service does (after the network, before
// sysinit.target), and finds no cycle; with the path unit as it was it finds the one of GitHub run 51702224912. The rule of unitorder_test.go is
// this package's reading of systemd's manual, and this test is what says the reading is right. verify starts nothing.
func TestSystemdFindsNoCycleInTheFirewallUnits(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd-analyze is Linux's")
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal("no systemd-analyze on the runner")
		}
		t.Skip("no systemd-analyze on this machine")
	}
	units, err := readUnits(unitsDir)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(path string) string {
		dir := t.TempDir()
		files := map[string]string{
			"ctrlz-verify-cloud.service": "[Unit]\nDefaultDependencies=no\nAfter=network-pre.target\nBefore=sysinit.target\n[Service]\nType=oneshot\nExecStart=/bin/true\n",
			"ctrlz-verify-boot.target": "[Unit]\nWants=sysinit.target network-pre.target ctrlz-verify-cloud.service ctrlz-firewall-boot.service ctrlz-firewall.service " +
				"ctrlz-firewall.path ctrlz-firewall.timer\n",
		}
		for n, b := range units {
			if strings.HasPrefix(n, "ctrlz-firewall") {
				files[n] = strings.NewReplacer("/usr/local/sbin/ctrlz", "/bin/true", "/usr/sbin/nft", "/bin/true").Replace(string(b))
			}
		}
		files["ctrlz-firewall.path"] = path
		for n, text := range files {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// recursive-errors=yes and not no: under no, systemd loads no dependency at all, so there is no order to judge (GitHub run
		// 51734842875). Its exit code then speaks for the runner's own units too, so only the lines are read; it is kept for the message.
		out, err := exec.Command("systemd-analyze", "verify", "--man=no", "--recursive-errors=yes", filepath.Join(dir, "ctrlz-verify-boot.target")).CombinedOutput()
		return fmt.Sprintf("%s(systemd-analyze: %v)\n", out, err)
	}
	// systemd names every unit of a cycle in a line of its own: "Found ordering cycle on X/start", then "Found dependency on Y/start".
	ours := func(out string) bool {
		for _, l := range strings.Split(out, "\n") {
			if _, unit, ok := strings.Cut(l, "Found "); ok && strings.Contains(unit, "ctrlz-firewall") {
				return true
			}
		}
		return false
	}
	path := string(units["ctrlz-firewall.path"])
	if out := verify(path); ours(out) {
		t.Errorf("systemd finds a cycle in the units:\n%s", out)
	}
	if out := verify(strings.Replace(path, "\nDefaultDependencies=no\n", "\n", 1)); !ours(out) {
		t.Errorf("systemd finds no cycle in the path unit as it was, so this test proves nothing:\n%s", out)
	}
}
