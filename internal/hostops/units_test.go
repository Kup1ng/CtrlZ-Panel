package hostops

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

const unitsDir = "../../deploy/host/units"

func unit(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(unitsDir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// lines are the directive lines of a unit (comments dropped).
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func has(t *testing.T, name, directive string) {
	t.Helper()
	for _, l := range lines(unit(t, name)) {
		if l == directive {
			return
		}
	}
	t.Errorf("%s lacks %q", name, directive)
}

func lacks(t *testing.T, name, prefix string) {
	t.Helper()
	for _, l := range lines(unit(t, name)) {
		if strings.HasPrefix(l, prefix) {
			t.Errorf("%s holds %q", name, l)
		}
	}
}

func TestEveryRequiredUnitIsInTheTreeAndNothingElseIs(t *testing.T) {
	want := map[string]bool{}
	for _, u := range release.RequiredUnits() {
		want[u] = true
		if !UnitNameOK(u) {
			t.Errorf("%s is not a name ApplyHost writes", u)
		}
		unit(t, u)
	}
	got, err := readUnits(unitsDir)
	if err != nil {
		t.Fatal(err)
	}
	for n := range got {
		if !want[n] {
			t.Errorf("host/units holds %s, which release.RequiredUnits does not list", n)
		}
	}
}

func TestFirewallUnitsHoldTheRulesOf95(t *testing.T) {
	has(t, "ctrlz-firewall.path", "TriggerLimitIntervalSec=0")
	has(t, "ctrlz-firewall.path", "PathChanged=/srv/ctrlz/hostfw/nodes.json")
	has(t, "ctrlz-firewall.service", "Type=oneshot")
	has(t, "ctrlz-firewall.service", "StartLimitIntervalSec=0")
	has(t, "ctrlz-firewall.service", "TimeoutStartSec=150")
	has(t, "ctrlz-firewall.service", "DefaultDependencies=no")
	has(t, "ctrlz-firewall.service", "WantedBy=sysinit.target")
	has(t, "ctrlz-firewall.service", "ExecStart=/usr/local/sbin/ctrlz firewall apply")
	lacks(t, "ctrlz-firewall.service", "RemainAfterExit")
	lacks(t, "ctrlz-firewall.service", "ExecStop")
	has(t, "ctrlz-firewall.timer", "OnUnitActiveSec=1min")

	boot := "ctrlz-firewall-boot.service"
	has(t, boot, "RemainAfterExit=yes")
	has(t, boot, "Before=ctrlz-firewall.service network-pre.target")
	has(t, boot, "DefaultDependencies=no")
	has(t, boot, "WantedBy=sysinit.target")
	has(t, boot, "ExecStart=-/usr/sbin/nft -f "+DefaultHostPaths().FallbackFile)
	has(t, boot, "ExecStart=-/usr/sbin/nft -f "+DefaultPaths().FirewallFile)
	var post string
	for _, l := range lines(unit(t, boot)) {
		if strings.HasPrefix(l, "ExecStartPost=") {
			post = l
		}
	}
	for _, need := range []string{"policy drop", "list chain inet ctrlz_panel input", "list chain inet ctrlz_panel forward", "firewall-fallback.nft"} {
		if !strings.Contains(post, need) {
			t.Errorf("the boot check lacks %q", need)
		}
	}
	// It runs no part of the tool: a tool that is missing or crashes must still leave a table loaded.
	for _, l := range lines(unit(t, boot)) {
		if strings.Contains(l, "/usr/local/sbin/ctrlz") {
			t.Errorf("the boot unit runs the tool: %s", l)
		}
	}
	lacks(t, boot, "ExecStop")

	drop := "docker.service.d/ctrlz-firewall.conf"
	has(t, drop, "ExecStartPre=/usr/local/sbin/ctrlz firewall apply")
	has(t, drop, "Wants=ctrlz-firewall.service")
	has(t, drop, "After=ctrlz-firewall.service")
	lacks(t, drop, "Requires=")
}

func TestPanelUnitSkipsWhileARestoreIsOpen(t *testing.T) {
	has(t, "ctrlz-panel.service", "ExecCondition=/usr/local/sbin/ctrlz restore-closed")
	has(t, "ctrlz-panel.service", "WantedBy=multi-user.target")
}

type recRun struct{ calls []string }

func (r *recRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return nil, nil
}

func TestApplyHostWritesExactlyTheReleasesUnitsAndRemovesOnlyOldOnes(t *testing.T) {
	d := t.TempDir()
	host := filepath.Join(d, "host")
	copyTree(t, unitsDir, filepath.Join(host, "units"))
	if err := os.WriteFile(filepath.Join(host, "ctrlz"), []byte("tool-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	hp := HostPaths{Tool: filepath.Join(d, "sbin", "ctrlz"), SystemdDir: filepath.Join(d, "systemd"), FallbackFile: filepath.Join(d, "lib", "fb.nft"), StateDir: filepath.Join(d, "state")}
	// A unit nobody of ours wrote stays.
	if err := os.MkdirAll(hp.SystemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(hp.SystemdDir, "ctrlz-acme-renew.service")
	if err := os.WriteFile(mine, []byte("stopgap"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := &recRun{}
	apply := func(panel bool) {
		t.Helper()
		if err := ApplyHost(context.Background(), ApplyHostInput{HostDir: host, Paths: hp, Run: wrapRun{run}, Panel: panel}); err != nil {
			t.Fatal(err)
		}
	}
	apply(true)
	if b, _ := os.ReadFile(hp.Tool); string(b) != "tool-v1" {
		t.Fatal("tool not written")
	}
	if b, _ := os.ReadFile(hp.FallbackFile); string(b) != Fallback() {
		t.Fatal("the fallback is not the embedded bytes")
	}
	if _, err := os.Stat(filepath.Join(hp.SystemdDir, "docker.service.d", "ctrlz-firewall.conf")); err != nil {
		t.Fatal("the drop-in is not under its directory")
	}
	if !strings.Contains(strings.Join(run.calls, "|"), "systemctl enable ctrlz-panel.service") || !strings.Contains(strings.Join(run.calls, "|"), "systemctl enable ctrlz-firewall.path") {
		t.Fatalf("calls %v", run.calls)
	}
	// Nothing else starts the cert-apply timer: enabled alone it stays inactive until the next reboot (O10-r1-2 of round 2).
	if !strings.Contains(strings.Join(run.calls, "|"), "systemctl enable --now ctrlz-cert-apply.timer") {
		t.Fatalf("the cert-apply timer is not started: %v", run.calls)
	}
	if strings.Contains(strings.Join(run.calls, "|"), "--now ctrlz-panel.service") || strings.Contains(strings.Join(run.calls, "|"), "--now ctrlz-firewall") {
		t.Fatalf("a unit that is started elsewhere was started by ApplyHost: %v", run.calls)
	}
	// A newer release without the cert-apply timer: only what ApplyHost wrote and the release lacks goes.
	if err := os.Remove(filepath.Join(host, "units", "ctrlz-cert-apply.timer")); err != nil {
		t.Fatal(err)
	}
	n := len(run.calls)
	apply(false)
	if _, err := os.Stat(filepath.Join(hp.SystemdDir, "ctrlz-cert-apply.timer")); !os.IsNotExist(err) {
		t.Fatal("a unit the release no longer has stayed")
	}
	if _, err := os.Stat(mine); err != nil {
		t.Fatal("a unit ApplyHost never wrote was removed")
	}
	if strings.Contains(strings.Join(run.calls[n:], "|"), "enable ctrlz-panel.service") {
		t.Fatal("a restore install enabled ctrlz-panel.service")
	}
}

func TestApplyHostRefusesAUnitNameOutsideItsPattern(t *testing.T) {
	d := t.TempDir()
	host := filepath.Join(d, "host")
	for _, n := range []string{"evil.service", "../x.service", "docker.service.d/other.conf"} {
		_ = os.RemoveAll(host)
		p := filepath.Join(host, "units", filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			continue
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			continue
		}
		if _, err := readUnits(filepath.Join(host, "units")); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

type wrapRun struct{ r *recRun }

func (w wrapRun) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return w.r.Run(ctx, name, args...)
}
func (w wrapRun) RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	return w.r.Run(ctx, name, args...)
}

// Step 2 unpacks every file of the release with mode 0644, because ReadArchive gives the writer no mode. A unit that names a file of
// the release as the program therefore fails with status 203/EXEC (O10-r1-9, the cert-apply timer); a script runs as an argument of
// /bin/sh. The tool and the system programs are outside the release and are executable.
func TestNoUnitRunsAFileOfTheReleaseByItsName(t *testing.T) {
	got, err := readUnits(unitsDir)
	if err != nil {
		t.Fatal(err)
	}
	execs := 0
	for name, b := range got {
		for _, l := range lines(string(b)) {
			key, val, ok := strings.Cut(l, "=")
			if !ok || (key != "ExecStart" && key != "ExecStartPre" && key != "ExecStartPost" && key != "ExecStop" && key != "ExecReload" && key != "ExecCondition") {
				continue
			}
			execs++
			prog, _, _ := strings.Cut(strings.TrimLeft(val, "-+!@:"), " ")
			if !strings.HasPrefix(prog, "/") {
				t.Errorf("%s: %s names a program with no absolute path", name, l)
			}
			if strings.HasPrefix(prog, "/opt/ctrlz/") {
				t.Errorf("%s: %s runs a file of the release by its own name; the unpacked file is not executable: start it as `/bin/sh <script>`", name, l)
			}
		}
	}
	if execs < 6 {
		t.Fatalf("the test read %d Exec lines of the tree: it no longer reads them", execs)
	}
}

// The runs that judge or date copies by the clock start after time-sync.target, by ordering alone (T407-backup-S4). Mutations: the target
// is dropped from After=; a requirement on it is added, so that a panel with no time source stops backing up.
func TestBackupUnitsThatTrustTheClockWaitForTimeSync(t *testing.T) {
	for _, name := range []string{"ctrlz-backup-base.service", "ctrlz-backup-nightly.service"} {
		has(t, name, "After=docker.service ctrlz-panel.service time-sync.target")
		lacks(t, name, "Wants=time-sync.target")
		lacks(t, name, "Requires=")
		lacks(t, name, "BindsTo=")
	}
}
