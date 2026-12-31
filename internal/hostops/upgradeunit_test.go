package hostops

// The unit of a run (p7-admin-ops 10.11.3): its text, and the calls that put it in place. What systemd makes of the text is judged on a
// real one by internal/hostexec.

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The text is what makes a run go on: every line of it is a guard.
// Mutations: Restart=no or always, a deadline that cuts a migration, no [Install] (no start at a boot), a start limit inside the counted
// tries, or anything of the run in the unit.
func TestRenderUpgradeUnit(t *testing.T) {
	text := RenderUpgradeUnit("/var/lib/ctrlz-host/upgrade/ctrlz", "/var/lib/ctrlz-ops/upgrade.log")
	want := []string{
		"After=docker.service ctrlz-panel.service", "Type=exec", "ExecStart=/var/lib/ctrlz-host/upgrade/ctrlz upgrade --job", "Restart=on-failure",
		"RestartSec=10", "RestartSteps=4", "RestartMaxDelaySec=120", "KillMode=mixed", "StandardOutput=append:/var/lib/ctrlz-ops/upgrade.log",
		"StandardError=append:/var/lib/ctrlz-ops/upgrade.log", "WantedBy=multi-user.target", "StartLimitIntervalSec=1d",
	}
	lines := strings.Split(text, "\n")
	for _, w := range want {
		if !slices.Contains(lines, w) {
			t.Errorf("the line %q is missing", w)
		}
	}
	for _, bad := range []string{"RuntimeMaxSec", "TimeoutStartSec", "WatchdogSec", "Environment", "SetCredential", "26."} {
		for _, l := range lines {
			if !strings.HasPrefix(l, "#") && strings.Contains(l, bad) {
				t.Errorf("the unit holds %q: %s", bad, l)
			}
		}
	}
	m := regexp.MustCompile(`(?m)^StartLimitBurst=(\d+)$`).FindStringSubmatch(text)
	if m == nil {
		t.Fatal("no start limit")
	}
	// Counted at most: the tries forward and the one that turns back, the tries back, and the tries to send the record of the end.
	if n, _ := strconv.Atoi(m[1]); n <= (upgradeTries+1)+upgradeTries+(upgradeTries-1) {
		t.Errorf("a start limit of %d ends a run that is still counted", n)
	}
}

// unitRun is systemd as Start and Stop ask it.
type unitRun struct {
	calls []string
	sub   string
}

func (r *unitRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if len(args) > 0 && args[0] == "show" {
		return []byte("SubState=" + r.sub + "\n"), nil
	}
	return nil, nil
}

func (r *unitRun) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// Start puts the copy of the tool and the unit in place before systemd is told, enables it and starts it; a unit that waits between two
// tries is restarted, or the start would do nothing until the pause is over. The log of a run that goes on is kept, that of a new run is
// emptied.
// Mutations: a start in place of a restart, no enable, the tool copied after the start, or a log that keeps the last run's lines.
func TestUpgradeRunUnitStart(t *testing.T) {
	root := t.TempDir()
	p := UpgradeUnitPathsOf(HostPaths{StateDir: filepath.Join(root, "host"), SystemdDir: filepath.Join(root, "systemd"), OpsDir: filepath.Join(root, "ops")})
	for _, c := range []struct {
		sub, verb string
		newRun    bool
		kept      int64
	}{{"dead", "start", true, 0}, {"auto-restart", "restart", false, 4}} {
		if err := os.MkdirAll(filepath.Dir(p.Log), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.Log, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		run := &unitRun{sub: c.sub}
		u := &UpgradeRunUnit{Paths: p, Run: run, Binary: func() ([]byte, error) { return []byte("the tool"), nil }}
		if err := u.Start(context.Background(), c.newRun); err != nil {
			t.Fatal(err)
		}
		want := []string{
			"systemctl daemon-reload", "systemctl enable " + UpgradeUnitName, "systemctl reset-failed " + UpgradeUnitName,
			"systemctl show " + UpgradeUnitName + " --property=SubState", "systemctl " + c.verb + " " + UpgradeUnitName,
		}
		if !slices.Equal(run.calls, want) {
			t.Errorf("%s: %q", c.sub, run.calls)
		}
		if b, err := os.ReadFile(p.Tool()); err != nil || string(b) != "the tool" {
			t.Errorf("the copy of the tool: %q, %v", b, err)
		}
		if b, err := os.ReadFile(p.unitFile()); err != nil || string(b) != RenderUpgradeUnit(p.Tool(), p.Log) {
			t.Errorf("the unit: %v", err)
		}
		if fi, err := os.Stat(p.Log); err != nil || fi.Size() != c.kept || u.LogFrom() != c.kept {
			t.Errorf("new run %v: the log has %v bytes, from %d, %v", c.newRun, fi.Size(), u.LogFrom(), err)
		}
	}
}

// A unit that was never written is not stopped or disabled: `systemctl disable` fails for it.
func TestUpgradeRunUnitThatWasNeverWritten(t *testing.T) {
	run := &unitRun{}
	u := &UpgradeRunUnit{Paths: UpgradeUnitPaths{Work: t.TempDir(), SystemdDir: t.TempDir(), Log: filepath.Join(t.TempDir(), "log")}, Run: run}
	if err := u.Stop(context.Background()); err != nil || len(run.calls) != 0 {
		t.Errorf("%v, %q", err, run.calls)
	}
	if err := u.Disable(context.Background()); err != nil || len(run.calls) != 0 {
		t.Errorf("%v, %q", err, run.calls)
	}
}
