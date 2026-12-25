package lint_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The end of the stopgap (p6-ops 5.11 item 7): scripts/domain-apply.sh turns ctrlz-acme-renew.timer off only when the one-shot's
// --prune answered `own`. The faults it must never have: turning it off while a host still needs it (after another answer or a
// failed run), and failing a run because systemd would not.

// stopgapSystemd puts a stand-in `systemctl` on PATH. enabled and active are the exit codes of those two questions, disable the
// exit code of `disable`; calls returns what was asked.
func stopgapSystemd(t *testing.T, pruneOut, enabled, active, disable string) (calls func() string) {
	t.Helper()
	bin := t.TempDir()
	logf := filepath.ToSlash(filepath.Join(t.TempDir(), "systemctl.log"))
	stub := "#!/bin/sh\necho \"$@\" >> '" + logf + "'\ncase \"$1\" in\nis-enabled) exit " + enabled + " ;;\nis-active) exit " + active + " ;;\ndisable) exit " + disable + " ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STUB_PRUNE_OUT", pruneOut)
	return func() string {
		b, _ := os.ReadFile(logf)
		return string(b)
	}
}

const stopgapOff = "disable --now ctrlz-acme-renew.timer"

func TestCertsScriptTurnsTheStopgapOffOnlyOnOwn(t *testing.T) {
	for name, c := range map[string]struct {
		prune, enabled, active, disable string
		stub                            certsStub
		off                             bool
		says                            string
	}{
		"all three hosts moved":       {prune: "own", enabled: "0", active: "0", disable: "0", off: true, says: "turned off"},
		"disabled and still running":  {prune: "own", enabled: "1", active: "0", disable: "0", off: true, says: "turned off"},
		"no such unit, or off":        {prune: "own", enabled: "1", active: "3", disable: "0"},
		"a host still on the stopgap": {prune: "", enabled: "0", active: "0", disable: "0"},
		"another answer":              {prune: "owned", enabled: "0", active: "0", disable: "0"},
		"systemd refuses":             {prune: "own", enabled: "0", active: "0", disable: "1", off: true, says: "could not be turned off"},
		"caddy did not come back":     {prune: "own", enabled: "0", active: "0", disable: "0", stub: certsStub{restartRC: "1"}},
		"the ids were not recorded":   {prune: "own", enabled: "0", active: "0", disable: "0", stub: certsStub{commitRC: "1"}},
	} {
		t.Run(name, func(t *testing.T) {
			calls := stopgapSystemd(t, c.prune, c.enabled, c.active, c.disable)
			s := c.stub
			s.oneShot = "changed"
			r := runCertsScript(t, s)
			if failed := s.restartRC != "" || s.commitRC != ""; (r.code != 0) != failed {
				t.Fatalf("code %d: %s", r.code, r.out)
			}
			if got := strings.Contains(calls(), stopgapOff); got != c.off {
				t.Errorf("the timer turned off: %v, want %v\n%s", got, c.off, calls())
			}
			if c.says != "" && !strings.Contains(r.out, c.says) {
				t.Errorf("the output does not say %q: %s", c.says, r.out)
			}
		})
	}
}

// A run that finds nothing new still asks: a timer that was started again (adopt, or a run by hand) goes off within an hour.
func TestCertsScriptTurnsTheStopgapOffOnAnUnchangedRun(t *testing.T) {
	calls := stopgapSystemd(t, "own", "0", "0", "0")
	if r := runCertsScript(t, certsStub{oneShot: "unchanged"}); r.code != 0 || !strings.Contains(calls(), stopgapOff) {
		t.Fatalf("code %d, calls %q: %s", r.code, calls(), r.out)
	}
}

// The full run does the same after its own prune. Catches: the step kept in the timer's mode alone.
func TestDomainApplyScriptTurnsTheStopgapOff(t *testing.T) {
	const newEnv = "CTRLZ_ENV_FORMAT_3=1\nCTRLZ_PANEL_HOST=panel.example.ir\n"
	for _, c := range []struct {
		prune string
		off   bool
	}{{"own", true}, {"", false}} {
		calls := stopgapSystemd(t, c.prune, "0", "0", "0")
		r := runApplyScript(t, newEnv, "0")
		if r.code != 0 {
			t.Fatalf("code %d: %s", r.code, r.out)
		}
		if got := strings.Contains(calls(), stopgapOff); got != c.off {
			t.Errorf("--prune printed %q: the timer turned off %v, want %v", c.prune, got, c.off)
		}
	}
}
