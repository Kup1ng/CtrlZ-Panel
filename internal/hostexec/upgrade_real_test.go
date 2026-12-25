package hostexec

// The unit of a run of `ctrlz upgrade` (p7-admin-ops 10.11) against the systemd that decides what it does. internal/hostops tests what the
// run does when the unit is started again; that systemd does start it again, when, and what ends the wait, only systemd can say.

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// systemd reads the unit without a word about it.
func TestUpgradeUnitAsSystemdReadsIt(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, hostops.UpgradeUnitName), hostops.RenderUpgradeUnit("/bin/true", filepath.Join(dir, "log")))
	onARealHost(t, "upgrade-unit-verify.sh", dir)
}

// Under a real systemd: a killed try is started again after a growing pause, a plain start does not end the pause and a restart does, a
// stop does, an end with 0 is final, the output is appended to the log, and the start limit is why the tool resets the unit before it
// starts it.
// Mutations: Restart=no, no RestartSteps, a unit that starts again after 0, or StandardOutput that truncates.
func TestUpgradeUnitUnderRealSystemd(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "stand-in")
	log := filepath.Join(dir, "log")
	script := "#!/bin/sh\ndir='" + dir + "'\ndate +%s.%N >>\"$dir/tries\"\necho \"stand-in: $*\"\ncase $(cat \"$dir/mode\") in\n" +
		"die) kill -9 $$ ;;\nend) exit 0 ;;\nstay) exec sleep 600 ;;\nesac\nexit 1\n"
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, log, "earlier\n")
	writeFile(t, filepath.Join(dir, hostops.UpgradeUnitName), hostops.RenderUpgradeUnit(tool, log))
	out := onARealHost(t, "upgrade-unit-live.sh", dir)

	section := map[string]string{}
	for _, part := range strings.Split("\n"+out, "\n== ")[1:] {
		title, body, _ := strings.Cut(part, "\n")
		section[title] = strings.TrimSpace(body)
	}
	if _, ok := section["end"]; !ok {
		t.Fatalf("the script did not come to its end:\n%s", out)
	}
	if section["enabled"] != "enabled" || section["disabled"] != "disabled" {
		t.Errorf("enabled %q, disabled %q", section["enabled"], section["disabled"])
	}
	// What the tool reads of each state, with its own reader.
	for title, want := range map[string]struct{ working, waiting bool }{
		"waiting": {true, true}, "running": {true, false}, "stopped": {false, false}, "ended": {false, false},
	} {
		u, err := hostops.ReadUpgradeUnit(context.Background(), listedAll(section[title]))
		if err != nil || u.Working() != want.working || u.Waiting() != want.waiting || u.UnitFile != "enabled" {
			t.Errorf("%s: %+v, %v (%q)", title, u, err, section[title])
		}
	}
	// The second pause is longer than the first, in tenths of a second.
	first, second, _ := strings.Cut(section["pauses"], " ")
	a, errA := strconv.Atoi(first)
	b, errB := strconv.Atoi(second)
	if errA != nil || errB != nil || a < 90 || b*10 < a*14 {
		t.Errorf("the pauses between the tries are %q tenths of a second, want about 100 and then longer", section["pauses"])
	}
}

// listedAll answers every call with the same text.
func listedAll(text string) listed { return listed{"--property=UnitFileState": text} }
