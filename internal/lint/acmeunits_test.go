package lint_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// deploy/host/systemd/ctrlz-acme-renew.service says in its header that the safety of the renew script rests on a few
// settings and that they live in the repository so that they are not lost. This test is what keeps them there: an install
// from a copy that lost ExecStopPost leaves Caddy stopped after a killed run, and one that lost the 0700 mode leaves the
// work directory (the certificate copy and the lego log) readable by every user. The copy already drifted from the host
// units once; nothing but this test would notice the next time.

// unitSettings reads the `Key=Value` lines of a systemd unit, comments and section headers dropped. A key that repeats
// keeps its last value, which is what systemd does for the keys pinned below (none of them is a list).
func unitSettings(text string) map[string]string {
	out := map[string]string{}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") || strings.HasPrefix(ln, "[") {
			continue
		}
		if k, v, ok := strings.Cut(ln, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// acmeUnitPins maps a unit file to the settings the script depends on and the reason each one is pinned.
var acmeUnitPins = map[string][][3]string{
	"deploy/host/systemd/ctrlz-acme-renew.service": {
		{"ExecStopPost", "/usr/local/sbin/ctrlz-acme-renew --recover", "a stop or a kill of a run starts Caddy again"},
		{"RuntimeDirectory", "ctrlz-acme", "the work directory of a killed run is removed with the unit"},
		{"RuntimeDirectoryMode", "0700", "the work directory holds the certificate copy and the lego log, root only"},
		{"KillMode", "control-group", "the docker client and the lego container die with the run"},
		{"TimeoutStartSec", "900", "a run (a CA round trip and the certificate copy) has time to finish"},
		{"TimeoutStopSec", "360", "a stop has time to start Caddy"},
	},
	"deploy/host/systemd/ctrlz-acme-recover.service": {
		{"ExecStart", "/usr/local/sbin/ctrlz-acme-renew --recover", "the boot recovery is the same --recover as the stop step"},
		{"TimeoutStartSec", "300", "a hung docker cannot hold the boot up for long, and the recovery has time to retry the start of Caddy"},
	},
}

// checkAcmeUnit returns one message for each pinned setting that the unit text does not hold.
func checkAcmeUnit(unit, text string) []string {
	got := unitSettings(text)
	var bad []string
	for _, p := range acmeUnitPins[unit] {
		if got[p[0]] != p[1] {
			bad = append(bad, unit+": "+p[0]+"="+p[1]+" is required ("+p[2]+"), found \""+got[p[0]]+"\"")
		}
	}
	return bad
}

func TestAcmeUnitsKeepTheSettingsTheScriptDependsOn(t *testing.T) {
	root := repoRoot(t)
	for unit := range acmeUnitPins {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(unit)))
		if err != nil {
			t.Fatal(err)
		}
		for _, msg := range checkAcmeUnit(unit, string(b)) {
			t.Error(msg)
		}
	}
}

// The check must go red for each pinned line: a unit with the line removed, or with another value, is reported.
func TestAcmeUnitCheckSeesALostSetting(t *testing.T) {
	root := repoRoot(t)
	for unit, pins := range acmeUnitPins {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(unit)))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pins {
			var kept, changed []string
			for _, ln := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(ln), p[0]+"=") {
					changed = append(changed, p[0]+"=x")
					continue
				}
				kept = append(kept, ln)
				changed = append(changed, ln)
			}
			if len(checkAcmeUnit(unit, strings.Join(kept, "\n"))) == 0 {
				t.Errorf("%s: dropping %s went unnoticed", unit, p[0])
			}
			if len(checkAcmeUnit(unit, strings.Join(changed, "\n"))) == 0 {
				t.Errorf("%s: changing %s went unnoticed", unit, p[0])
			}
		}
	}
}
