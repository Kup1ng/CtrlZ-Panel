package hostops

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
)

// scripts/compose-upgrade-smoke.sh runs the verbs of host-upgrade.sh on a real Compose stack (T-354). The script cannot call the Go tool,
// so it states the verbs and their release in three lists. A list that drifts from what the tool calls would leave a green job that proves
// another sequence, so the lists are held here to what Upgrade itself calls, on the fake fleet, for a good run and for one that rolls back.
//
// Mutation: swapping "migrate" and "apps" in bringUpStack, dropping the leading migrate of doRollback, running bootstrap-repair on the way
// back, or editing one of the lists of the script each fails a comparison.
func TestComposeUpgradeSmokeRunsTheToolsVerbs(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "scripts", "compose-upgrade-smoke.sh"))
	if err != nil {
		t.Fatal(err)
	}
	smoke := string(b)
	list := func(name string) []string {
		m := regexp.MustCompile(`(?m)^` + name + `="([^"]*)"\r?$`).FindStringSubmatch(smoke)
		if m == nil {
			t.Fatalf("the smoke has no list %s", name)
		}
		return strings.Fields(m[1])
	}

	// The verbs of step 5 as the tool calls them; `ready`, `hub-pin` and `image-rm` belong to the end test and the clean-up, which the
	// smoke asks after each run on its own.
	stackVerbs := []string{"stop-apps", "data", "bootstrap-repair", "migrate", "apps"}
	release := map[string]string{"26.11.0": "old", "26.12.0": "new"}
	called := func(log []string) []string {
		var out []string
		for _, l := range log {
			rest, ok := strings.CutPrefix(l, "script ")
			if !ok {
				continue
			}
			verb, on, _ := strings.Cut(rest, " ")
			dir, _, _ := strings.Cut(on, "@")
			if slices.Contains(stackVerbs, verb) {
				out = append(out, verb+":"+release[dir])
			}
		}
		return out
	}

	good := newUpKit(t)
	if code := good.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, good.out)
	}
	if got, want := list("upgrade_verbs"), called(good.log); !slices.Equal(got, want) {
		t.Errorf("the smoke upgrades with %v, the tool with %v", got, want)
	}

	back := newUpKit(t)
	back.readyFails = func(link string) bool { return link == "26.12.0" }
	if code := back.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("exit %d\n%s", code, back.out)
	}
	fail := back.index("script ready 26.12.0")
	if fail < 0 {
		t.Fatalf("the end test never ran:\n%s", strings.Join(back.log, "\n"))
	}
	if got, want := list("rollback_verbs"), called(back.log[fail:]); !slices.Equal(got, want) {
		t.Errorf("the smoke rolls back with %v, the tool with %v", got, want)
	}

	// Every verb the script has is run by the smoke, so a verb added to host-upgrade.sh cannot stay proven by the stub docker alone.
	verbs := regexp.MustCompile(`(?m)^  ([a-z][a-z-]*)\)\r?$`).FindAllStringSubmatch(string(upgradescript.Text()), -1)
	if len(verbs) < 8 {
		t.Fatalf("only %d verbs were read from host-upgrade.sh", len(verbs))
	}
	listed := slices.Concat(list("install_verbs"), list("upgrade_verbs"), list("rollback_verbs"))
	for _, v := range verbs {
		verb := v[1]
		inList := slices.ContainsFunc(listed, func(s string) bool { return strings.HasPrefix(s, verb+":") })
		alone := strings.Contains(smoke, "run_step "+verb+":") || strings.Contains(smoke, `sh "$script" `+verb+" ")
		if !inList && !alone {
			t.Errorf("the smoke never runs the verb %s of host-upgrade.sh", verb)
		}
	}
}
