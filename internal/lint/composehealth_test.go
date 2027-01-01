package lint_test

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// composeHealthProblems names the services of a Compose file whose health check is switched off. `docker compose up --wait` (host-compose.sh up, and so
// every install, upgrade and restore) refuses a container whose check is configured as none with "has no healthcheck configured", while a service that
// names no check at all is only waited for until it runs. An override that writes `disable: true` to get rid of a check it cannot pass therefore stops the
// whole stack from coming up: the first GitHub run of the restore end to end failed that way on the placeholder web containers.
func composeHealthProblems(file, text string) []string {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return []string{file + ": " + err.Error()}
	}
	var out []string
	for name, svc := range composeMap(doc["services"]) {
		check := composeMap(composeMap(svc)["healthcheck"])
		off := check["disable"] == true
		if words, ok := composeStrings(check["test"]); ok && len(words) > 0 && words[0] == "NONE" {
			off = true
		}
		if off {
			out = append(out, fmt.Sprintf("%s: service %s switches its health check off, which `compose up --wait` refuses", file, name))
		}
	}
	sort.Strings(out)
	return out
}

func TestNoComposeFileSwitchesAHealthCheckOff(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "deploy", "compose", "*.yml"))
	if err != nil || len(files) < 2 {
		t.Fatalf("no Compose files found (%v)", err)
	}
	seen := false
	for _, f := range files {
		name := filepath.Base(f)
		seen = seen || name == "ci-placeholder.yml"
		for _, p := range composeHealthProblems(name, slurp(t, f)) {
			t.Error(p)
		}
	}
	if !seen {
		t.Error("ci-placeholder.yml was not read")
	}
}

func TestComposeHealthLintCanFail(t *testing.T) {
	for _, bad := range []string{
		"services:\n  web-panel:\n    healthcheck: !override\n      disable: true\n",
		"services:\n  web-panel:\n    healthcheck:\n      test: [\"NONE\"]\n",
	} {
		if got := composeHealthProblems("x.yml", bad); len(got) != 1 || !strings.Contains(got[0], "web-panel") {
			t.Errorf("a switched-off check was not reported: %q gave %v", bad, got)
		}
	}
	good := "services:\n  web-panel:\n    healthcheck: !override\n      test: [\"CMD\", \"wget\", \"-q\", \"-O\", \"/dev/null\", \"http://127.0.0.1:3000/\"]\n  caddy:\n    image: x\n"
	if got := composeHealthProblems("x.yml", good); len(got) != 0 {
		t.Errorf("a real check was reported: %v", got)
	}
}
