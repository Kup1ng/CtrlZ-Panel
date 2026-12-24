package hostcli

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// A restore that put the backed-up keys in place, or that ran with --last because the chain is doubted, says to replace the hub's
// keys before a node enrols (p7-admin-ops 9.4). Mutations: the line is left out; it is printed after a restore that kept the live
// keys and doubted nothing.
func TestRestoreSummaryAsksForNewHubKeys(t *testing.T) {
	const want = "`sudo ctrlz rotate hub-identity` before any node enrols"
	for name, st := range map[string]restore.State{"secrets placed": {Secrets: true}, "--last": {Last: "2:" + strings.Repeat("a", 64)}} {
		var out strings.Builder
		printRestoreSummary(Env{Stdout: &out}, st)
		_, todo, _ := strings.Cut(out.String(), "what a person must do:\n")
		first, _, _ := strings.Cut(todo, "\n")
		if !strings.Contains(first, want) {
			t.Errorf("%s: the first thing to do is %q", name, first)
		}
	}
	var out strings.Builder
	printRestoreSummary(Env{Stdout: &out}, restore.State{})
	if strings.Contains(out.String(), "hub-identity") {
		t.Errorf("a restore that kept the live keys asks for new ones: %s", out.String())
	}
}

func TestRotateHubIdentityUsage(t *testing.T) {
	for _, args := range [][]string{{"rotate"}, {"rotate", "hub-identity", "now"}, {"rotate", "hub-identity", "--force"}} {
		if code, _, errText := runCLI(t, Env{}, args...); code != ExitUsage || !strings.Contains(errText, "rotate hub-identity [--yes]") {
			t.Errorf("%v: exit %d %q", args, code, errText)
		}
	}
}

// The command replaces the files the hub mounts, by these names: a renamed secret would leave the old key in use while the command
// ends well. Mutations: a name here that the Compose file does not mount into the hub; another service given one of these keys,
// which the command does not restart.
func TestHubAloneMountsTheTrustKeys(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/compose/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]struct {
			Secrets []string `yaml:"secrets"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{nodeCAKeyFile, nodeCAPEMFile, hubTLSKeyFile, zoneCAKeyFile, blockRootFile} {
		var holders []string
		for svc, s := range doc.Services {
			if slices.Contains(s.Secrets, name) {
				holders = append(holders, svc)
			}
		}
		if !slices.Equal(holders, []string{"hub"}) {
			t.Errorf("%s is mounted by %v, want hub alone", name, holders)
		}
	}
}
