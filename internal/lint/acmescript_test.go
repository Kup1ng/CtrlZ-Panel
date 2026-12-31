package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// deploy/host/ctrlz-acme-renew renews the one certificate the panel serves. No Go code calls it, and the checks under
// deploy/host/test were started by hand only: the fault checks had stopped passing with nobody seeing it. This runs the ones that
// need no server, so GitHub judges them. The volume checks need Docker and a real host and stay outside.
//
// The mutations they catch are named at the checks themselves. The ones only this test can catch: the release builder writing
// release.yml in a shape the script cannot read its helper image from, and a script check that fails unseen.
func TestAcmeRenewScriptChecks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the panel host is Linux, and under Git Bash these runs take many minutes")
	}
	sh, err := exec.LookPath("bash") // the scripts need bash; the exec lint knows a host shell by the name sh
	if err != nil {
		t.Fatal(err)
	}
	root := repoRoot(t)

	// The release.yml the layout check gives its release tree is the one the builder would write from this tree's Compose file.
	compose, err := os.ReadFile(filepath.Join(root, "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := release.ImagePlan(compose)
	if err != nil {
		t.Fatal(err)
	}
	yml, err := release.RenderReleaseYML(plan, "20261223.1")
	if err != nil {
		t.Fatal(err)
	}
	releaseYML := filepath.Join(t.TempDir(), "release.yml")
	if err := os.WriteFile(releaseYML, yml, 0o600); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"refusals and the renew timer": {"acme-args-test.sh"},
		"faults":                       {"acme-fault-test.sh"},
		"both layouts":                 {"acme-layout-test.sh", releaseYML},
	} {
		t.Run(name, func(t *testing.T) {
			script := filepath.Join(root, "deploy", "host", "test", args[0])
			out, err := exec.Command(sh, append([]string{script}, args[1:]...)...).CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %v\n%s", args[0], err, out)
			}
		})
	}
}
