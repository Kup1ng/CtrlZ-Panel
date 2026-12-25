//go:build linux

package restore

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRehearsalImageIsTheServicesOwnNotADependencys (R6-6): `docker compose config` of the worker lists its dependency (the database service of the real file) before it, since the closure of a service comes with
// it. The verb must print the worker's own image. Mutation: the old `config --images | head -n 1` printed the first line of the closure, here postgres, and the
// one-off would have run that image with the command `worker`. A configuration of another shape, or a service that is not in it, fails closed.
func TestRehearsalImageIsTheServicesOwnNotADependencys(t *testing.T) {
	bin := t.TempDir()
	stub := `#!/bin/sh
cat <<'J'
{
  "name": "ctrlz",
  "services": {
    "migrate": {
      "command": ["migrate"],
      "image": "ctrlz/panel:1.2.3"
    },
    "database": {
      "image": "ctrlz/stub-database:1.2.3"
    },
    "worker": {
      "depends_on": {
        "migrate": {
          "condition": "service_completed_successfully"
        }
      },
      "image": "ctrlz/panel:1.2.3"
    }
  }
}
J
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "scripts", "host-rehearsal.sh"))
	if err != nil {
		t.Fatal(err)
	}
	run := func(svc string) (string, error) {
		cmd := exec.Command("sh", script, "image", svc)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	for _, svc := range []string{"migrate", "worker"} {
		if got, err := run(svc); err != nil || got != "ctrlz/panel:1.2.3" {
			t.Errorf("%s: %q, %v", svc, got, err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\necho '{\"services\":{}}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := run("worker"); err == nil || got != "" {
		t.Errorf("a configuration with no such service: %q, %v", got, err)
	}
}
