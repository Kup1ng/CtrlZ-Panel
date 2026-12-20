package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The verbs of host-upgrade.sh (p7-admin-ops 10.9 item 6), run against a stub docker: each takes a release directory below the releases
// directory and nothing else, runs the compose calls of the design in order, and refuses a directory or a tag that could carry anything
// but a name. The script is embedded in the host tool and written before use, so this is the one place its text is judged.
func TestHostUpgradeScriptVerbs(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, work := t.TempDir(), t.TempDir()
	releases := filepath.Join(work, "releases")
	rel := filepath.Join(releases, "26.11.0")
	if err := os.MkdirAll(filepath.Join(rel, "deploy", "compose"), 0o755); err != nil {
		t.Fatal(err)
	}
	dockerLog := filepath.Join(work, "docker.log")
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\necho \"ARGS: $*\"\necho \"$*\" >> " + filepath.ToSlash(dockerLog) + "\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "upgradescript", "host-upgrade.sh"))
	run := func(args ...string) (int, string) {
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "CTRLZ_RELEASES="+filepath.ToSlash(releases))
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	r := filepath.ToSlash(rel)
	base := "compose -f docker-compose.yml -f release.yml --env-file " + filepath.ToSlash(envFile)
	for verb, want := range map[string][]string{
		"stop-apps":         {base + " stop hub worker admin api"},
		"data":              {base + " up -d --no-deps --force-recreate --wait --wait-timeout 300 postgres clickhouse valkey-api valkey-admin"},
		"bootstrap-repair":  {base + " exec -T postgres gosu postgres sh /ctrlz-bootstrap/repair.sh"},
		"migrate":           {base + " run --rm migrate", base + " run --rm migrate-analytics"},
		"migrate-analytics": {base + " run --rm --no-deps migrate-analytics"},
		"apps":              {base + " up -d --wait --wait-timeout 300 --remove-orphans"},
		"ready": {base + " exec -T api /usr/local/bin/ctrlz healthcheck http://127.0.0.1:8080/readyz",
			base + " exec -T admin /usr/local/bin/ctrlz healthcheck http://127.0.0.1:8081/readyz"},
	} {
		code, out := run(verb, r)
		if code != 0 {
			t.Errorf("%s: exit %d, %q", verb, code, out)
			continue
		}
		last := -1
		for _, w := range want {
			i := strings.Index(out, w)
			if i < 0 || i < last {
				t.Errorf("%s: %q is missing or out of order in %q", verb, w, out)
			}
			last = i
		}
	}
	// A directory that is not a release below the releases directory, a missing verb, an unknown verb.
	for _, bad := range [][]string{
		{"data"}, {"data", "26.11.0"}, {"data", releases}, {"data", releases + "/"}, {"data", rel + "/../26.11.0"}, {"data", work},
		{"data", releases + "/x26.11.0"}, {"data", releases + "/26.11.0;reboot"}, {"nope", r}, {},
	} {
		if code, out := run(bad...); code != 2 || strings.Contains(out, "ARGS") {
			t.Errorf("%v: exit %d, %q", bad, code, out)
		}
	}
	// image-rm sends docker's own words to /dev/null (a tag in use is not an error), so the stub's log file is what shows the call.
	logged, _ := os.ReadFile(dockerLog)
	before := len(logged)
	if code, out := run("image-rm", r, "ctrlz/panel:26.10.0"); code != 0 {
		t.Errorf("image-rm: exit %d, %q", code, out)
	}
	logged, _ = os.ReadFile(dockerLog)
	if !strings.Contains(string(logged[before:]), "image rm ctrlz/panel:26.10.0") {
		t.Errorf("image-rm did not call docker image rm: %q", logged[before:])
	}
	for _, tag := range []string{"nginx:1", "ctrlz/panel:1;reboot", "ctrlz/x", "ctrlz/panel:$(id)"} {
		if code, out := run("image-rm", r, tag); code != 2 || strings.Contains(out, "ARGS") {
			t.Errorf("image-rm %q: exit %d, %q", tag, code, out)
		}
	}
}
