package clientdistro

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
)

// This file is the one that starts a program by a variable: the host shell that runs scripts/client/distro/up.sh, which
// is where the container is created (dockerexec_test.go lists it in execFromVariable). A container is never created from
// Go: deploy.DockerRun wants an image the lint can trace, and the image of this test is a variable of the job.

const distroNet = "ctrlz-distro-net"

func findShell(t testing.TB) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatalf("no sh on PATH: %v", err)
	}
	return sh
}

// startMachine creates the systemd container of d, waits until it has booted, and removes it when the test ends.
func startMachine(t *testing.T, d distro, image string) *machine {
	t.Helper()
	repo := repoRoot(t)
	m := &machine{t: t, name: "ctrlz-distro-" + d.ID}
	// A container left by an earlier run of the same job must not be taken for this one.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	_, _ = deploy.Docker(ctx, "rm", "-f", m.name).CombinedOutput()
	cancel()
	t.Cleanup(func() {
		if t.Failed() {
			m.dumpLogs()
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = deploy.Docker(ctx, "rm", "-f", m.name).CombinedOutput()
		_, _ = deploy.Docker(ctx, "network", "rm", distroNet).CombinedOutput()
	})

	up := exec.Command(findShell(t), filepath.ToSlash(filepath.Join(repo, "scripts", "client", "distro", "up.sh")), d.ID, d.Family, d.Init)
	up.Dir = repo
	up.Env = append(os.Environ(), "CTRLZ_DISTRO_IMAGE="+image)
	var out bytes.Buffer
	up.Stdout, up.Stderr = &out, &out
	if err := up.Run(); err != nil {
		t.Fatalf("up.sh: %v\n%s", err, out.String())
	}
	m.waitBooted(15 * time.Minute)
	return m
}

// The three scripts of the harness are POSIX sh and parse.
func TestDistroScriptsParse(t *testing.T) {
	sh := findShell(t)
	for _, name := range []string{"boot.sh", "up.sh", "host-setup.sh"} {
		cmd := exec.Command(sh, "-n", filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "client", "distro", name)))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("sh -n %s: %v\n%s", name, err, out)
		}
	}
}

// up.sh refuses an image that is not pinned by digest and an id that is not a plain name, before it runs any docker
// command, so a floating tag cannot change what the job judges.
func TestUpRefusesAFloatingImageAndABadId(t *testing.T) {
	sh := findShell(t)
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "client", "distro", "up.sh"))
	digest := "@sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct{ image, id string }{
		{"", "debian-12"},
		{"debian:12", "debian-12"},
		{"debian:12@sha256:abc", "debian-12"},
		{"debian@sha256:" + strings.Repeat("b", 64), "debian-12"},
		{"debian:12" + digest, "../x"},
		{"debian:12" + digest, ""},
	} {
		cmd := exec.Command(sh, script, tc.id, "debian", "/sbin/init")
		cmd.Env = append(os.Environ(), "CTRLZ_DISTRO_IMAGE="+tc.image)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("image %q id %q was accepted", tc.image, tc.id)
			continue
		}
		if !strings.Contains(string(out), "up: ") {
			t.Errorf("image %q id %q failed for another reason: %v\n%s", tc.image, tc.id, err, out)
		}
	}
}
