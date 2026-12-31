package clientdistro

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
)

// machine is the systemd container of one distribution, reached with `docker exec`, `docker cp` and `docker logs` only.
type machine struct {
	t    *testing.T
	name string
}

type result struct {
	out string
	rc  int
}

// run runs a shell script in the container and returns its output (standard output and error together) and exit status.
// A script that cannot even be started is a failure of the harness.
func (m *machine) run(timeout time.Duration, script string) result {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := deploy.Docker(ctx, "exec", m.name, "sh", "-c", script).CombinedOutput()
	if err == nil {
		return result{string(out), 0}
	}
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		return result{string(out), ee.ExitCode()}
	}
	m.t.Fatalf("docker exec in %s: %v\n%s", m.name, err, clip(string(out)))
	return result{}
}

// put copies a file into the container with the given mode.
func (m *machine) put(src, dst, mode string) {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if out, err := deploy.Docker(ctx, "cp", src, m.name+":"+dst).CombinedOutput(); err != nil {
		m.t.Fatalf("docker cp to %s: %v\n%s", dst, err, clip(string(out)))
	}
	if r := m.run(time.Minute, "chown 0:0 "+dst+" && chmod "+mode+" "+dst); r.rc != 0 {
		m.t.Fatalf("chmod %s: %s", dst, clip(r.out))
	}
}

// putData writes data to a scratch file of the host and copies it in.
func (m *machine) putData(dst, mode string, data []byte) {
	m.t.Helper()
	p := filepath.Join(m.t.TempDir(), filepath.Base(dst))
	if err := os.WriteFile(p, data, 0o600); err != nil {
		m.t.Fatal(err)
	}
	m.put(p, dst, mode)
}

func (m *machine) dumpLogs() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, _ := deploy.Docker(ctx, "logs", "--tail", "60", m.name).CombinedOutput()
	m.t.Logf("the last lines the container printed:\n%s", clip(string(out)))
}

// clip keeps a failure message short enough to read in a job log.
func clip(s string) string {
	const max = 3000
	if len(s) > max {
		return s[:max/2] + "\n...\n" + s[len(s)-max/2:]
	}
	return s
}

// waitBooted waits for the end of the entrypoint's package install and for systemd to finish starting. A container that
// has stopped is a failed install of a package and says so with its log.
func (m *machine) waitBooted(limit time.Duration) {
	m.t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		out, err := deploy.Docker(ctx, "inspect", "-f", "{{.State.Running}}", m.name).CombinedOutput()
		cancel()
		if err != nil || strings.TrimSpace(string(out)) != "true" {
			m.dumpLogs()
			m.t.Fatalf("the container %s is not running: the install of its packages or the boot of systemd failed", m.name)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 3*time.Minute)
		out, _ = deploy.Docker(ctx, "exec", m.name, "sh", "-c", "test -d /run/systemd/system || exit 3; systemctl is-system-running --wait; true").CombinedOutput()
		cancel()
		switch strings.TrimSpace(string(out)) {
		case "running", "degraded":
			return
		}
		time.Sleep(5 * time.Second)
	}
	m.dumpLogs()
	m.t.Fatalf("systemd of %s did not finish starting in %s", m.name, limit)
}

// prepare makes the machine look like a fresh install of its distribution as far as the script cares: systemd-resolved
// running, and /etc/resolv.conf what the distribution ships (a docker-managed bind mount is dropped first, because a file
// that is a mount point cannot be replaced, which no real machine has).
func (m *machine) prepare(d distro) {
	m.t.Helper()
	var resolv string
	switch d.Resolv {
	case "stub":
		resolv = "ln -s ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf"
	default:
		resolv = "printf 'nameserver 172.31.99.1\n' > /etc/resolv.conf"
	}
	script := `
umount /etc/resolv.conf 2>/dev/null || true
systemctl enable --now systemd-resolved || { echo "no systemd-resolved unit on this distribution"; exit 1; }
i=0
while [ ! -e /run/systemd/resolve/stub-resolv.conf ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i+1)); done
[ -e /run/systemd/resolve/stub-resolv.conf ] || { echo "resolved wrote no stub file"; exit 1; }
# A real machine has its system bus up, and resolvectl of systemd 259 (Fedora 44) needs it. Where it is not up (and
# resolvectl fails), start it by the unit that exists, and say what the units look like when it still does not work.
if ! resolvectl status >/dev/null 2>&1; then
  systemctl start dbus.socket 2>/dev/null || true
  systemctl start dbus-broker.service 2>/dev/null || systemctl start dbus-daemon.service 2>/dev/null || systemctl start dbus.service 2>/dev/null || true
  i=0
  while ! resolvectl status >/dev/null 2>&1 && [ "$i" -lt 15 ]; do sleep 1; i=$((i+1)); done
  if ! resolvectl status >/dev/null 2>&1; then
    echo "resolvectl does not work on this machine, so the script cannot work either:"
    resolvectl status 2>&1 | head -n 3
    ls -l /run/dbus 2>&1 | head -n 5
    systemctl status dbus.socket dbus.service dbus-broker.service dbus-daemon.service --no-pager 2>&1 | head -n 40
    exit 1
  fi
  echo "prepare: the system bus had to be started by hand"
fi
rm -f /etc/resolv.conf
` + resolv
	if r := m.run(5*time.Minute, script); r.rc != 0 {
		m.t.Fatalf("preparing %s: %s", d.ID, clip(r.out))
	}
}

// reach checks, from inside the container, that the lab's three ports of both addresses accept a connection. Without it a
// refusal of the script could not be told from a lab nobody can reach.
func (m *machine) reach(addrs [2]string) {
	m.t.Helper()
	for _, a := range addrs {
		for _, port := range []string{"853", "443", "53"} {
			r := m.run(30*time.Second, "timeout 5 bash -c 'exec 3<>/dev/tcp/"+a+"/"+port+"'")
			if r.rc != 0 {
				m.t.Fatalf("the container cannot reach the lab at %s:%s (rc %d): the host setup did not run or a firewall is in the way\n%s", a, port, r.rc, clip(r.out))
			}
		}
	}
}
