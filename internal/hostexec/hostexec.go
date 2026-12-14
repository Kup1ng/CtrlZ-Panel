// Package hostexec is the one place the panel host tool starts a program (p6-ops 9.7). It names a closed list, gives each child a
// fixed environment and a bounded output, and turns an exit into hostops.ExitError, whose text holds the program's name and code
// only: a program's own words can quote an input (a proxy line, an address), and these errors reach a journal and an alert.
//
// The docker calls are not here. The repository lets no Go file name a container runtime (internal/lint
// TestGoRunsNoContainerCommandOutsideDeploy), so every call of the tool is a verb of scripts/host-compose.sh, which this package
// starts with `sh`: see Compose.
package hostexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// maxOut is the most a program may write to standard output: `ip -j` on a host with a very long route table is the largest.
const maxOut = 8 << 20

// Runner is the real hostops.Runner.
type Runner struct{}

var _ hostops.Runner = Runner{}

// command makes the command of a program on the closed list; any other name is refused. The names are literals, so the exec lint
// reads each one.
func command(ctx context.Context, name string, args []string) (*exec.Cmd, error) {
	switch name {
	case "nft":
		return exec.CommandContext(ctx, "nft", args...), nil
	case "systemctl":
		return exec.CommandContext(ctx, "systemctl", args...), nil
	case "ip":
		return exec.CommandContext(ctx, "ip", args...), nil
	case "sysctl":
		return exec.CommandContext(ctx, "sysctl", args...), nil
	case "netplan":
		return exec.CommandContext(ctx, "netplan", args...), nil
	case "dpkg-query":
		return exec.CommandContext(ctx, "dpkg-query", args...), nil
	case "sh":
		return exec.CommandContext(ctx, "sh", args...), nil
	}
	return nil, fmt.Errorf("hostexec: %q is not a program of the host tool", name)
}

// Run runs a program and returns its standard output.
func (r Runner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

// RunStdin is Run with a standard input.
func (Runner) RunStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	cmd, err := command(ctx, name, args)
	if err != nil {
		return nil, err
	}
	// A fixed environment: a variable of the caller (PATH, LD_PRELOAD, a proxy) never reaches a program run as root.
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root"}
	cmd.Stdin = stdin
	var out limited
	cmd.Stdout = &out
	// Our own scripts print fixed lines worth showing; nft, ip and systemctl may quote what they were given.
	if name == "sh" {
		cmd.Stderr = os.Stderr
	}
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if out.over {
		return out.b.Bytes(), errors.New("hostexec: " + name + " wrote more than 8 MiB")
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.b.Bytes(), &hostops.ExitError{Name: name, Code: ee.ExitCode()}
		}
		if ctx.Err() != nil {
			return out.b.Bytes(), ctx.Err()
		}
		return out.b.Bytes(), fmt.Errorf("hostexec: %s did not start", name)
	}
	return out.b.Bytes(), nil
}

// limited keeps at most maxOut bytes and notes an overflow, which Run turns into an error.
type limited struct {
	b    bytes.Buffer
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > maxOut {
		l.over = true
		return len(p), nil
	}
	return l.b.Write(p)
}

// Compose runs a verb of scripts/host-compose.sh of the current release and returns what it printed.
type Compose struct {
	Run hostops.Runner
	// Script is /opt/ctrlz/current/scripts/host-compose.sh; a test gives another.
	Script string
}

// DefaultScript is the script of the current release.
const DefaultScript = "/opt/ctrlz/current/scripts/host-compose.sh"

func (c Compose) script() string {
	if c.Script != "" {
		return c.Script
	}
	return DefaultScript
}

// Do runs one verb.
func (c Compose) Do(ctx context.Context, verb string, args ...string) ([]byte, error) {
	return c.Run.Run(ctx, "sh", append([]string{c.script(), verb}, args...)...)
}

// WorkerCreated is hostops.FirewallEnv.WorkerCreated: the creation time of the running worker container.
func (c Compose) WorkerCreated(ctx context.Context) (time.Time, bool, error) {
	b, err := c.Do(ctx, "worker-created")
	if err != nil {
		return time.Time{}, false, err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return time.Time{}, false, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false, errors.New("hostexec: the worker's creation time is not a time")
	}
	return t, true, nil
}

// RecreateWorker is hostops.FirewallEnv.Recreate.
func (c Compose) RecreateWorker(ctx context.Context) error {
	_, err := c.Do(ctx, "recreate", "worker")
	return err
}

// RecreateServices is hostcli.Env.Recreate: the services that read the trust directory (hub, worker, admin).
func (c Compose) RecreateServices(ctx context.Context, services []string) error {
	_, err := c.Do(ctx, "recreate", services...)
	return err
}

// Interfaces lists the names of the interfaces that exist now.
func Interfaces() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ifs))
	for _, i := range ifs {
		out = append(out, i.Name)
	}
	return out, nil
}

// ScriptExists reports whether the release's script is there, for `status` and `doctor`.
func ScriptExists(path string) bool {
	st, err := os.Stat(filepath.Clean(path))
	return err == nil && st.Mode().IsRegular()
}
