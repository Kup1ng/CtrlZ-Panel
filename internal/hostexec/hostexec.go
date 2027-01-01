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
	"syscall"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
)

// maxOut is the most a program may write to standard output: `ip -j` on a host with a very long route table is the largest.
const maxOut = 8 << 20

// Runner is the real hostops.Runner. Its zero value is the one the tool uses.
type Runner struct {
	// termWaitDelay replaces defaultTermWaitDelay when it is set; only a test of this package sets it.
	termWaitDelay time.Duration
}

var (
	_ hostops.Runner      = Runner{}
	_ hostops.LimitRunner = Runner{}
)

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
	case "sshd":
		// sshd refuses to run unless its first argument is an absolute path.
		return exec.CommandContext(ctx, "/usr/sbin/sshd", args...), nil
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
func (r Runner) RunStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	return r.RunStdinLimit(ctx, maxOut, stdin, name, args...)
}

// RunStdinLimit is RunStdin with limit bytes as the most the program may write (hostops.LimitRunner): the one caller that needs more than maxOut is the script of the
// facts of restore 9.7 (hostops.RunStdinFacts).
func (r Runner) RunStdinLimit(ctx context.Context, limit int, stdin io.Reader, name string, args ...string) ([]byte, error) {
	cmd, err := command(ctx, name, args)
	if err != nil {
		return nil, err
	}
	// A fixed environment: a variable of the caller (PATH, LD_PRELOAD, a proxy) never reaches a program run as root.
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root"}
	cmd.Stdin = stdin
	out := limited{max: limit}
	cmd.Stdout = &out
	// Our own scripts print fixed lines worth showing; nft, ip and systemctl may quote what they were given.
	// The verbs that run a SQL client carry rows: psql prints `DETAIL: Failing row contains (...)` for a violated constraint, and that line holds emails, phone numbers
	// and hashes. The exit code and the closed error text of the callers are what the operator gets, so a client's stderr goes nowhere, not to a terminal or to the
	// nohup.out that a detached restore leaves on disk (rule 8, JNS3-1). Any other script verb prints fixed lines worth showing.
	if name == "sh" {
		if rowVerb(args) {
			cmd.Stderr = io.Discard
		} else {
			cmd.Stderr = os.Stderr
		}
	}
	cmd.WaitDelay = 5 * time.Second
	if termVerb(name, args) {
		// The verbs whose script waits for a docker client that it did not exec: the three that start a one-off admin container
		// (p7-admin-ops 10.10.2 Signals), `up` and the migrate-analytics of host-upgrade.sh. exec.CommandContext would send SIGKILL to sh on a cancel (INT, TERM or HUP of the
		// tool), and no trap would run: the container, the run directory and a password in it would stay, and the client of `up` would
		// go on starting services after the host lock is gone. TERM lets the script's traps end what it started. The script is not
		// given a process group of its own: under sudo in a terminal that would put it in a background group, where a read or a mode
		// change stops it, and Setpgid does not compile off Unix. The delay is long enough for docker to stop a container.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = r.termDelay()
	}
	err = cmd.Run()
	if out.over {
		return out.b.Bytes(), fmt.Errorf("hostexec: %s wrote more than %d MiB", name, limit>>20)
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

// defaultTermWaitDelay is how long the script of such a verb has, after the TERM of a cancel, to end what it started and clean up
// before it is killed.
const defaultTermWaitDelay = 60 * time.Second

func (r Runner) termDelay() time.Duration {
	if r.termWaitDelay > 0 {
		return r.termWaitDelay
	}
	return defaultTermWaitDelay
}

// termVerb reports whether args are the script and one of the verbs that trap a TERM: admin-otp, admin-unlock, admin-sms, the key
// commands of the containers (admin-rekey, admin-declare-lost, keytool-rekey, keytool-declare-lost, admin-key-counts,
// keytool-counts), up and the
// migrate-analytics of host-upgrade.sh, which a rollback bounds in time (a kill of sh would leave its container migrating beside the
// hub). host-backup.sh's verb of that name execs its client and has no trap, so it is not one. admin-reap and every other verb keep the
// default kill. It is a switch so that no package-level table exists to be changed.
func termVerb(name string, args []string) bool {
	if name != "sh" || len(args) < 2 {
		return false
	}
	switch args[1] {
	case "admin-otp", "admin-unlock", "admin-sms", "admin-rekey", "admin-declare-lost", "keytool-rekey", "keytool-declare-lost",
		"admin-key-counts", "keytool-counts", "up":
		return true
	case "migrate-analytics":
		return filepath.Base(args[0]) == upgradescript.Name
	}
	return false
}

// rowVerb reports whether args name a verb of host-backup.sh or host-rehearsal.sh that runs a database client on a statement of the caller. The script is args[0], the verb args[1]. It is a switch and not a map so that no package-level state exists to be changed.
func rowVerb(args []string) bool {
	if len(args) < 2 {
		return false
	}
	switch args[1] {
	case "psql", "scratch-psql", "chclient", "ch-client":
		return true
	}
	return false
}

// limited keeps at most max bytes (maxOut unless the caller asked for more) and notes an overflow, which Run turns into an error.
type limited struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > l.max {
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
