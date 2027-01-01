package hostops

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// The panel host runs its stack in Docker, so an os set that moves Docker is not like any other (p6-ops 7.3). The package restarts the
// daemon, and ctrlz-panel.service `Requires=docker.service`: systemd then stops the unit, whose ExecStop stops every container. So the
// operator is told before anything changes, and after the script the unit is started again if the panel was up when the run began,
// whatever the script said. Up is the unit's word or a running container: after an install or a restore the unit is enabled and not
// started until the next boot, while the stack runs.
//
// A note on disk keeps the promise over a run that is killed in between: a later run starts the unit. It must never start a panel
// that somebody stopped on purpose, so it holds only for the boot it was written in (a boot starts the unit itself), only while the
// unit has not been started since, and it is acted on only once a set has verified, apt is done and no upgrade of the panel is open.

const (
	osPanelUnit = "ctrlz-panel.service"
	// osStackNote, under StateDir, says the panel was up when a run that may stop it began: the boot, and systemd's time of the unit's
	// last start then.
	osStackNote = "os-stack-was-up"
	// osComposeScript is host-compose.sh of the release in use.
	osComposeScript = "/opt/ctrlz/current/scripts/host-compose.sh"
)

// osDockerPackages are the packages whose update can restart the Docker daemon or what it runs containers with: Docker's own, and
// Ubuntu's of the same programs for a host that has those. The command line and the plugins restart nothing.
func osDockerPackage(name string) bool {
	switch name {
	case "docker-ce", "containerd.io", "docker.io", "containerd", "runc":
		return true
	}
	return false
}

// OSDockerMove is a Docker package a run would install anew or configure again.
type OSDockerMove struct{ Package, From, To string }

// OSPlan is what a run would do to the host that the operator must hear of before it starts.
type OSPlan struct {
	Version uint64
	Repair  bool
	Docker  []OSDockerMove
}

// plan reads which Docker packages the run would move. The script alone judges whether the set installs at all; this only says whether
// the daemon would be restarted by it. It errs on the side of asking: a held package or a set apt refuses changes nothing after all.
func (c OSUpgradeConfig) plan(ctx context.Context, dir string, m *signv1.Manifest) (OSPlan, error) {
	p := OSPlan{Version: m.Version, Repair: c.Repair}
	inSet := map[string]string{}
	for _, f := range m.Files {
		if !strings.HasPrefix(f.Path, "debs/") {
			continue
		}
		d, err := release.ReadDeb(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err != nil {
			return p, errors.New("a package of the set cannot be read: nothing was changed")
		}
		if osDockerPackage(d.Package) {
			inSet[d.Package] = d.Version
		}
	}
	// A repair configures what dpkg left unfinished, the set's or not, and a Docker package among that restarts the daemon too.
	if len(inSet) == 0 && !c.Repair {
		return p, nil
	}
	out, err := c.Run.Run(ctx, "dpkg-query", "-W", "-f", "${db:Status-Status} ${Package} ${Version}\n")
	if err != nil {
		return p, errors.New("the packages of this host cannot be read: nothing was changed")
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || !osDockerPackage(fields[1]) {
			continue
		}
		state, name, have := fields[0], fields[1], fields[2]
		want, ok := inSet[name]
		switch state {
		case "installed":
			if !ok {
				continue
			}
			older, err := c.olderDeb(ctx, have, want)
			if err != nil {
				return p, err
			}
			if older {
				p.Docker = append(p.Docker, OSDockerMove{name, have, want})
			}
		case "not-installed", "config-files":
			// The script installs no package the host does not have.
		default:
			// Without --repair the script stops here and changes nothing.
			if !c.Repair {
				continue
			}
			if !ok {
				want = have
			}
			p.Docker = append(p.Docker, OSDockerMove{name, have, want})
		}
	}
	sort.Slice(p.Docker, func(i, j int) bool { return p.Docker[i].Package < p.Docker[j].Package })
	return p, nil
}

// olderDeb says whether dpkg orders have before want. The versions go to the shell as arguments, never as its text.
func (c OSUpgradeConfig) olderDeb(ctx context.Context, have, want string) (bool, error) {
	_, err := c.Run.Run(ctx, "sh", "-c", `exec dpkg --compare-versions "$1" lt "$2"`, "sh", have, want)
	switch {
	case err == nil:
		return true, nil
	case ExitCode(err) == 1:
		return false, nil
	}
	return false, fmt.Errorf("the versions of a Docker package could not be compared: %w", err)
}

// panelUp says whether the panel's unit runs, by the word systemd prints; one that is starting counts.
func (c OSUpgradeConfig) panelUp(ctx context.Context) bool {
	out, _ := c.Run.Run(ctx, "systemctl", "is-active", osPanelUnit)
	switch strings.TrimSpace(string(out)) {
	case "active", "reloading", "activating":
		return true
	}
	return false
}

// stackRuns says whether a container of the panel runs, by the verb `health` of host-compose.sh: one line per service, "name state
// health exit". A script that fails (no release, no Docker) says nothing runs.
func (c OSUpgradeConfig) stackRuns(ctx context.Context) bool {
	script := c.ComposeScript
	if script == "" {
		script = osComposeScript
	}
	out, err := c.Run.Run(ctx, "sh", script, "health")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		// A paused container is one that runs: its processes are there, and Docker starts it again with the daemon.
		if f := strings.Fields(line); len(f) >= 2 && (f[1] == "running" || f[1] == "restarting" || f[1] == "paused") {
			return true
		}
	}
	return false
}

// unitSince is when systemd last saw the unit become active, "0" for never in this boot. A read that fails is an error and never an empty
// time: that would tell a good note from a stale one wrongly, or go into a new note that the next run drops.
func (c OSUpgradeConfig) unitSince(ctx context.Context) (string, error) {
	out, err := c.Run.Run(ctx, "systemctl", "show", "--property=ActiveEnterTimestampMonotonic", "--value", osPanelUnit)
	if err != nil {
		return "", fmt.Errorf("systemd did not say when the panel last started: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (c OSUpgradeConfig) noteText(ctx context.Context) (string, error) {
	since, err := c.unitSince(ctx)
	if err != nil {
		return "", err
	}
	return UpgradeEnv{BootID: c.BootID}.bootID() + "\n" + since + "\n", nil
}

func (c OSUpgradeConfig) notePath() string { return filepath.Join(c.StateDir, osStackNote) }

func (c OSUpgradeConfig) dropNote() { _ = os.Remove(c.notePath()) }

// owed says whether the note of an earlier run still asks for a start of the panel, and removes one that no longer holds. One that
// cannot be judged stays, and nothing is started on its strength. Call it only when the package lock is free: the apt of a killed run may
// still be on its way to restart Docker.
func (c OSUpgradeConfig) owed(ctx context.Context) bool {
	b, err := os.ReadFile(c.notePath())
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	// A panel that runs needs no start, whatever the note says.
	if err != nil || c.panelUp(ctx) {
		c.dropNote()
		return false
	}
	text, err := c.noteText(ctx)
	if err != nil {
		fmt.Fprintf(c.Out, "os upgrade: an earlier run may have left the panel stopped. It is not started (%v); if it should run, run `sudo systemctl restart %s`, then `sudo ctrlz doctor`\n", err, osPanelUnit)
		return false
	}
	if string(b) != text {
		c.dropNote()
		return false
	}
	if c.UpgradeOpen != nil && c.UpgradeOpen() != nil {
		fmt.Fprintln(c.Out, "os upgrade: an earlier run left the panel stopped. It is not started while an upgrade of the panel is open: finish that upgrade or give it up")
		return false
	}
	return true
}

// startOwed starts the panel for an earlier run, for the run that has nothing to install; down says it did not start.
func (c OSUpgradeConfig) startOwed(ctx context.Context) (down bool, err error) {
	if _, err := os.Lstat(c.notePath()); err != nil {
		return false, nil
	}
	if err := c.awaitDpkg(ctx); err != nil {
		return false, err
	}
	if !c.owed(ctx) {
		return false, nil
	}
	if err := c.startStack(context.WithoutCancel(ctx)); err != nil {
		fmt.Fprintf(c.Out, "os upgrade: %v\n", err)
		return true, nil
	}
	return false, nil
}

// stackNote is what noteStack did: start, that the panel is started after the script; made, that this run put a note where none was.
type stackNote struct{ start, made bool }

// noteStack judges before the script whether the panel is to be started after it, and writes the note. moves says the set moves
// Docker: only then are the containers asked, since nothing else takes down a stack whose unit is not active. A note that cannot be
// written stops such a run, which would have nothing to go by after a cut.
func (c OSUpgradeConfig) noteStack(ctx context.Context, moves bool) (stackNote, error) {
	owed := c.owed(ctx)
	var n stackNote
	n.start = owed || c.panelUp(ctx) || moves && c.stackRuns(ctx)
	if !n.start {
		return n, nil
	}
	// Looked at before the write: a note that owed left here is an earlier run's, which a run that ends early must leave too.
	_, was := os.Lstat(c.notePath())
	text, err := c.noteText(ctx)
	if err == nil {
		err = WriteAtomic(c.StateDir, osStackNote, []byte(text), 0o600, nil)
	}
	n.made = err == nil && errors.Is(was, fs.ErrNotExist)
	if err != nil {
		if moves {
			return n, fmt.Errorf("it cannot be noted that the panel runs (%w): nothing was changed", err)
		}
		fmt.Fprintf(c.Out, "os upgrade: it could not be noted that the panel runs (%v); look at it after this command\n", err)
	}
	return n, nil
}

// startStack starts the panel and drops the note once it runs. `start` on a unit that runs is nothing, and on one that systemd is
// restarting it waits for the end of that.
func (c OSUpgradeConfig) startStack(ctx context.Context) error {
	if !c.panelUp(ctx) {
		fmt.Fprintln(c.Out, "os upgrade: starting the panel, which can take a few minutes")
	}
	if _, err := c.Run.Run(ctx, "systemctl", "start", osPanelUnit); err != nil {
		return errors.New("the panel did not start again: run `sudo systemctl restart " + osPanelUnit + "`, then `sudo ctrlz doctor`")
	}
	c.dropNote()
	return nil
}

// sayPanelDown is the end of a run that moved Docker and started nothing: a boot after a cut may have left Docker or the unit failed,
// and a repair mends the packages without bringing the panel back. It may as well have been stopped on purpose, so it is only said.
func (c OSUpgradeConfig) sayPanelDown(ctx context.Context) {
	if c.panelUp(ctx) || c.stackRuns(ctx) {
		return
	}
	fmt.Fprintf(c.Out, "os upgrade: the panel is not running, and this command did not start it: if it should run, run `sudo systemctl restart %s`, then `sudo ctrlz doctor`\n", osPanelUnit)
}

// judgeAgain looks at Docker once more when the package lock is free: the first look may have read dpkg in the middle of another
// run's transaction, and the operator must have been asked about what the script will find. It says whether the set moves Docker.
func (c OSUpgradeConfig) judgeAgain(ctx context.Context, dir string, m *signv1.Manifest, asked OSPlan) (moves bool, err error) {
	seen := map[string]bool{}
	for _, d := range asked.Docker {
		seen[d.Package] = true
	}
	for {
		p, err := c.plan(ctx, dir, m)
		if err != nil {
			return false, err
		}
		more := false
		for _, d := range p.Docker {
			more = more || !seen[d.Package]
			seen[d.Package] = true
		}
		if !more {
			return len(seen) > 0, nil
		}
		fmt.Fprintln(c.Out, "os upgrade: the packages of this host changed while the command waited")
		if c.Approve == nil {
			return false, errors.New("the set would restart Docker, and nobody was asked: nothing was changed")
		}
		if err := c.Approve(p); err != nil {
			return false, err
		}
		if err := c.awaitDpkg(ctx); err != nil {
			return false, err
		}
	}
}
