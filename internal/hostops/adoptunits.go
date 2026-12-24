package hostops

// The units of `ctrlz adopt` (P7 panel conversion 6.1) and AdoptGuard, which installs, arms, starts and removes them. The order is the point:
// the way back is armed and read back before the gate closes (adoptgate.go), the boot rule stands before anything starts Docker again, and
// neither the rule, the gate nor the deadline goes before adopt.json holds the run's result. Each function asks for its own preconditions, so
// a caller can not get the order wrong, and each can be called again after a kill at any point.
//
// The units are not part of a release tree: ApplyHost neither writes nor removes them, so an upgrade in the middle of the seven days in
// which the old side is kept leaves them alone.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

const (
	// AdoptJobUnit is the run itself, AdoptBackUnit the way back and AdoptDeadlineUnit the timer that starts it (6.1).
	AdoptJobUnit      = "ctrlz-adopt-job.service"
	AdoptBackUnit     = "ctrlz-adopt-back.service"
	AdoptDeadlineUnit = "ctrlz-adopt-back.timer"
	// AdoptBootRuleName is the boot rule, below the directory of the units.
	AdoptBootRuleName = "docker.service.d/ctrlz-adopt.conf"

	// adoptCallLimit ends a program that hangs: no call of the guard takes more than seconds on a healthy host.
	adoptCallLimit = time.Minute
)

var (
	// ErrAdoptNotRunning is a step of a run when no run is open without its result.
	ErrAdoptNotRunning = errors.New("hostops: no adopt run is open and without its result")
	// ErrAdoptNotArmed is a way back that would not come by itself.
	ErrAdoptNotArmed = errors.New("hostops: the way back is not armed")
	// ErrAdoptUndecided is a removal of the run's protection before its result is written.
	ErrAdoptUndecided = errors.New("hostops: the run has no result, so nothing of its guard is removed")
	// ErrAdoptRunOpen is a command that needs the run to be over.
	ErrAdoptRunOpen = errors.New("hostops: an adopt run is open")
	// ErrAdoptNoWayBack is a `back` that starts nothing: there is nothing to go back from, nothing may be moved, or the unit could not run.
	ErrAdoptNoWayBack = errors.New("hostops: the way back is not started")
)

// AdoptPaths are the places the guard uses.
type AdoptPaths struct {
	// Work is /var/lib/ctrlz-host/adopt: the copy of the tool the units run, and gate.nft.
	Work string
	// SystemdDir is /etc/systemd/system.
	SystemdDir string
}

// DefaultAdoptPaths are the real places.
func DefaultAdoptPaths() AdoptPaths {
	return AdoptPaths{Work: path.Dir(hostlock.AdoptToolPath), SystemdDir: DefaultHostPaths().SystemdDir}
}

// Tool is the copy of the tool the units run. The installed tool is replaced in the middle of the run, and the old layout has none.
func (p AdoptPaths) Tool() string         { return filepath.Join(p.Work, path.Base(hostlock.AdoptToolPath)) }
func (p AdoptPaths) gateFile() string     { return filepath.Join(p.Work, "gate.nft") }
func (p AdoptPaths) unit(n string) string { return filepath.Join(p.SystemdDir, filepath.FromSlash(n)) }
func (p AdoptPaths) bootRuleFile() string { return p.unit(AdoptBootRuleName) }

// RenderAdoptJob is the job unit. tool is the program it runs.
func RenderAdoptJob(tool string) string {
	return `# The conversion run of ctrlz adopt (P7 panel conversion 6.1). "adopt start" starts it with --no-block, so a lost SSH session ends nothing.
# A run that fails, is killed or runs out of time starts the way back, and no child of it outlives it.
[Unit]
Description=Ctrl Z panel adopt: the conversion run
OnFailure=` + AdoptBackUnit + `

[Service]
Type=oneshot
KillMode=control-group
TimeoutStartSec=900
ExecStart=` + tool + ` adopt job
`
}

// RenderAdoptBack is the unit of the way back. It has no last try and no ExecCondition: a tool that crashed in a condition would read as
// "nothing to do", and the command itself ends with 0 when no run is open.
func RenderAdoptBack(tool string) string {
	return `# The way back of ctrlz adopt (P7 panel conversion 10). A failed run, the deadline, a boot during a run and "adopt back" start it. It has no
# last try: it repeats until it works, 30 seconds apart at first and 5 minutes apart at most.
[Unit]
Description=Ctrl Z panel adopt: the way back to the old panel
After=docker.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=` + tool + ` adopt back --unit
TimeoutStartSec=720
Restart=on-failure
RestartSec=30
RestartSteps=5
RestartMaxDelaySec=300

[Install]
WantedBy=multi-user.target
`
}

// RenderAdoptBootRule is Docker's drop-in of an open run. gate is the file it loads. It runs no part of the tool, and it writes no $ and no %,
// which systemd would expand. grep asks for a drop in each chain, so an empty file, which loads, does not pass for a gate.
func RenderAdoptBootRule(gate string) string {
	var check []string
	for _, chain := range gateChains() {
		check = append(check, "/usr/sbin/nft list chain inet "+AdoptGateTable+" "+chain+" | /usr/bin/grep -q -w drop")
	}
	return `# The boot rule of an open adopt run (P7 panel conversion 6.1, 6.2): Docker starts only behind the gate, so a container of the new release,
# which restarts by itself, can never come up open after a reboot. The 180 seconds end a start that hangs, which would hold back the way back
# that is ordered after Docker.
[Service]
ExecStartPre=/usr/sbin/nft -f ` + gate + `
ExecStartPre=/bin/sh -c '` + strings.Join(check, " && ") + `'
TimeoutStartSec=180
`
}

// AdoptGuard holds an adopt run closed and brings the old panel back when the run does not end.
type AdoptGuard struct {
	Paths AdoptPaths
	Run   Runner
	// State is adopt.json. The guard reads it before it arms, closes and removes; it never writes it.
	State AdoptStore

	// cut is the test seam of a kill: it is asked before every effect, and its error stops the function there.
	cut func(step string) error
	// replace is the test seam of a full disk: it stands in for WriteAtomic.
	replace func(dir, name string, data []byte, mode os.FileMode, check func(tmp string) error) error
	// uptime is the test seam of the clock of the deadline: the time since boot.
	uptime func() (time.Duration, error)
}

func (g AdoptGuard) at(step string) error {
	if g.cut != nil {
		return g.cut(step)
	}
	return nil
}

func (g AdoptGuard) call(ctx context.Context, step, name string, args ...string) ([]byte, error) {
	if err := g.at(step); err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, adoptCallLimit)
	defer cancel()
	return g.Run.Run(cctx, name, args...)
}

// makeDir makes dir and flushes its parent: a directory made just now is as lost in a power cut as the files in it.
func (g AdoptGuard) makeDir(step, dir string, mode os.FileMode) error {
	if err := g.at(step); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	return flushDir(filepath.Dir(dir))
}

// writeFile replaces a file and flushes its directory, and says when the flush failed: the boot rule and the gate must be on the disk
// before the panel is closed on the strength of them. A file that holds data already is left as it is, because a new copy needs room and
// the way back runs on a full disk too.
func (g AdoptGuard) writeFile(step, file string, data []byte, mode os.FileMode, check func(tmp string) error) error {
	if err := g.at(step); err != nil {
		return err
	}
	if !holds(file, data) {
		replace := g.replace
		if replace == nil {
			replace = WriteAtomic
		}
		if err := replace(filepath.Dir(file), filepath.Base(file), data, mode, check); err != nil {
			return fmt.Errorf("writing %s: %w", filepath.Base(file), err)
		}
	}
	return flushDir(filepath.Dir(file))
}

// removeFile removes a file that may be gone already, and flushes its directory.
func (g AdoptGuard) removeFile(step, file string) error {
	if err := g.at(step); err != nil {
		return err
	}
	err := os.Remove(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("removing %s: %w", filepath.Base(file), err)
	}
	return flushDir(filepath.Dir(file))
}

// holds says file is a plain file with exactly data in it.
func holds(file string, data []byte) bool {
	if fi, err := os.Lstat(file); err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(data)) {
		return false
	}
	got, err := os.ReadFile(file)
	return err == nil && bytes.Equal(got, data)
}

// present says something is at file. A look that fails is an error and not "absent": what to do about a run depends on it.
func present(file string) (bool, error) {
	_, err := os.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// BootRule says whether Docker's drop-in of a run is there, the second input of the decision table of 6.4.
func (g AdoptGuard) BootRule() (bool, error) { return present(g.Paths.bootRuleFile()) }

// Verdict is the decision table over what is on the disk now.
func (g AdoptGuard) Verdict() (AdoptVerdict, error) {
	rule, err := g.BootRule()
	if err != nil {
		return AdoptVerdict{}, fmt.Errorf("looking for the boot rule: %w", err)
	}
	return DecideAdopt(g.State.Load(), rule), nil
}

// running is nil while adopt.json reads, is not finished and has no result: the only state in which the run closes anything.
func (g AdoptGuard) running() error {
	f := g.State.Load()
	if !f.Exists || f.Problem != nil || f.Finished || f.State.Result != "" {
		return ErrAdoptNotRunning
	}
	return nil
}

// InstallUnits writes the job, the way back and the timer, and has systemd read them (5.1 step 6). It enables and starts nothing, so it
// opens no run and changes nothing of the old panel. The boot rule is not among them: it is there only while a run is open. A timer that
// is on the disk keeps its point. A new one names no run and a point that nothing starts, since Arm writes its own first.
func (g AdoptGuard) InstallUnits(ctx context.Context) error {
	run, at, ok := g.writtenDeadline()
	if !ok {
		run, at = "", adoptDeadline
	}
	return g.installUnits(ctx, run, at)
}

// installUnits is InstallUnits with the deadline to write.
func (g AdoptGuard) installUnits(ctx context.Context, run string, at time.Duration) error {
	if err := g.makeDir("make the unit directory", g.Paths.SystemdDir, 0o755); err != nil {
		return err
	}
	// The way back first: it is the one that must be there when the rest can not be written.
	for _, u := range []struct{ name, text string }{
		{AdoptBackUnit, RenderAdoptBack(g.Paths.Tool())},
		{AdoptDeadlineUnit, RenderAdoptDeadline(run, at)},
		{AdoptJobUnit, RenderAdoptJob(g.Paths.Tool())},
	} {
		if err := g.writeFile("write "+u.name, g.Paths.unit(u.name), []byte(u.text), 0o644, nil); err != nil {
			return err
		}
	}
	if _, err := g.call(ctx, "reload systemd with the units", "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w", err)
	}
	return nil
}

// Arm is the guard's part of step 2 of 6.3, after the run's file opened it: gate.nft, the units, the way back enabled for boot, the boot
// rule, the deadline, and then the read back of Armed. It leaves the gate unloaded. A second call does not move the deadline: the timer's
// file holds the run and its point, and they are written once.
func (g AdoptGuard) Arm(ctx context.Context, gate GateInput) error {
	if err := g.running(); err != nil {
		return err
	}
	// Without its program the way back could not run, and the boot rule would close the panel at the next boot with nothing to end it.
	if err := g.toolThere(); err != nil {
		return fmt.Errorf("%w: %w", ErrAdoptNotArmed, err)
	}
	run := g.State.Load().State.Run
	at, err := g.deadlineFor(run)
	if err != nil {
		return err
	}
	// The gate's file comes before the boot rule that loads it: a boot between the two must not find a rule without its file.
	if err := g.writeGate(ctx, gate); err != nil {
		return err
	}
	if err := g.installUnits(ctx, run, at); err != nil {
		return err
	}
	if err := g.enableBack(ctx); err != nil {
		return err
	}
	if err := g.makeDir("make docker.service.d", filepath.Dir(g.Paths.bootRuleFile()), 0o755); err != nil {
		return err
	}
	if err := g.writeFile("write the boot rule", g.Paths.bootRuleFile(), []byte(RenderAdoptBootRule(g.Paths.gateFile())), 0o644, nil); err != nil {
		return err
	}
	if _, err := g.call(ctx, "reload systemd with the boot rule", "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w", err)
	}
	if _, err := g.call(ctx, "start the deadline", "systemctl", "start", AdoptDeadlineUnit); err != nil {
		return fmt.Errorf("systemctl start %s failed: %w", AdoptDeadlineUnit, err)
	}
	return g.Armed(ctx)
}

// EnableBack makes the way back start at the next boot, before a run is open. Arm comes after the write that opens the run, and a power
// cut between the two would otherwise leave a run that nothing ends: OnFailure= of the job does not outlive a boot, and there is no
// boot rule or timer yet. With no run open the unit reads `nothing`, disables itself and ends, so enabling it early costs nothing.
func (g AdoptGuard) EnableBack(ctx context.Context) error {
	if err := g.toolThere(); err != nil {
		return fmt.Errorf("%w: %w", ErrAdoptNotArmed, err)
	}
	if err := g.InstallUnits(ctx); err != nil {
		return err
	}
	return g.enableBack(ctx)
}

func (g AdoptGuard) enableBack(ctx context.Context) error {
	if _, err := g.call(ctx, "enable the way back", "systemctl", "enable", AdoptBackUnit); err != nil {
		return fmt.Errorf("systemctl enable %s failed: %w", AdoptBackUnit, err)
	}
	// The link that `enable` made is what brings the old panel after a power cut.
	return g.flushWants()
}

func (g AdoptGuard) flushWants() error {
	if err := g.at("flush the enabled units"); err != nil {
		return err
	}
	err := flushDir(filepath.Join(g.Paths.SystemdDir, "multi-user.target.wants"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// toolThere is nil when the program that the job and the way back run is where their units name it.
func (g AdoptGuard) toolThere() error {
	fi, err := os.Lstat(g.Paths.Tool())
	if err != nil {
		return fmt.Errorf("there is no copy of the tool: %w", err)
	}
	if !runnable(fi) {
		return fmt.Errorf("the copy of the tool is not a program at %s", g.Paths.Tool())
	}
	return nil
}

// Armed is nil when the way back would come by itself now: the tool it runs is there, the unit is enabled, the boot rule is on the disk and
// read by systemd, the file the rule loads is a gate that nft takes, and the deadline waits for the point its file names.
func (g AdoptGuard) Armed(ctx context.Context) error {
	no := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrAdoptNotArmed}, a...)...)
	}
	if err := g.toolThere(); err != nil {
		return no("%w", err)
	}
	out, err := g.call(ctx, "read the way back", "systemctl", "is-enabled", AdoptBackUnit)
	if err != nil {
		return no("%s is not enabled: %w", AdoptBackUnit, err)
	}
	if strings.TrimSpace(string(out)) != "enabled" {
		return no("%s is not enabled", AdoptBackUnit)
	}
	rule, err := os.ReadFile(g.Paths.bootRuleFile())
	if err != nil {
		return no("there is no boot rule: %w", err)
	}
	if string(rule) != RenderAdoptBootRule(g.Paths.gateFile()) {
		return no("the boot rule is not the one of this run")
	}
	out, err = g.call(ctx, "read Docker's drop-ins", "systemctl", "show", "docker.service", "--property=DropInPaths")
	if err != nil {
		return no("Docker's drop-ins can not be read: %w", err)
	}
	if !slices.Contains(strings.Fields(unitProperties(out)["DropInPaths"]), g.Paths.bootRuleFile()) {
		return no("systemd has not read the boot rule for docker.service")
	}
	if err := g.checkGateFile(ctx); err != nil {
		return no("the gate of the boot rule would not close: %w", err)
	}
	return g.DeadlineWaiting(ctx)
}

// unitProperties reads the Name=value lines of `systemctl show`.
func unitProperties(out []byte) map[string]string {
	p := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			p[k] = v
		}
	}
	return p
}

func (g AdoptGuard) activeState(ctx context.Context, unit string) (string, error) {
	out, err := g.call(ctx, "read "+unit, "systemctl", "show", unit, "--property=ActiveState")
	if err != nil {
		return "", fmt.Errorf("systemctl show %s failed: %w", unit, err)
	}
	s := unitProperties(out)["ActiveState"]
	if s == "" {
		return "", fmt.Errorf("hostops: systemd gave no state of %s", unit)
	}
	return s, nil
}

// stopped says a unit in this state runs nothing.
func stopped(state string) bool { return state == "inactive" || state == "failed" }

func (g AdoptGuard) stopUnit(ctx context.Context, unit string) error {
	state, err := g.activeState(ctx, unit)
	if err != nil || stopped(state) {
		return err
	}
	if _, err := g.call(ctx, "stop "+unit, "systemctl", "stop", unit); err != nil {
		return fmt.Errorf("systemctl stop %s failed: %w", unit, err)
	}
	return nil
}

// StartJob starts the run and returns (6.1): the run goes on when the session that started it is lost. It refuses while a run is open, since
// a second job would fail on the open file and its failure would start the way back of the first. It refuses without the copy of the
// tool too: the job would fail, and the way back that follows has no program either and would be tried again for ever.
func (g AdoptGuard) StartJob(ctx context.Context) error {
	v, err := g.Verdict()
	if err != nil {
		return err
	}
	if v.Action != AdoptNothing {
		return ErrAdoptRunOpen
	}
	if err := g.toolThere(); err != nil {
		return err
	}
	if err := g.InstallUnits(ctx); err != nil {
		return err
	}
	if _, err := g.call(ctx, "start the run", "systemctl", "start", "--no-block", AdoptJobUnit); err != nil {
		return fmt.Errorf("systemctl start %s failed: %w", AdoptJobUnit, err)
	}
	return nil
}

// StartBack starts the way back now, for `adopt back` typed by hand. It may be called in any state, and it starts the unit only when there
// is something to do and a program to do it: the decision table says to go back or to finish, and the copy of the tool is there. Otherwise
// it writes and starts nothing and returns ErrAdoptNoWayBack. After `adopt cleanup` a written unit would name a removed program and be
// tried every five minutes until a reboot. A try that already runs is neither started twice nor killed.
//
// Between two tries the unit waits for up to five minutes, and a plain start does not end that wait (systemd 254 and later queue the job
// until it is over), so a unit that waits is restarted. That is the moment this command is typed at: the cause was just repaired.
func (g AdoptGuard) StartBack(ctx context.Context) error {
	v, err := g.Verdict()
	if err != nil {
		return err
	}
	if v.Action != AdoptRevert && v.Action != AdoptFinish {
		return fmt.Errorf("%w: %s", ErrAdoptNoWayBack, v.Say)
	}
	if err := g.toolThere(); err != nil {
		return fmt.Errorf("%w: %w", ErrAdoptNoWayBack, err)
	}
	// Writing the units repairs them and is no condition of the start: on a full disk (F3) a rewrite fails while the installed unit
	// starts all the same.
	installErr := g.InstallUnits(ctx)
	verb := "start"
	out, err := g.call(ctx, "read the wait of the way back", "systemctl", "show", AdoptBackUnit, "--property=SubState")
	// The prefix takes "auto-restart-queued" of newer systemd with it. A state that can not be read leaves the start, which kills nothing.
	if err == nil && strings.HasPrefix(unitProperties(out)["SubState"], "auto-restart") {
		verb = "restart"
	}
	if _, err := g.call(ctx, "start the way back", "systemctl", verb, "--no-block", AdoptBackUnit); err != nil {
		return errors.Join(fmt.Errorf("systemctl %s %s failed: %w", verb, AdoptBackUnit, err), installErr)
	}
	return nil
}

// StopJob is step 1 of the way back: every process of the run is killed and the unit is read back as dead. A stop alone would give a hung
// step systemd's 90 seconds.
func (g AdoptGuard) StopJob(ctx context.Context) error {
	state, err := g.activeState(ctx, AdoptJobUnit)
	if err != nil || stopped(state) {
		return err
	}
	if err := g.at("kill the run"); err != nil {
		return err
	}
	kctx, cancel := context.WithTimeout(ctx, adoptCallLimit)
	defer cancel()
	// A run that ended by itself in between has nothing to kill; the read back below is what decides.
	_, _ = g.Run.Run(kctx, "systemctl", "kill", "--signal=SIGKILL", AdoptJobUnit)
	if _, err := g.call(ctx, "stop the run", "systemctl", "stop", AdoptJobUnit); err != nil {
		return fmt.Errorf("systemctl stop %s failed: %w", AdoptJobUnit, err)
	}
	if state, err = g.activeState(ctx, AdoptJobUnit); err != nil {
		return err
	}
	if !stopped(state) {
		return fmt.Errorf("hostops: %s still runs after its kill", AdoptJobUnit)
	}
	return nil
}

// StandDown is the last step of a run, and what the way back does when no run is open: it disables itself, so no boot starts it again. A run
// that finished is also left with no boot rule, gate or deadline, whatever a cut finish left behind; its result allows that. A job that
// failed loses the failed mark.
func (g AdoptGuard) StandDown(ctx context.Context) error {
	v, err := g.Verdict()
	if err != nil {
		return err
	}
	if v.Action != AdoptNothing {
		return ErrAdoptRunOpen
	}
	if f := g.State.Load(); f.Exists {
		if err := g.OpenGate(ctx); err != nil {
			return err
		}
	}
	if err := g.disableBack(ctx); err != nil {
		return err
	}
	return g.clearFailed(ctx, AdoptJobUnit)
}

// clearFailed takes the failed mark off a unit of the guard. A run that goes back leaves its job failed, `stop` does not clear that, and
// the next `adopt check` refuses a host with a failed ctrlz-* unit (3, item 16). The journal and `code` in adopt.json keep the cause.
func (g AdoptGuard) clearFailed(ctx context.Context, unit string) error {
	state, err := g.activeState(ctx, unit)
	if err != nil || state != "failed" {
		return err
	}
	if _, err := g.call(ctx, "clear the failure of "+unit, "systemctl", "reset-failed", unit); err != nil {
		return fmt.Errorf("systemctl reset-failed %s failed: %w", unit, err)
	}
	return nil
}

func (g AdoptGuard) disableBack(ctx context.Context) error {
	// `disable` fails for a unit that was never written.
	if ok, err := present(g.Paths.unit(AdoptBackUnit)); err != nil || !ok {
		return err
	}
	if _, err := g.call(ctx, "disable the way back", "systemctl", "disable", AdoptBackUnit); err != nil {
		return fmt.Errorf("systemctl disable %s failed: %w", AdoptBackUnit, err)
	}
	return nil
}

// RemoveUnits takes the three units off the host, for `adopt cleanup`: after a run that is over, or after a `prepare` that was never
// started. It refuses while a run is open and while a boot rule is there.
func (g AdoptGuard) RemoveUnits(ctx context.Context) error {
	v, err := g.Verdict()
	if err != nil {
		return err
	}
	rule, err := g.BootRule()
	if err != nil {
		return err
	}
	if v.Action != AdoptNothing || rule {
		return ErrAdoptRunOpen
	}
	if err := g.disableBack(ctx); err != nil {
		return err
	}
	if err := g.stopUnit(ctx, AdoptDeadlineUnit); err != nil {
		return err
	}
	names := []string{AdoptDeadlineUnit, AdoptJobUnit, AdoptBackUnit}
	// Before the files go: a failed unit whose file is gone stays listed as failed until a reboot.
	for _, name := range names {
		if err := g.clearFailed(ctx, name); err != nil {
			return err
		}
	}
	for _, name := range names {
		if err := g.removeFile("remove "+name, g.Paths.unit(name)); err != nil {
			return err
		}
	}
	if _, err := g.call(ctx, "reload systemd without the units", "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w", err)
	}
	return nil
}
