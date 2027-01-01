package hostops

// The unit of a run of `ctrlz upgrade` or `ctrlz rollback` (p7-admin-ops 10.11). The command that was typed does everything up to the
// write that opens the run, puts this unit in place and shows its log; the unit takes up whatever run is open in upgrade.json. So a lost
// session ends only the showing, and systemd starts the run again after a kill, and at a boot while it is open.
//
// The unit is written here and is not part of a release tree: ApplyHost in step `host` of the run it carries neither replaces nor removes
// it. Its text holds no release, no path of an archive, no flag and nothing secret.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// UpgradeUnitName is the unit of the run.
	UpgradeUnitName = "ctrlz-upgrade-run.service"
	// UpgradeLogFile is what the tries of a run write, below the ops directory. It is emptied when a new run opens.
	UpgradeLogFile = "upgrade.log"
	// upgradeStartLimit bounds a start of the unit: it is ordered after ctrlz-panel.service, whose own start is bounded at 420 s.
	upgradeStartLimit = 8 * time.Minute
	// upgradeStopLimit is above the unit's TimeoutStopSec, so that systemd and not this tool ends a stop that hangs.
	upgradeStopLimit = 3 * time.Minute
	// upgradeStartBurst is how often systemd starts the unit in a day, the bound when the tries of a run can not be written. It is above
	// every start that is counted: six forward and five back when both ways are closed by kills, then four more for a record of the end
	// that does not go. It has room besides for tries that found the host lock busy, which are not counted.
	upgradeStartBurst = 24
)

// UpgradeUnit is the unit of a run as the engine drives it. A nil one runs the steps in the process of the command.
type UpgradeUnit interface {
	// Start puts the copy of the tool and the unit in place, enables it and starts it. It is called under the host lock, before the run
	// is opened or changed, so the unit waits for the lock and reads what the caller wrote. newRun empties the log.
	Start(ctx context.Context, newRun bool) error
	// Stop ends a wait or a try of the unit and keeps it from coming back.
	Stop(ctx context.Context) error
	// Disable keeps the unit from coming back without stopping it, for the run inside it that has ended.
	Disable(ctx context.Context) error
}

// UpgradeUnitPaths are the places of the unit.
type UpgradeUnitPaths struct {
	// Work holds the copy of the tool the unit runs: the installed tool is replaced in the middle of an upgrade.
	Work       string
	SystemdDir string
	Log        string
}

// UpgradeUnitPathsOf are the places below those of the host.
func UpgradeUnitPathsOf(h HostPaths) UpgradeUnitPaths {
	return UpgradeUnitPaths{Work: filepath.Join(h.StateDir, "upgrade"), SystemdDir: h.SystemdDir, Log: filepath.Join(h.OpsDir, UpgradeLogFile)}
}

// Tool is the copy of the tool the unit runs.
func (p UpgradeUnitPaths) Tool() string     { return filepath.Join(p.Work, "ctrlz") }
func (p UpgradeUnitPaths) unitFile() string { return filepath.Join(p.SystemdDir, UpgradeUnitName) }

// RenderUpgradeUnit is the unit. tool is the program it runs and log the file both of its outputs are appended to.
func RenderUpgradeUnit(tool, log string) string {
	return `# The run of ctrlz upgrade or ctrlz rollback (p7-admin-ops 10.11). The command that was typed writes this file, starts the unit and shows
# its log, so a lost session ends only the showing. systemd starts it again after a kill, and at a boot while a run is open. It ends with 0
# when the run has ended, whatever the end. There is no deadline: a migration that still moves is never cut.
[Unit]
Description=Ctrl Z panel: the run of ctrlz upgrade or rollback
# At a boot the panel that the link names is brought up first.
After=docker.service ctrlz-panel.service
# The bound when the tries of the run can not be written. It is above every start that is counted, so it never ends a run that is still counted.
StartLimitIntervalSec=1d
StartLimitBurst=` + strconv.Itoa(upgradeStartBurst) + `

[Service]
Type=exec
ExecStart=` + tool + ` upgrade --job
Restart=on-failure
RestartSec=10
RestartSteps=4
RestartMaxDelaySec=120
KillMode=mixed
TimeoutStopSec=90
StandardOutput=append:` + log + `
StandardError=append:` + log + `

[Install]
# Enabled only while a run is open.
WantedBy=multi-user.target
`
}

// UpgradeRunUnit is the unit on a host.
type UpgradeRunUnit struct {
	Paths UpgradeUnitPaths
	Run   Runner
	// Binary reads the program that was typed; nil reads the running one.
	Binary func() ([]byte, error)

	// cut is the seam of the kill tests.
	cut  func(step string) error
	from int64
}

func (u *UpgradeRunUnit) kit() unitKit { return unitKit{run: u.Run, cut: u.cut} }

// LogFrom is where the log stood when Start was called: what the unit writes for the command that started it begins there.
func (u *UpgradeRunUnit) LogFrom() int64 { return u.from }

// Start implements UpgradeUnit. Everything the unit needs after a power cut is flushed to disk before it is started.
func (u *UpgradeRunUnit) Start(ctx context.Context, newRun bool) error {
	k, p := u.kit(), u.Paths
	read := u.Binary
	if read == nil {
		read = runningBinary
	}
	tool, err := read()
	if err != nil {
		return fmt.Errorf("the running tool could not be read: %w", err)
	}
	if err := k.makeDir("make the work directory", p.Work, 0o700); err != nil {
		return fmt.Errorf("the work directory of the run: %w", err)
	}
	if err := k.writeFile("copy the tool", p.Tool(), tool, 0o755, nil); err != nil {
		return err
	}
	if err := k.makeDir("make the unit directory", p.SystemdDir, 0o755); err != nil {
		return err
	}
	if err := k.writeFile("write the unit", p.unitFile(), []byte(RenderUpgradeUnit(p.Tool(), p.Log)), 0o644, nil); err != nil {
		return err
	}
	// Before the start: systemd opens the log when it starts the unit, and a file put in its place later would not be written.
	if err := u.openLog(newRun); err != nil {
		return fmt.Errorf("the log of the run: %w", err)
	}
	if _, err := k.call(ctx, "reload systemd", "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w", err)
	}
	if _, err := k.call(ctx, "enable the unit", "systemctl", "enable", UpgradeUnitName); err != nil {
		return fmt.Errorf("systemctl enable %s failed: %w", UpgradeUnitName, err)
	}
	if err := k.flushWants(p.SystemdDir); err != nil {
		return err
	}
	// A unit that reached its start limit would refuse the start. There is nothing to reset on a unit systemd has not loaded yet.
	_, _ = k.call(ctx, "forget a failed run", "systemctl", "reset-failed", UpgradeUnitName)
	// A plain start does not end the pause between two tries (systemd 254 and later queue the job until the pause is over).
	verb := "start"
	out, err := k.call(ctx, "read the wait of the unit", "systemctl", "show", UpgradeUnitName, "--property=SubState")
	if err == nil && strings.HasPrefix(unitProperties(out)["SubState"], "auto-restart") {
		verb = "restart"
	}
	if _, err := k.callWithin(ctx, upgradeStartLimit, "start the unit", "systemctl", verb, UpgradeUnitName); err != nil {
		return fmt.Errorf("systemctl %s %s failed: %w", verb, UpgradeUnitName, err)
	}
	return nil
}

// openLog makes the log, root only, and empties it for a new run. It is truncated in place and not replaced, so that a try that has it
// open goes on writing to the file the operator reads.
func (u *UpgradeRunUnit) openLog(newRun bool) error {
	if err := u.kit().at("open the log"); err != nil {
		return err
	}
	dir := filepath.Dir(u.Paths.Log)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The log of an open run exists already and is opened again, so the open goes through a root of its directory and stays inside it.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(filepath.Base(u.Paths.Log), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if newRun {
		err = f.Truncate(0)
	}
	var fi os.FileInfo
	if err == nil {
		fi, err = f.Stat()
	}
	if err == nil {
		u.from = fi.Size()
		err = f.Chmod(0o600)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Stop implements UpgradeUnit.
func (u *UpgradeRunUnit) Stop(ctx context.Context) error {
	if ok, err := present(u.Paths.unitFile()); err != nil || !ok {
		return err
	}
	k := u.kit()
	_, stopErr := k.callWithin(ctx, upgradeStopLimit, "stop the unit", "systemctl", "stop", UpgradeUnitName)
	if stopErr != nil {
		stopErr = fmt.Errorf("systemctl stop %s failed: %w", UpgradeUnitName, stopErr)
	}
	// A unit left failed is listed by `systemctl --failed` and refuses `adopt check`.
	_, _ = k.call(ctx, "forget a failed run", "systemctl", "reset-failed", UpgradeUnitName)
	return errors.Join(stopErr, u.Disable(ctx))
}

// Disable implements UpgradeUnit.
func (u *UpgradeRunUnit) Disable(ctx context.Context) error {
	// `disable` fails for a unit that was never written.
	if ok, err := present(u.Paths.unitFile()); err != nil || !ok {
		return err
	}
	k := u.kit()
	if _, err := k.call(ctx, "disable the unit", "systemctl", "disable", UpgradeUnitName); err != nil {
		return fmt.Errorf("systemctl disable %s failed: %w", UpgradeUnitName, err)
	}
	return k.flushWants(u.Paths.SystemdDir)
}

// UpgradeUnitState is what systemd says of the unit.
type UpgradeUnitState struct{ Active, Sub, UnitFile string }

// Working says the unit runs a try or waits for its next one.
func (s UpgradeUnitState) Working() bool {
	switch s.Active {
	case "active", "activating", "reloading", "deactivating":
		return true
	}
	return false
}

// Waiting says the unit is in the pause between two tries.
func (s UpgradeUnitState) Waiting() bool { return strings.HasPrefix(s.Sub, "auto-restart") }

// ReadUpgradeUnit asks systemd for the state of the unit. A unit that was never written is inactive.
func ReadUpgradeUnit(ctx context.Context, run Runner) (UpgradeUnitState, error) {
	cctx, cancel := context.WithTimeout(ctx, unitCallLimit)
	defer cancel()
	out, err := run.Run(cctx, "systemctl", "show", UpgradeUnitName, "--property=ActiveState", "--property=SubState", "--property=UnitFileState")
	if err != nil {
		return UpgradeUnitState{}, fmt.Errorf("systemctl show %s failed: %w", UpgradeUnitName, err)
	}
	p := unitProperties(out)
	if p["ActiveState"] == "" {
		return UpgradeUnitState{}, fmt.Errorf("hostops: systemd gave no state of %s", UpgradeUnitName)
	}
	return UpgradeUnitState{Active: p["ActiveState"], Sub: p["SubState"], UnitFile: p["UnitFileState"]}, nil
}

// runningBinary reads the program of this process. /proc/self/exe is that program itself, also after the file it was started from was
// replaced or removed, so there is no other way to ask for it.
func runningBinary() ([]byte, error) { return readCapped("/proc/self/exe", adoptToolCap) }
