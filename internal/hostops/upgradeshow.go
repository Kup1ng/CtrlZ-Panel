package hostops

// What a person sees of a run that is not in their terminal (p7-admin-ops 10.11.6): `ctrlz upgrade --status [--wait]`, and the showing of
// a run that `ctrlz upgrade` or `ctrlz rollback` has just handed to its unit. Both read upgrade.json, the log of the run and the state of
// the unit, and change nothing: a lost terminal or a Ctrl-C ends only the showing.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// UpgradeRunOpen is the exit of `upgrade --status` while a run is open, or has ended with its unit still at the last of it: the number
// of a lock that is busy, try later.
const UpgradeRunOpen = 31

const (
	followEvery = time.Second
	// followSettled is how many looks in a row must find nothing working before a run is taken for over or left: systemd passes through
	// states between two tries, and a run that has ended still writes its audit note.
	followSettled = 3
	// followUnknown is how many looks in a row systemd may fail to answer while a run is open before the showing gives up.
	followUnknown = 60
	// statusLines and statusBytes are how much of the log the status prints.
	statusLines = 40
	statusBytes = 64 << 10
)

// UpgradeView shows the run of upgrade.json.
type UpgradeView struct {
	State UpgradeStateStore
	Log   string
	// Tool is the copy of the tool the unit runs, which the lines name: the installed tool may not know `upgrade --status` yet.
	Tool string
	Unit func(ctx context.Context) (UpgradeUnitState, error)
	// Current names the release in use.
	Current func() (string, error)
	Out     io.Writer
	// Sleep is the pause between two looks; nil is time.Sleep.
	Sleep func(time.Duration)
}

func (v UpgradeView) say(format string, a ...any) { fmt.Fprintf(v.Out, format+"\n", a...) }

// StatusCommand is the command that shows the run and follows it to its end.
func (v UpgradeView) StatusCommand() string { return "sudo " + v.Tool + " upgrade --status --wait" }

// Follow writes the log of the run from the offset from until nothing works on the run, and returns the exit code of the run. open says
// the run is still open: stopped, or with no unit to take it. A cancel of ctx ends only the showing.
func (v UpgradeView) Follow(ctx context.Context, from int64) (code int, open bool) {
	sleep := v.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	off, idle, unknown := from, 0, 0
	for {
		off = v.copyLog(off)
		if ctx.Err() != nil {
			v.detached()
			return UpgradeFailed, true
		}
		u, uerr := v.Unit(ctx)
		if uerr != nil {
			unknown++
		} else {
			unknown = 0
		}
		st, serr := v.State.Read()
		ended := serr == nil && (st == nil || st.Ended)
		switch {
		case uerr != nil && !ended && unknown < followUnknown, uerr == nil && u.Working():
			idle = 0
		default:
			idle++
		}
		if idle >= followSettled {
			v.copyLog(off)
			switch {
			case !ended:
				v.say("upgrade: the run is open and nothing works on it; `sudo %s upgrade --status` says where it stands", v.Tool)
				return UpgradeFailed, true
			case st == nil:
				return UpgradeOK, false
			}
			return st.exitCode(), false
		}
		sleep(followEvery)
	}
}

// detached is what a Ctrl-C leaves on the terminal.
func (v UpgradeView) detached() {
	v.say("\nupgrade: the run goes on in %s without this terminal", UpgradeUnitName)
	v.say("  look again: %s", v.StatusCommand())
	v.say("  pause it:   sudo systemctl stop %s (the same command, or a boot, takes it up again)", UpgradeUnitName)
}

// copyLog writes what the log holds past off and returns the new offset. A log that became shorter was emptied by a new run.
func (v UpgradeView) copyLog(off int64) int64 {
	f, err := os.Open(v.Log)
	if err != nil {
		return off
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return off
	}
	if fi.Size() < off {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return off
	}
	n, _ := io.Copy(v.Out, f)
	return off + n
}

// Status prints the newest run and the end of its log. It returns UpgradeRunOpen while the run is open or its unit is still at work, the
// exit code of the run when it has ended, and 0 when there was none. With wait it follows the log to the end of the run.
func (v UpgradeView) Status(ctx context.Context, wait bool) int {
	st, err := v.State.Read()
	if err != nil {
		v.say("upgrade: %v", err)
		return UpgradeFailed
	}
	if st == nil {
		v.say("upgrade: no upgrade or rollback has run on this host")
		return UpgradeOK
	}
	u, uerr := v.Unit(ctx)
	v.describe(st, u, uerr)
	size := v.tail()
	if wait && (!st.Ended || (uerr == nil && u.Working())) {
		code, open := v.Follow(ctx, size)
		if open && ctx.Err() == nil {
			return UpgradeRunOpen
		}
		return code
	}
	// The end is on disk before the record and the audit note are sent and the unit is disabled: until the unit is done the run has no
	// exit code to give, and a note that is still being written would read as one that nobody writes.
	if !st.Ended || (uerr == nil && u.Working()) {
		return UpgradeRunOpen
	}
	return st.exitCode()
}

func (v UpgradeView) describe(st *UpgradeState, u UpgradeUnitState, uerr error) {
	state := "open"
	if st.Ended {
		state = "ended " + st.State
		if st.Error != "" {
			state += " (" + st.Error + ")"
		}
	}
	v.say("%s: release %s to %s, started %s: %s", st.Kind, st.From, st.To, st.StartedAt, state)
	if cur, err := v.Current(); err == nil {
		v.say("  release in use: %s", cur)
	}
	if !st.Ended {
		at := ""
		if st.StepAt != "" {
			at = ", since " + st.StepAt
		}
		switch {
		case st.RollingBack != "":
			v.say("  going back to release %s%s", st.RollingBack, at)
		case stepUnderway(st) != "":
			v.say("  step: %s%s", stepUnderway(st), at)
		}
		if st.StartedByUnit && st.Tries > 0 {
			way := "forward"
			if st.goingBack() {
				way = "back"
			}
			v.say("  try %d of %d %s", st.Tries, upgradeTries, way)
		}
		switch {
		case uerr != nil:
			v.say("  unit: %s could not be asked", UpgradeUnitName)
		default:
			v.say("  unit: %s is %s (%s)", UpgradeUnitName, u.Active, u.Sub)
		}
	}
	if st.StoppedNode != "" {
		v.say("  stopped at node %s", st.StoppedNode)
	}
	v.say("  next: %s", next(st, u, uerr))
}

// stepUnderway is the step a run is in or was cut in.
func stepUnderway(st *UpgradeState) string {
	for _, s := range opsrec.UpgradeSteps() {
		if w := st.Steps[s]; w == opsrec.StepRunning || w == opsrec.StepFailed {
			return s
		}
	}
	return ""
}

// next is what comes next, in one sentence.
func next(st *UpgradeState, u UpgradeUnitState, uerr error) string {
	switch {
	case st.Ended && uerr == nil && u.Working():
		return "the run has ended and the unit is finishing it; `--wait` follows it"
	case st.Ended && pendingNotes(st):
		return "an audit note is waiting; the same command writes it"
	case st.Ended && st.State == "ok":
		return "nothing; the run is done"
	case st.Ended && st.RolledBack:
		return "nothing; the release that ran before is in use again, healthy"
	case st.Ended && st.Rollback != "" && st.Rollback != "open":
		return "a person has to look: the way back is closed (" + st.Rollback + ")"
	case st.Ended:
		return "a person has to look: `ctrlz doctor`, the log below, and the upgrade page of the documents"
	case uerr == nil && u.Waiting():
		return "the unit takes the run up again after a pause"
	case uerr == nil && u.Working():
		return "the unit is working on it"
	case !st.StartedByUnit:
		return "no unit has the run: the same command, run again, goes on with it"
	case uerr == nil && u.UnitFile == "enabled":
		return "nothing works on it now: the same command goes on at once, and a boot takes it up too"
	}
	return "nothing works on it now: the same command goes on with it, `ctrlz upgrade --abandon` closes it"
}

// tail prints the last lines of the log and returns where the log stands.
func (v UpgradeView) tail() int64 {
	f, err := os.Open(v.Log)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			v.say("upgrade: the log of the run is not readable")
		}
		return 0
	}
	defer f.Close()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0
	}
	start := max(0, size-statusBytes)
	b := make([]byte, size-start)
	if _, err := f.ReadAt(b, start); err != nil && !errors.Is(err, io.EOF) {
		return size
	}
	lines := strings.SplitAfter(string(bytes.TrimRight(b, "\n")), "\n")
	if start > 0 && len(lines) > 1 {
		// The first line of the piece is cut.
		lines = lines[1:]
	}
	if len(lines) > statusLines {
		lines = lines[len(lines)-statusLines:]
	}
	if len(lines) == 1 && lines[0] == "" {
		return size
	}
	v.say("  the log of the run (%s), its end:", v.Log)
	for _, l := range lines {
		v.say("    %s", strings.TrimRight(l, "\n"))
	}
	return size
}

// UpgradeStatusLine is the line of `ctrlz status` for a run that is open or did not end well, and empty otherwise.
func UpgradeStatusLine(st *UpgradeState) string {
	switch {
	case st == nil || st.Ended && st.State == "ok":
		return ""
	case !st.Ended:
		return fmt.Sprintf("%s: a run of release %s to %s is open; `ctrlz upgrade --status` says more", st.Kind, st.From, st.To)
	}
	return fmt.Sprintf("%s: the last run (release %s to %s) ended failed (%s); `ctrlz upgrade --status` says more", st.Kind, st.From, st.To, st.Error)
}
