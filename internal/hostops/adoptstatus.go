package hostops

// `ctrlz adopt status [--wait]` (P7 panel conversion 6.1): what the run has done and what is left, from the files and the units. It
// takes no lock and changes nothing, so it answers while the job works. It is how the morning after finds out.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

const (
	adoptStatusPoll = 5 * time.Second
	// adoptStatusWaitMax is longer than the window at its longest (WINDOW_CLOSED_MAX_MIN) with some tries of the way back after it.
	adoptStatusWaitMax = 40 * time.Minute
)

// The exit codes of `adopt status` beyond 0 (nothing or adopted).
const (
	AdoptStatusReverted = 1
	AdoptStatusOpen     = 30
)

// AdoptStatus is what `status` reports.
type AdoptStatus struct {
	Found   AdoptFound
	Verdict AdoptVerdict
	// Job and Back are the states systemd gives the two units.
	Job, Back string
	// Refused is why the job of the last `start` changed nothing.
	Refused  []AdoptRefusal
	Prepared *AdoptPrepared
	// KEKRoot are the places where the root key still lies on this host.
	KEKRoot []string
	// Left is what a run that went back, or a `prepare` that was never started, left here: none of it holds tenant data.
	Left []string
}

// ReadAdoptStatus reads the state of the conversion. A unit state that can not be read is "unknown".
func ReadAdoptStatus(ctx context.Context, env AdoptWindowEnv) (AdoptStatus, error) {
	env = env.limited()
	guard := env.guard()
	s := AdoptStatus{Found: env.store().Load(), Job: "unknown", Back: "unknown"}
	var err error
	if s.Verdict, err = guard.Verdict(); err != nil {
		return s, err
	}
	if state, err := guard.activeState(ctx, AdoptJobUnit); err == nil {
		s.Job = state
	}
	if state, err := guard.activeState(ctx, AdoptBackUnit); err == nil {
		s.Back = state
	}
	if b, err := readCapped(filepath.Join(env.Guard.Work, adoptStartResultName), 256<<10); err == nil {
		var res adoptStartResult
		if json.Unmarshal(b, &res) == nil {
			s.Refused = res.Refused
		}
	}
	if p, err := ReadAdoptPrepared(env.Guard.Work, env.Now()); err == nil {
		s.Prepared = &p
	}
	if s.Verdict.Action == AdoptNothing && (!s.Found.Exists || s.Found.State.Result == hostlock.AdoptReverted) {
		s.Left = adoptLeftBehind(env)
	}
	for _, dir := range []string{filepath.Join(env.Paths.Opt, "secrets"), env.Paths.Secrets} {
		if file := filepath.Join(dir, "kek_root"); fileThere(file) {
			s.KEKRoot = append(s.KEKRoot, file)
		}
	}
	return s, nil
}

func fileThere(file string) bool {
	_, err := os.Lstat(file)
	return err == nil
}

// Exit is the code of the command: 0 adopted or nothing begun, 1 gone back, 30 a run is open or the job is at work, 9 the last start
// was refused. The job counts before it has written anything, so that a status right after `start` does not read as done.
func (s AdoptStatus) Exit() int {
	switch {
	case s.Verdict.Open || s.Verdict.Action == AdoptRevert || s.Job != "unknown" && !stopped(s.Job):
		return AdoptStatusOpen
	case len(s.Refused) > 0:
		return AdoptRefused
	case s.Found.State.Result == hostlock.AdoptReverted:
		return AdoptStatusReverted
	}
	return 0
}

// settled says nothing is at work and nothing is about to be: what `--wait` waits for.
func (s AdoptStatus) settled() bool {
	if !stopped(s.Job) {
		return false
	}
	// A file that nobody will move is as settled as it gets.
	return s.Verdict.Action == AdoptNothing && stopped(s.Back) || s.Verdict.Action == AdoptAskPerson
}

// progress is the line `--wait` prints when it changes.
func (s AdoptStatus) progress() string {
	st := s.Found.State
	if !s.Found.Exists {
		return "job " + s.Job
	}
	return strings.TrimSpace(fmt.Sprintf("step %d %s %s", st.Step, st.Result, st.Code)) + ", job " + s.Job + ", way back " + s.Back
}

// Print writes the answer. tool is the copy of the tool, whose path works in every state of the host.
func (s AdoptStatus) Print(w io.Writer, tool string) {
	// Printable: a refusal of the last start carries what a container's file or a node's row said, and this goes to root's terminal.
	p := func(format string, a ...any) { fmt.Fprintln(w, Printable(fmt.Sprintf(format, a...))) }
	st := s.Found.State
	switch {
	case s.Found.Exists && s.Found.Problem != nil:
		p("adopt: %s", s.Verdict.Say)
	case s.Found.Exists:
		p("adopt: run %s of release %s, started %s", st.Run, st.Release, st.StartedAt)
		if st.StoppedAt == "" {
			p("  the old panel was not stopped")
		} else {
			p("  the old panel was stopped at %s", st.StoppedAt)
		}
		result := st.Result
		if result == "" {
			result = "none"
		}
		p("  step %d, result %s, code %s, finished %s", st.Step, result, orDash(st.Code), orDash(st.FinishedAt))
		if st.Result == hostlock.AdoptAdopted && st.NotePending {
			p("  the audit event of the conversion is not written yet; the cleanup timer writes it")
		}
		if st.RemoveAfter != "" && st.RemovedAt == "" {
			p("  the old panel's files are kept until %s; `%s adopt cleanup` removes them earlier", st.RemoveAfter, tool)
		}
		if st.RemovedAt != "" {
			p("  what the run left was removed at %s", st.RemovedAt)
		}
		if st.BelowFloor {
			p("  this host has less memory than the profile asks for")
		}
		p("  %s", s.Verdict.Say)
	default:
		p("adopt: no run is recorded")
		if s.Prepared != nil {
			p("  release %s was rehearsed at %s and can be started", s.Prepared.Release, s.Prepared.RehearsedAt)
		}
	}
	p("  %s is %s, %s is %s", AdoptJobUnit, s.Job, AdoptBackUnit, s.Back)
	for _, r := range s.Refused {
		p("  the last start was refused: %s: %s", r.Word, r.Detail)
	}
	for _, f := range s.KEKRoot {
		p("  the root key is on this host at %s", f)
	}
	if len(s.Left) > 0 {
		p("  left on this host, with no tenant data in it; `%s adopt cleanup` removes it:", tool)
		for _, l := range s.Left {
			p("    %s", l)
		}
	}
	if s.Verdict.Open || s.Verdict.Action == AdoptRevert {
		p("  to go back now: %s adopt back", tool)
		p("  to stop a way back that repeats: systemctl stop %s", AdoptBackUnit)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// WaitAdoptStatus is `status --wait`: it reads until the units rest twice in a row and no run is open, or the bound is reached, and
// prints each change. It only reads.
func WaitAdoptStatus(ctx context.Context, env AdoptWindowEnv, w io.Writer) (AdoptStatus, error) {
	last, settled := "", 0
	for waited := time.Duration(0); ; waited += adoptStatusPoll {
		s, err := ReadAdoptStatus(ctx, env)
		if err != nil {
			return s, err
		}
		if line := s.progress(); line != last {
			last = line
			fmt.Fprintln(w, "adopt: "+line)
		}
		if s.settled() {
			settled++
		} else {
			settled = 0
		}
		if settled >= 2 || waited >= adoptStatusWaitMax {
			return s, nil
		}
		if err := env.sleep(ctx, adoptStatusPoll); err != nil {
			return s, err
		}
	}
}
