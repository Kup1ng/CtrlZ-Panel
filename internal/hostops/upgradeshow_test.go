package hostops

// What a person sees of a run that is in its unit (p7-admin-ops 10.11.6). The showing reads three things and changes none, so its tests
// give it a state file, a log and the states systemd would answer.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

type showKit struct {
	t     *testing.T
	v     UpgradeView
	out   *bytes.Buffer
	units []UpgradeUnitState // one for every look; the last one stays
	errs  []error            // the answer of systemd at a look, beside the state
	looks int
	// atLook runs at a look, as the run goes on while it is shown.
	atLook map[int]func()
}

var (
	unitRunning = UpgradeUnitState{Active: "active", Sub: "running", UnitFile: "enabled"}
	unitPausing = UpgradeUnitState{Active: "activating", Sub: "auto-restart", UnitFile: "enabled"}
	unitEnded   = UpgradeUnitState{Active: "inactive", Sub: "dead", UnitFile: "disabled"}
)

func newShowKit(t *testing.T) *showKit {
	dir := t.TempDir()
	s := &showKit{t: t, out: &bytes.Buffer{}, units: []UpgradeUnitState{unitEnded}, atLook: map[int]func(){}}
	s.v = UpgradeView{
		State: UpgradeStateStore{Dir: dir}, Log: filepath.Join(dir, UpgradeLogFile), Tool: "/var/lib/ctrlz-host/upgrade/ctrlz", Out: s.out,
		Current: func() (string, error) { return "26.11.0", nil },
		Unit: func(context.Context) (UpgradeUnitState, error) {
			i := s.looks
			s.looks++
			if f := s.atLook[i]; f != nil {
				f()
			}
			var err error
			if i < len(s.errs) {
				err = s.errs[i]
			}
			return s.units[min(i, len(s.units)-1)], err
		},
		Sleep: func(time.Duration) {
			if s.looks > 200 {
				t.Fatalf("the showing never ended\n%s", s.out)
			}
		},
	}
	return s
}

func (s *showKit) state(st UpgradeState) {
	s.t.Helper()
	if st.Run == "" {
		st.Run, st.Kind, st.From, st.To, st.StartedAt = "r1", string(opsrec.KindUpgrade), "26.11.0", "26.12.0", "2026-12-04T12:00:00Z"
	}
	if err := s.v.State.Write(&st); err != nil {
		s.t.Fatal(err)
	}
}

func (s *showKit) log(line string) {
	s.t.Helper()
	f, err := os.OpenFile(s.v.Log, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err == nil {
		_, err = io.WriteString(f, line+"\n")
		_ = f.Close()
	}
	if err != nil {
		s.t.Fatal(err)
	}
}

// The showing of a run ends with the code the run would have given in the terminal, for every end.
// Mutation: reading failCode alone (a rolled back run shows 1), or 0 for a run whose audit note is waiting.
func TestFollowEndsWithTheCodeOfTheRun(t *testing.T) {
	for _, c := range []struct {
		st   UpgradeState
		want int
	}{
		{UpgradeState{Ended: true, State: "ok", Notes: []string{EventReleaseUpgraded}}, UpgradeOK},
		{UpgradeState{Ended: true, State: "ok"}, UpgradeNotesPending},
		{UpgradeState{Ended: true, State: "failed", Exit: UpgradeFailed}, UpgradeFailed},
		{UpgradeState{Ended: true, State: "failed", Exit: UpgradeStoppedAtNode}, UpgradeStoppedAtNode},
		{UpgradeState{Ended: true, State: "failed", Exit: UpgradeRolledBack, RolledBack: true}, UpgradeRolledBack},
		{UpgradeState{Ended: true, State: "failed", Exit: UpgradeWayBackClosed}, UpgradeWayBackClosed},
	} {
		s := newShowKit(t)
		s.state(c.st)
		if code, open := s.v.Follow(context.Background(), 0); code != c.want || open {
			t.Errorf("%+v: %d, open %v, want %d", c.st, code, open, c.want)
		}
	}
}

// While the unit runs or waits for its next try, the log is shown as it grows, from where this run's part of it begins; systemd states
// between two tries do not end the showing.
// Mutations: ending at the first look that finds the unit idle, taking auto-restart for an end, showing the log from its start.
func TestFollowShowsTheLogUntilNothingWorks(t *testing.T) {
	s := newShowKit(t)
	s.state(UpgradeState{})
	s.log("an earlier line")
	from := int64(len("an earlier line\n"))
	s.units = []UpgradeUnitState{unitRunning, unitRunning, unitPausing, unitEnded, unitRunning, unitEnded}
	s.atLook[1] = func() { s.log("step backup") }
	s.atLook[3] = func() { s.log("step nodes") }
	s.atLook[5] = func() {
		s.log("release 26.12.0 is in use")
		s.state(UpgradeState{Run: "r1", Kind: string(opsrec.KindUpgrade), Ended: true, State: "ok", Notes: []string{EventReleaseUpgraded}})
	}
	code, open := s.v.Follow(context.Background(), from)
	if code != UpgradeOK || open || s.looks < 8 {
		t.Fatalf("%d, open %v after %d looks\n%s", code, open, s.looks, s.out)
	}
	if got := s.out.String(); got != "step backup\nstep nodes\nrelease 26.12.0 is in use\n" {
		t.Errorf("shown %q", got)
	}
}

// A new run empties the log: the showing starts again at its beginning and misses nothing.
func TestFollowAfterTheLogWasEmptied(t *testing.T) {
	s := newShowKit(t)
	s.state(UpgradeState{Ended: true, State: "ok", Notes: []string{EventReleaseUpgraded}})
	s.log("new")
	if code, _ := s.v.Follow(context.Background(), 1000); code != 0 || s.out.String() != "new\n" {
		t.Errorf("%d, %q", code, s.out)
	}
}

// An open run that nothing works on ends the showing with a line that says so; a systemd that does not answer for a moment does not.
// Mutations: showing for ever, or ending at the first failed look.
func TestFollowOfAnOpenRunThatNothingWorksOn(t *testing.T) {
	s := newShowKit(t)
	s.state(UpgradeState{})
	down := errors.New("systemd is busy")
	s.errs = []error{down, down, down, down, down}
	s.units = []UpgradeUnitState{unitEnded}
	code, open := s.v.Follow(context.Background(), 0)
	if code != UpgradeFailed || !open || s.looks < 8 || !strings.Contains(s.out.String(), "nothing works on it") {
		t.Errorf("%d, open %v, %d looks, %q", code, open, s.looks, s.out)
	}
}

// Ctrl-C and a lost terminal end only the showing: the state is left as it is and the lines say how to look again and how to pause.
func TestFollowThatIsInterrupted(t *testing.T) {
	s := newShowKit(t)
	s.state(UpgradeState{})
	s.units = []UpgradeUnitState{unitRunning}
	ctx, cancel := context.WithCancel(context.Background())
	s.atLook[2] = cancel
	before, _ := os.ReadFile(filepath.Join(s.v.State.Dir, UpgradeStateFile))
	code, open := s.v.Follow(ctx, 0)
	after, _ := os.ReadFile(filepath.Join(s.v.State.Dir, UpgradeStateFile))
	if code != UpgradeFailed || !open || !bytes.Equal(before, after) {
		t.Errorf("%d, open %v", code, open)
	}
	for _, want := range []string{"goes on", "/var/lib/ctrlz-host/upgrade/ctrlz upgrade --status --wait", "systemctl stop " + UpgradeUnitName} {
		if !strings.Contains(s.out.String(), want) {
			t.Errorf("%q is missing from %q", want, s.out)
		}
	}
}

// `upgrade --status` says where a run stands and gives 31 while it is open, else the run's own code.
// Mutation: 0 for an open run, which a script would read as done.
func TestUpgradeStatus(t *testing.T) {
	s := newShowKit(t)
	if code := s.v.Status(context.Background(), false); code != 0 || !strings.Contains(s.out.String(), "no upgrade or rollback") {
		t.Errorf("none: %d, %q", code, s.out)
	}
	s.out.Reset()
	s.state(UpgradeState{Run: "r1", Kind: string(opsrec.KindUpgrade), From: "26.11.0", To: "26.12.0", StartedByUnit: true, Tries: 2, StepAt: "2026-12-04T12:03:00Z",
		Steps: map[string]string{opsrec.StepBackup: "ok", opsrec.StepNodes: "running"}})
	for i := 1; i <= 50; i++ {
		s.log("line " + strconv.Itoa(i))
	}
	s.units = []UpgradeUnitState{unitPausing}
	s.looks = 0
	code := s.v.Status(context.Background(), false)
	got := s.out.String()
	if code != UpgradeRunOpen {
		t.Errorf("open: %d", code)
	}
	for _, want := range []string{"release 26.11.0 to 26.12.0", "release in use: 26.11.0", "step: nodes, since 2026-12-04T12:03:00Z", "try 2 of 5 forward",
		"activating (auto-restart)", "after a pause", "line 11\n", "line 50\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing from %q", want, got)
		}
	}
	if strings.Contains(got, "line 10\n") {
		t.Errorf("more than the last forty lines: %q", got)
	}
	s.out.Reset()
	s.state(UpgradeState{Ended: true, State: "failed", Exit: UpgradeRolledBack, RolledBack: true, Error: "unhealthy"})
	s.units, s.looks = []UpgradeUnitState{unitEnded}, 0
	if code := s.v.Status(context.Background(), true); code != UpgradeRolledBack || !strings.Contains(s.out.String(), "ended failed (unhealthy)") {
		t.Errorf("rolled back: %d, %q", code, s.out)
	}
}

// The end is on disk before the row and the audit note are sent and the unit is disabled: until the unit is done the run is not over, or
// a script (and the lab) would read "a note is waiting" about a healthy run.
// Mutation: the exit of the run as soon as it says ended.
func TestUpgradeStatusOfARunThatTheUnitIsFinishing(t *testing.T) {
	for _, st := range []UpgradeState{
		{Ended: true, State: "ok"}, // the note is not written yet
		{Ended: true, State: "ok", Notes: []string{EventReleaseUpgraded}},
	} {
		for _, u := range []UpgradeUnitState{unitRunning, unitPausing, {Active: "deactivating", Sub: "stop-sigterm"}} {
			s := newShowKit(t)
			s.state(st)
			s.units = []UpgradeUnitState{u}
			if code := s.v.Status(context.Background(), false); code != UpgradeRunOpen || !strings.Contains(s.out.String(), "the unit is finishing it") {
				t.Errorf("%v, notes %v: %d, %q", u, st.Notes, code, s.out)
			}
		}
		s := newShowKit(t)
		s.state(st)
		want := UpgradeOK
		if st.Notes == nil {
			want = UpgradeNotesPending
		}
		if code := s.v.Status(context.Background(), false); code != want {
			t.Errorf("unit done, notes %v: %d, want %d", st.Notes, code, want)
		}
	}
}

// With --wait an open run is followed to its end.
func TestUpgradeStatusWaits(t *testing.T) {
	s := newShowKit(t)
	s.state(UpgradeState{})
	s.log("before")
	s.units = []UpgradeUnitState{unitRunning, unitRunning, unitEnded}
	s.atLook[2] = func() {
		s.log("after")
		s.state(UpgradeState{Run: "r1", Ended: true, State: "failed", Exit: UpgradeWayBackClosed})
	}
	if code := s.v.Status(context.Background(), true); code != UpgradeWayBackClosed {
		t.Fatalf("%d, %q", code, s.out)
	}
	if got := s.out.String(); strings.Count(got, "before") != 1 || !slices.Contains(strings.Split(got, "\n"), "after") {
		t.Errorf("%q", got)
	}
}

// The line of `ctrlz status`: nothing after a good run, one line for an open or a failed one.
func TestUpgradeStatusLine(t *testing.T) {
	for _, c := range []struct {
		st   *UpgradeState
		want string
	}{
		{nil, ""}, {&UpgradeState{Ended: true, State: "ok"}, ""}, {&UpgradeState{Kind: "upgrade"}, "is open"},
		{&UpgradeState{Kind: "rollback", Ended: true, State: "failed", Error: "interrupted"}, "ended failed (interrupted)"},
	} {
		if got := UpgradeStatusLine(c.st); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q", c.st, got)
		}
	}
}
