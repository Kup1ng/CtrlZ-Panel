package restore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// relHost is the fake host of run_test.go plus the three seams of release.go, each recording its call in the host's own call list, so a test
// reads the order of the whole restore.
type relHost struct {
	*fakeHost
	checkErr, switchErr, abandonErr, servicesErr error
	killAfterSwitch                              bool
	checked, switched                            []ReleaseSwitch
	extractedAtSwitch                            bool
	abandonKeep                                  []string
	writesRow                                    bool
	servicesCancel                               func() // called inside CheckServices: the run is stopped while the end test runs
	inUse                                        []string
}

func (h *relHost) CheckRelease(_ context.Context, sw ReleaseSwitch) error {
	h.checked = append(h.checked, sw)
	h.calls = append(h.calls, "check-release")
	return h.checkErr
}

func (h *relHost) SwitchRelease(_ context.Context, sw ReleaseSwitch) error {
	h.switched = append(h.switched, sw)
	h.calls = append(h.calls, "switch-release")
	// The switch is the first thing of step 4: the base must not be on the disk yet (a refusal there would leave a moved database with nothing changed).
	_, err := os.Lstat(filepath.Join(h.data, "PG_VERSION"))
	h.extractedAtSwitch = err == nil
	if h.switchErr != nil {
		return h.switchErr
	}
	if h.killAfterSwitch {
		h.killAfterSwitch = false
		panic("killed after the switch")
	}
	return nil
}

func (h *relHost) AbandonOpenUpgrade(_ context.Context, keep string) error {
	h.abandonKeep = append(h.abandonKeep, keep)
	h.calls = append(h.calls, "abandon")
	return h.abandonErr
}

func (h *relHost) SwitchWritesRow(context.Context, ReleaseSwitch) (bool, error) {
	return h.writesRow, nil
}

func (h *relHost) RecordInUse(_ context.Context, runID string) error {
	h.calls = append(h.calls, "in-use")
	h.inUse = append(h.inUse, runID)
	return nil
}

func (h *relHost) CheckServices(context.Context) error {
	h.calls = append(h.calls, "services")
	if h.servicesCancel != nil {
		h.servicesCancel()
	}
	return h.servicesErr
}

func startRel(t *testing.T, release string) (*runRig, *relHost, Plan) {
	t.Helper()
	r := newRunRig(t)
	h := &relHost{fakeHost: r.host}
	r.cfg.Host = h
	r.cfg.Release = release
	r.cfg.NewRunID = func() string { return "11111111-2222-4333-8444-555555555555" }
	p, err := r.cfg.Start(context.Background(), r.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r, h, p
}

func indexOf(calls []string, want string) int {
	for i, c := range calls {
		if c == want {
			return i
		}
	}
	return -1
}

// `restore full --release N`: Start writes N into restore.json, and step 4 judges the switch, closes the open upgrade run and then moves the link, in that
// order and before the base is extracted; the switch is given the base's release and this restore's run id, which is what keeps its ops_runs row to one
// across a resume (C3 F1). Mutation: no Release in Start leaves restore.json without it and the switch is never called; calling the switch before the
// abandon, or after the extract, fails the order and the extractedAtSwitch checks.
func TestStep4SwitchesTheReleaseAfterTheCheckAndTheAbandon(t *testing.T) {
	r, h, p := startRel(t, "1.2.0")
	if st, _ := Load(Path(r.cfg.Ops)); st.Release != "1.2.0" || st.RunID == "" {
		t.Fatalf("restore.json: %+v", st)
	}
	if err := r.cfg.Run(context.Background(), p, r.lines); err != nil {
		t.Fatal(err)
	}
	i, a, s := indexOf(h.calls, "check-release"), indexOf(h.calls, "abandon"), indexOf(h.calls, "switch-release")
	if !(indexOf(h.calls, "move") < i && i < a && a < s && s < indexOf(h.calls, "config")) {
		t.Fatalf("order: %v", h.calls)
	}
	if h.extractedAtSwitch {
		t.Error("the base was extracted before the switch")
	}
	want := ReleaseSwitch{Release: "1.2.0", BaseRelease: "1.0.0", RunID: "11111111-2222-4333-8444-555555555555"}
	if len(h.switched) != 1 || h.switched[0] != want || len(h.checked) != 1 || h.checked[0] != want {
		t.Fatalf("checked %+v, switched %+v, want %+v", h.checked, h.switched, want)
	}
	if b, err := os.ReadFile(filepath.Join(r.host.data, "PG_VERSION")); err != nil || string(b) != "18\n" {
		t.Fatalf("the base was not extracted: %q %v", b, err)
	}
}

// A refused switch changes nothing: the open upgrade run is not closed, the link is not asked to move, the base is not extracted, and the restore stays at
// step 3, where a resume with the cause removed goes on and ends in the same state as an uninterrupted run (same single switch, same run id).
func TestARefusedSwitchChangesNothingAndTheResumeFinishes(t *testing.T) {
	r, h, p := startRel(t, "1.2.0")
	ctx := context.Background()
	h.checkErr = errors.New("the release is older than the one the backup was made under")
	err := r.cfg.Run(ctx, p, r.lines)
	if err == nil || !strings.Contains(err.Error(), "step 4") || !strings.Contains(err.Error(), "older than") {
		t.Fatalf("run: %v", err)
	}
	if indexOf(h.calls, "abandon") >= 0 || len(h.switched) != 0 {
		t.Fatalf("a refused switch changed something: %v", h.calls)
	}
	if _, serr := os.Lstat(filepath.Join(r.host.data, "PG_VERSION")); serr == nil {
		t.Fatal("the base was extracted")
	}
	if st, _ := Load(Path(r.cfg.Ops)); st.Step != 3 || st.Release != "1.2.0" {
		t.Fatalf("state %+v", st)
	}
	// The same refusal from the switch itself (the host changed between the check and the switch) also leaves step 3.
	h.checkErr, h.switchErr = nil, errors.New("refused by the switch")
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("the switch's refusal was swallowed")
	}
	if _, serr := os.Lstat(filepath.Join(r.host.data, "PG_VERSION")); serr == nil {
		t.Fatal("the base was extracted after a refused switch")
	}
	h.switchErr = nil
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if st, _ := Load(Path(r.cfg.Ops)); st.Step != 10 || st.FinishedAt == "" {
		t.Fatalf("state %+v", st)
	}
	for _, sw := range h.switched {
		if sw.RunID != "11111111-2222-4333-8444-555555555555" {
			t.Errorf("a resume switched with run id %q", sw.RunID)
		}
	}
}

// A kill right after the switch leaves step 3 recorded: the resume judges again, closes nothing more (the abandon is idempotent), switches again with the same
// run id, and the restore ends as if it had not been cut. Mutation: a resume that takes the new run id from NewRunID would send a second row.
func TestAKillAfterTheSwitchIsRepeatedWithTheSameRunID(t *testing.T) {
	r, h, p := startRel(t, "1.2.0")
	h.killAfterSwitch = true
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the kill did not happen")
			}
		}()
		_ = r.cfg.Run(context.Background(), p, r.lines)
	}()
	if st, _ := Load(Path(r.cfg.Ops)); st.Step != 3 {
		t.Fatalf("state %+v", st)
	}
	r.cfg.NewRunID = func() string { return "ffffffff-ffff-4fff-8fff-ffffffffffff" }
	if err := r.cfg.Run(context.Background(), p, r.lines); err != nil {
		t.Fatal(err)
	}
	if len(h.switched) != 2 || h.switched[0] != h.switched[1] {
		t.Fatalf("switches: %+v", h.switched)
	}
	if st, _ := Load(Path(r.cfg.Ops)); st.Step != 10 || st.FinishedAt == "" {
		t.Fatalf("state %+v", st)
	}
}

// Without --release no link moves, but the open upgrade run is still closed: the restore replaces the database that run's steps were judged against.
// A failure to close it is told and does not stop a disaster recovery.
func TestARestoreWithoutReleaseStillClosesTheOpenRunAndNeverFailsOnIt(t *testing.T) {
	r, h, p := startRel(t, "")
	h.abandonErr = errors.New("upgrade.json is unreadable")
	var out strings.Builder
	r.cfg.Out = &out
	if err := r.cfg.Run(context.Background(), p, r.lines); err != nil {
		t.Fatal(err)
	}
	if indexOf(h.calls, "abandon") < 0 || len(h.switched) != 0 || len(h.checked) != 0 {
		t.Fatalf("calls %v", h.calls)
	}
	if !strings.Contains(out.String(), "ctrlz upgrade --abandon") {
		t.Errorf("the failure to close the run was not told: %q", out.String())
	}
}

// Step 10 runs the end test of 10.4 step 6 after the services are up. A stack that does not pass leaves the restore open at step 10 and writes no
// restore.json finished_at; the resume asks again and finishes. Mutation: dropping the call from finish ends the first run.
func TestStep10AsksTheEndTestAndAFailedOneLeavesTheRestoreOpen(t *testing.T) {
	r, h, p := startRel(t, "")
	h.servicesErr = errors.New("services did not become healthy: hub")
	ctx := context.Background()
	err := r.cfg.Run(ctx, p, r.lines)
	if err == nil || !strings.Contains(err.Error(), "end test") {
		t.Fatalf("run: %v", err)
	}
	if !r.open(t) {
		t.Fatal("a restore whose stack is not healthy is closed")
	}
	if i, s := indexOf(h.calls, "start"), indexOf(h.calls, "services"); i < 0 || s < i {
		t.Fatalf("the end test did not follow the start of the services: %v", h.calls)
	}
	h.servicesErr = nil
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if r.open(t) {
		t.Fatal("the resume did not finish")
	}
}

// A host that cannot switch is refused for --release at step 1's question as at step 4's, in words that name the flag, and without --release the same host
// is fine: the seam is only asked for when restore.json holds a release.
func TestAHostWithoutTheSeamRefusesReleaseAndOnlyThen(t *testing.T) {
	r := newRunRig(t)
	if err := r.cfg.CheckRelease(context.Background(), "1.2.0", Plan{}); !errors.Is(err, ErrNotBuilt) || !strings.Contains(err.Error(), "--release 1.2.0") {
		t.Fatalf("got %v", err)
	}
	if err := r.cfg.CheckRelease(context.Background(), "", Plan{}); err != nil {
		t.Fatalf("no release: %v", err)
	}
}

// J1: the abandon of step 4 is told the release the restore switches to, so it leaves that release's staged copy. Mutation: passing "" to the abandon
// fails the keep check (the real hostops.AbandonUpgradeKeeping then removes the release the switch is about to refuse).
func TestStep4TellsTheAbandonWhichReleaseToKeep(t *testing.T) {
	r, h, p := startRel(t, "1.2.0")
	if err := r.cfg.Run(context.Background(), p, r.lines); err != nil {
		t.Fatal(err)
	}
	if len(h.abandonKeep) != 1 || h.abandonKeep[0] != "1.2.0" {
		t.Fatalf("abandon keep %v", h.abandonKeep)
	}
}

// J2: step 10 writes the in-use row for a restore whose switch wrote none, once and under the restore's run id, after the end test; a restore whose switch
// wrote its row (asked before the link moves, kept in restore.json) writes none. Mutation: calling RecordInUse whatever State.SwitchRow says gives two
// rows for a moved release; never calling it leaves the restored database with the older release as the newest ok panel row.
func TestStep10WritesTheInUseRowOnlyWhenTheSwitchWroteNone(t *testing.T) {
	const run = "11111111-2222-4333-8444-555555555555"
	for _, c := range []struct {
		name, release string
		writesRow     bool
		want          int
	}{{"no --release", "", false, 1}, {"--release that moves the link", "1.2.0", true, 0}, {"--release on the release in use", "1.2.0", false, 1}} {
		t.Run(c.name, func(t *testing.T) {
			r, h, p := startRel(t, c.release)
			h.writesRow = c.writesRow
			if err := r.cfg.Run(context.Background(), p, r.lines); err != nil {
				t.Fatal(err)
			}
			if len(h.inUse) != c.want || (c.want == 1 && h.inUse[0] != run) {
				t.Fatalf("in-use rows %v, want %d under %s", h.inUse, c.want, run)
			}
			if c.want == 1 && indexOf(h.calls, "services") > indexOf(h.calls, "in-use") {
				t.Errorf("the row came before the end test: %v", h.calls)
			}
			if st, _ := Load(Path(r.cfg.Ops)); st.SwitchRow != c.writesRow {
				t.Errorf("restore.json switch_row %v, want %v", st.SwitchRow, c.writesRow)
			}
		})
	}
}

// JOIN-R2-2: an end test that fails for a reason outside the restore (the HTTPS probe of a host whose DNS or certificate is not in place, the hub pin) would
// hold the restore open for ever: it pauses every guarded command, and `restore abort` is refused once the data moved. `--resume --skip-end-test REASON` is the
// way out. It is refused before the test has failed, and when the stack itself is down (`services`, `ready`); the test still runs on the resume, and the
// restore closes only over checks on the list, with the names kept in restore.json for the record.
// Mutation: dropping the skip from finish leaves the restore open after the flag; letting `services` through closes a restore over a stack that is down.
func TestSkipEndTestClosesARestoreOnlyOverTheChecksOnTheList(t *testing.T) {
	r, h, p := startRel(t, "")
	ctx := context.Background()
	path := Path(r.cfg.Ops)
	// The stack is down: nothing may be skipped, and nothing has failed before the first try.
	h.servicesErr = &hostops.HealthFailure{Checks: []string{"services", "https"}}
	if err := r.cfg.Run(ctx, p, r.lines); err == nil || !r.open(t) {
		t.Fatalf("a failing end test: %v, open %v", err, r.open(t))
	}
	if st, _ := Load(path); len(st.EndTestFailed) != 2 {
		t.Fatalf("restore.json holds %v, want the two failed checks", st.EndTestFailed)
	}
	if err := SkipEndTest(path, "mistake"); err == nil || !strings.Contains(err.Error(), "services") {
		t.Fatalf("skipping over a stack that is down: %v", err)
	}
	// With the flag forced in, finish still refuses a failure that is not on the list.
	st, _ := Load(path)
	st.Flags = append(st.Flags, "skip-end-test:mistake")
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	if err := r.cfg.Run(ctx, p, r.lines); err == nil || !r.open(t) {
		t.Fatalf("a skip flag over a failing stack closed the restore: %v", err)
	}
	// Only the listed checks fail now: the skip is accepted and the resume closes the restore, and the names stay.
	h.servicesErr = &hostops.HealthFailure{Checks: []string{"https", "hub"}}
	st, _ = Load(path)
	st.Flags = nil
	_ = Save(path, st)
	if err := r.cfg.Run(ctx, p, r.lines); err == nil || !r.open(t) {
		t.Fatalf("without the flag the restore stays open: %v", err)
	}
	if err := SkipEndTest(path, "mistake"); err != nil {
		t.Fatalf("skip over https and hub: %v", err)
	}
	var out strings.Builder
	r.cfg.Out = &out
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatalf("the resume with the skip: %v", err)
	}
	if r.open(t) {
		t.Fatal("the restore stayed open")
	}
	st, _ = Load(path)
	if len(st.EndTestFailed) != 2 || !hasFlag(st.Flags, "skip-end-test") || !strings.Contains(out.String(), "https, hub") {
		t.Errorf("restore.json %+v, said %q", st, out.String())
	}
	// A restore that has finished has nothing left to skip.
	if err := SkipEndTest(path, "mistake"); err == nil {
		t.Error("a skip after the restore finished passed")
	}
	// An error that names no check is never skipped, and a missing reason is refused.
	q := filepath.Join(t.TempDir(), "restore.json")
	if err := Save(q, State{Step: 9, EndTestFailed: nil}); err != nil {
		t.Fatal(err)
	}
	if err := SkipEndTest(q, "mistake"); err == nil {
		t.Error("a skip before any failure passed")
	}
	if err := Save(q, State{Step: 9, EndTestFailed: []string{"https"}}); err != nil {
		t.Fatal(err)
	}
	if err := SkipEndTest(q, " "); err == nil {
		t.Error("a skip with no reason passed")
	}
}

// JR3-SEC-2: a Ctrl-C during the end test of a resume that carries the skip makes CheckServices answer a HealthFailure too, and the failed names may all be on the
// skip list. A run that is being stopped is not an end test that failed on https: the restore stays open.
// Mutation: dropping the context condition on the skip path closes the restore on a cancelled context.
func TestSkipEndTestIsNotAcceptedOnACancelledContext(t *testing.T) {
	r, h, p := startRel(t, "")
	path := Path(r.cfg.Ops)
	h.servicesErr = &hostops.HealthFailure{Checks: []string{"https"}}
	if err := r.cfg.Run(context.Background(), p, r.lines); err == nil || !r.open(t) {
		t.Fatalf("a failing end test: %v", err)
	}
	if err := SkipEndTest(path, "mistake"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.servicesCancel = cancel
	if err := r.cfg.Run(ctx, p, r.lines); err == nil || !r.open(t) {
		t.Fatalf("a stopped run closed the restore over the skip: %v, open %v", err, r.open(t))
	}
}
