package hostops

// The run of `ctrlz upgrade` and `rollback` in its unit (p7-admin-ops 10.11), driven through the entry point of the unit against the fake
// host of the engine tests. systemd is a loop: it runs the job again after every try that did not end with 0, a killed one among them. The
// claim of every test is that a run ends by itself, at a good end or at a named one, and never with the panel left down.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// jobUnit is the unit as the engine drives it. Its calls are outside calls, so a try can be killed in them.
type jobUnit struct {
	k        *upKit
	enabled  bool
	starts   []bool // the newRun of every start
	stops    int
	startErr error
}

func (u *jobUnit) Start(_ context.Context, newRun bool) error {
	u.k.tick("unit start")
	if u.startErr != nil {
		return u.startErr
	}
	u.starts, u.enabled = append(u.starts, newRun), true
	return nil
}

func (u *jobUnit) Stop(context.Context) error {
	u.k.tick("unit stop")
	u.stops++
	u.enabled = false
	return nil
}

func (u *jobUnit) Disable(context.Context) error {
	u.k.tick("unit disable")
	u.enabled = false
	return nil
}

type jobKit struct {
	*upKit
	unit *jobUnit
	boot string
	// powerCut makes every killed try a reboot.
	powerCut bool
	boots    int
}

func withUnitKit(k *upKit) *jobKit {
	j := &jobKit{upKit: k, unit: &jobUnit{k: k}, boot: "boot-1"}
	k.env.Unit = j.unit
	k.env.BootID = func() string { return j.boot }
	return j
}

func (j *jobKit) reboot() {
	j.boots++
	j.boot = "boot-" + strings.Repeat("x", j.boots)
}

const killedTry = -9

// job is one try of the unit. A kill is what a SIGKILL or a power cut leaves: whatever the files hold.
func (j *jobKit) job() (code int) {
	defer func() {
		if r := recover(); r != nil {
			if r == errHung {
				code = hungTry
				return
			}
			if r != errKilled {
				panic(r)
			}
			code = killedTry
			if j.powerCut {
				j.reboot()
			}
		}
	}()
	env := j.env
	env.Confirm = nil
	return UpgradeJob(context.Background(), env)
}

// playSystemd runs the unit until it ends with 0, and returns how many tries that took. It gives up at the start limit of the unit: a run
// that needs more than that is one that does not end.
func (j *jobKit) playSystemd() int {
	j.t.Helper()
	for n := 1; n <= upgradeStartBurst; n++ {
		if j.job() == 0 {
			return n
		}
	}
	j.t.Fatalf("the unit did not end\n%s\n%s", j.out, strings.Join(j.log, "\n"))
	return 0
}

func (j *jobKit) handOver(cfg UpgradeConfig) {
	j.t.Helper()
	if code := j.upgrade(cfg); code != UpgradeHandedOver {
		j.t.Fatalf("the command ended with %d and did not hand the run over\n%s", code, j.out)
	}
}

func (j *jobKit) count(prefix string) int {
	n := 0
	for _, l := range j.log {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

// versionBelow is a min_version of the new release that closes the way back to the release in use.
func versionBelow() uint64 {
	return manifest.VersionNumber(installNow.Add(-3*time.Hour).Unix()) + 1
}

// cutRec makes the send of a row of the run a call that can be cut too: a kill between the write of the end and the row is one of the
// places a run is lost.
type cutRec struct {
	UpgradeRecorder
	k *upKit
}

func (r cutRec) Record(ctx context.Context, rec opsrec.Record) error {
	r.k.tick("record")
	return r.UpgradeRecorder.Record(ctx, rec)
}

// jobWorld is a run of one shape and the end it has to come to however often it is cut.
type jobWorld struct {
	name string
	make func(t *testing.T) (*jobKit, UpgradeConfig)
	end  func(j *jobKit, st *UpgradeState) string // empty when the end is the right one
}

func jobWorlds() []jobWorld {
	below := versionBelow()
	return []jobWorld{
		{"a good upgrade", func(t *testing.T) (*jobKit, UpgradeConfig) { return withUnitKit(newUpKit(t)), UpgradeConfig{} },
			func(j *jobKit, st *UpgradeState) string {
				if st.State != "ok" || j.link() != "26.12.0" || j.versions().Panel != "26.12.0" {
					return "not on 26.12.0 as a good run"
				}
				return ""
			}},
		{"a failed health check", func(t *testing.T) (*jobKit, UpgradeConfig) {
			k := newUpKit(t)
			k.readyFails = func(cur string) bool { return cur == "26.12.0" }
			return withUnitKit(k), UpgradeConfig{}
		}, func(j *jobKit, st *UpgradeState) string {
			if !st.RolledBack || st.State != "failed" || st.exitCode() != UpgradeRolledBack || j.link() != "26.11.0" || j.versions().Panel != "26.11.0" {
				return "not rolled back to 26.11.0"
			}
			return ""
		}},
		{"a failed health check with no way back", func(t *testing.T) (*jobKit, UpgradeConfig) {
			k := newUpKitMin(t, below)
			k.readyFails = func(cur string) bool { return cur == "26.12.0" }
			return withUnitKit(k), UpgradeConfig{Yes: true}
		}, func(j *jobKit, st *UpgradeState) string {
			if st.State != "failed" || st.RolledBack || st.exitCode() != UpgradeWayBackClosed || st.Rollback != "below_min_version" || j.link() != "26.12.0" {
				return "not stopped at the closed way back"
			}
			return ""
		}},
		{"nodes only", func(t *testing.T) (*jobKit, UpgradeConfig) {
			return withUnitKit(newUpKit(t)), UpgradeConfig{NodesOnly: true}
		}, func(j *jobKit, st *UpgradeState) string {
			if st.State != "ok" || j.link() != "26.11.0" || j.index("applyhost") >= 0 {
				return "a nodes-only run moved the panel or did not end"
			}
			return ""
		}},
	}
}

// Every outside call of the unit, cut once by a kill and once by a power cut: the run ends by itself where it has to, in the next try,
// with the unit disabled and the apps up.
// The row of the end and the audit notes are sent too, in the try that ends the run or in the next one.
// Mutations: not writing the try count or the state before a step, dropping the judgement of a failed step, a job that reads the flags of
// an empty command line (a nodes-only run moves the panel), a unit that stays enabled after the end, or one that is disabled with the row
// of the end unsent.
func TestUpgradeUnitEndsTheRunAfterACutAtEachCall(t *testing.T) {
	for _, w := range jobWorlds() {
		for _, power := range []bool{false, true} {
			name := w.name
			if power {
				name += ", power cut"
			}
			t.Run(name, func(t *testing.T) {
				probe, cfg := w.make(t)
				probe.env.Rec = cutRec{probe.env.Rec, probe.upKit}
				probe.handOver(cfg)
				before := probe.ticks
				if n := probe.playSystemd(); n != 1 {
					t.Fatalf("a run that nothing cuts took %d tries\n%s", n, probe.out)
				}
				if st := probe.state0(); w.end(probe, st) != "" || probe.unit.enabled {
					t.Fatalf("without a cut: %s, %+v\n%s", w.end(probe, st), st, probe.out)
				}
				total := probe.ticks - before
				for kill := 1; kill <= total; kill++ {
					j, cfg := w.make(t)
					j.env.Rec = cutRec{j.env.Rec, j.upKit}
					j.powerCut = power
					j.handOver(cfg)
					j.killAt = j.ticks + kill
					n := j.playSystemd()
					at := j.log[min(j.killAt, len(j.log))-1]
					st := j.state0()
					if msg := w.end(j, st); msg != "" || !st.Ended || st.StackDown || j.unit.enabled || n > 2 {
						t.Errorf("cut %d (%s): %s; %d tries, unit enabled %v, state %+v\n%s", kill, at, msg, n, j.unit.enabled, st, j.out)
					}
					if !st.EndSent || pendingNotes(st) || j.lastRun().State == opsrec.StateRunning {
						t.Errorf("cut %d (%s): the end is not sent: row %v, notes %v, last row %s\n%s", kill, at, st.EndSent, st.Notes, j.lastRun().State, j.out)
					}
					if len(j.fleet.raises) > 4 {
						t.Errorf("cut %d (%s): %d raises", kill, at, len(j.fleet.raises))
					}
				}
			})
		}
	}
}

// A try that dies at the same call every time: the tries are counted before they do anything, five forward and then five back, and the run
// ends at a named place.
// Mutations: no count, a count written after the work, no bound, the bound of the way back not counted again from one, or a stop that leaves
// the panel down.
func TestUpgradeUnitBoundsTheTries(t *testing.T) {
	for _, c := range []struct {
		name string
		die  func(what string) bool
		yes  func(j *jobKit, st *UpgradeState, tries int) bool
	}{
		{"before the panel moves", func(w string) bool { return w == "raise node-c" },
			func(j *jobKit, st *UpgradeState, n int) bool {
				return n == 6 && st.State == "failed" && st.Error == "interrupted" && st.exitCode() == UpgradeFailed && j.link() == "26.11.0" && j.index("applyhost") < 0
			}},
		{"on the way forward", func(w string) bool { return strings.HasPrefix(w, "script apps 26.12.0") },
			func(j *jobKit, st *UpgradeState, n int) bool {
				return n == 6 && st.RolledBack && st.Error == "interrupted" && st.exitCode() == UpgradeRolledBack && j.link() == "26.11.0" && j.count("script apps 26.12.0") == 5
			}},
		{"both ways", func(w string) bool { return strings.HasPrefix(w, "script apps") },
			func(j *jobKit, st *UpgradeState, n int) bool {
				return n == 11 && st.State == "failed" && st.Error == "interrupted" && !st.RolledBack && st.exitCode() == UpgradeFailed &&
					j.link() == "26.11.0" && j.count("script apps 26.11.0") == 5 && j.count("compose up") == 1 && !st.StackDown
			}},
		// The most starts a run takes: both ways closed by kills, and a record of the end that does not go. The start limit of the unit
		// stays above it, so the unit still disables itself. Mutation: a start limit below the starts that are counted.
		{"both ways, and the audit note down", func(w string) bool { return strings.HasPrefix(w, "script apps") },
			func(j *jobKit, st *UpgradeState, n int) bool {
				return n == 3*upgradeTries && st.State == "failed" && st.EndTries == upgradeTries && !j.unit.enabled
			}},
		{"after the release passed its test", func(w string) bool { return w == "import" },
			func(j *jobKit, st *UpgradeState, n int) bool {
				return n == 6 && st.State == "ok" && j.link() == "26.12.0" && strings.Contains(j.out.String(), "what is left is not done")
			}},
	} {
		j := withUnitKit(newUpKit(t))
		if c.name == "after the release passed its test" {
			// The finish step imports a bundle only when the panel does not hold it: it is taken out once the health check ran.
			j.afterScript = func(verb, _ string) {
				if verb == "ready" {
					j.bundleRows = `[{"kind":"filters","version":3,"state":"active"}]`
				}
			}
		}
		if c.name == "both ways, and the audit note down" {
			j.rec.failNote = map[string]bool{EventReleaseUpgraded: true}
		}
		j.handOver(UpgradeConfig{})
		j.killIf = c.die
		n := j.playSystemd()
		if st := j.state0(); !c.yes(j, st, n) || j.unit.enabled {
			t.Errorf("%s: %d tries, state %+v\n%s", c.name, n, st, j.out)
		}
	}
}

// A step that was judged failed stays judged when the try is cut before the run ended: the next try goes the way back and does not run the
// step again, which could pass the second time and keep a release the run had already refused.
// Mutation: a try that runs the failed step again.
func TestUpgradeUnitDoesNotRepeatAFailedStep(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return strings.HasPrefix(w, "script ready 26.12.0") }
	if code := j.job(); code != killedTry {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	j.killIf = nil
	// As a cut just after the judgement leaves it.
	st := j.state0()
	st.SetStep(opsrec.StepHealth, opsrec.StepFailed)
	st.Error = "unhealthy"
	if err := j.st.Write(st); err != nil {
		t.Fatal(err)
	}
	j.playSystemd()
	if st = j.state0(); !st.RolledBack || st.Error != "unhealthy" || j.link() != "26.11.0" || j.count("script ready 26.12.0") != 1 {
		t.Errorf("%+v, link %s\n%s", st, j.link(), j.out)
	}
}

// A step that fails on a late try still has the whole bound for its way back.
// Mutation: the tries of the way back counted on from the tries forward.
func TestUpgradeUnitCountsTheWayBackFromItsStart(t *testing.T) {
	k := newUpKit(t)
	k.readyFails = func(cur string) bool { return cur == "26.12.0" }
	j := withUnitKit(k)
	j.handOver(UpgradeConfig{})
	forward := 0
	j.killIf = func(w string) bool {
		if strings.HasPrefix(w, "script apps 26.12.0") && forward < 3 {
			forward++
			return true
		}
		return strings.HasPrefix(w, "script apps 26.11.0")
	}
	n := j.playSystemd()
	if st := j.state0(); n != 9 || j.count("script apps 26.11.0") != upgradeTries || st.State != "failed" || st.RolledBack || st.Error != "interrupted" {
		t.Errorf("%d tries, %d of the way back: %+v\n%s", n, j.count("script apps 26.11.0"), st, j.out)
	}
}

// A try that was killed may have left a migration moving in its own container: the next try waits for it before it touches the stack, and
// does nothing of the run while it can not look.
// Mutations: no settle before a try, or going on after it failed.
func TestUpgradeUnitWaitsForTheContainersOfAnEarlierTry(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return strings.HasPrefix(w, "script migrate 26.12.0") }
	if code := j.job(); code != killedTry {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	j.killIf = nil
	j.failScript = map[string]error{"settle@26.12.0": errors.New("docker does not answer")}
	j.log = nil
	if code := j.job(); code == UpgradeOK || j.state0().Ended || j.index("script stop-apps") >= 0 || j.index("script migrate") >= 0 {
		t.Fatalf("exit %d, the try went on without the look\n%s", code, strings.Join(j.log, "\n"))
	}
	j.failScript = nil
	j.log = nil
	j.playSystemd()
	look, stop := j.index("script settle"), j.index("script stop-apps")
	if st := j.state0(); st.State != "ok" || look < 0 || stop < look {
		t.Errorf("%+v, settle at %d, stop-apps at %d\n%s", st, look, stop, strings.Join(j.log, "\n"))
	}
}

// What a boot may have done outside the run: ctrlz-panel.service starts the release the link names, migrations included. The way back of a
// run that was cut past the link therefore stops and recreates the stack, also when the state does not say the stack step began, and runs
// the ClickHouse migrations of the new release to their end, as after every migrate that was cut.
// Mutation: no marks after a boot (the new release may have made half of its views, and nothing finishes them).
func TestUpgradeUnitAfterABootTakesTheNewStackForStarted(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return strings.HasPrefix(w, "script stop-apps") }
	if code := j.job(); code != killedTry {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	j.killIf = nil
	// As a cut between the link and the first word of the stack step leaves it, with the tries used up.
	st := j.state0()
	delete(st.Steps, opsrec.StepStack)
	st.StackDown, st.Tries = false, upgradeTries
	if err := j.st.Write(st); err != nil {
		t.Fatal(err)
	}
	j.reboot()
	j.log = nil
	j.playSystemd()
	if st = j.state0(); !st.RolledBack || j.index("script stop-apps 26.11.0@26.11.0") < 0 {
		t.Errorf("the stack of the release that ran was not put back: %+v\n%s", st, strings.Join(j.log, "\n"))
	}
	if j.index("script migrate-analytics 26.12.0") < 0 {
		t.Errorf("the ClickHouse migrations of the release the boot may have started were not finished\n%s", strings.Join(j.log, "\n"))
	}
}

// A power cut can lose the rename of the link: step host runs again and the run ends on the new release.
// Mutation: taking the step as done leaves the old link under the new stack.
func TestUpgradeUnitPutsALostLinkBack(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return strings.HasPrefix(w, "script stop-apps") }
	j.job()
	j.killIf = nil
	st := j.state0()
	delete(st.Steps, opsrec.StepStack)
	if err := j.st.Write(st); err != nil {
		t.Fatal(err)
	}
	if err := j.tk.tree.Switch("26.11.0"); err != nil {
		t.Fatal(err)
	}
	j.reboot()
	j.log = nil
	j.playSystemd()
	if st = j.state0(); st.State != "ok" || j.link() != "26.12.0" || j.index("applyhost") < 0 {
		t.Errorf("%+v, link %s\n%s", st, j.link(), j.out)
	}
}

// A run no other try can finish is closed with its word, as --abandon closes one, and the unit is disabled.
// Mutations: no link check (the run goes on over a link that something else moved), or no verify of the files of a later try.
func TestUpgradeUnitClosesARunThatCanNotBeFinished(t *testing.T) {
	releases := func(j *jobKit, name string) string { return filepath.Join(j.tk.tree.Opt, "releases", name) }
	for _, c := range []struct {
		word  string
		tries int // tries that are cut before the change is made
		mut   func(j *jobKit) error
	}{
		{"link_moved", 0, func(j *jobKit) error { return j.tk.tree.Switch("26.12.0") }},
		{"not_kept", 0, func(j *jobKit) error { return os.RemoveAll(releases(j, "26.12.0")) }},
		{"from_not_kept", 0, func(j *jobKit) error { return os.RemoveAll(releases(j, "26.11.0")) }},
		{"not_kept", 1, func(j *jobKit) error {
			return os.WriteFile(filepath.Join(releases(j, "26.12.0"), "images", "panel.tar"), []byte("changed"), 0o644)
		}},
	} {
		j := withUnitKit(newUpKit(t))
		j.handOver(UpgradeConfig{})
		if c.tries > 0 {
			j.killAt = j.ticks + 2
			if code := j.job(); code != killedTry {
				t.Fatalf("%s: exit %d", c.word, code)
			}
		}
		if err := c.mut(j); err != nil {
			t.Fatal(err)
		}
		n := j.playSystemd()
		st := j.state0()
		if n != 1 || !st.Ended || st.State != "failed" || st.Error != c.word || st.exitCode() != UpgradeFailed || j.unit.enabled || j.index("applyhost") >= 0 {
			t.Errorf("%s: %d tries, %+v\n%s", c.word, n, st, j.out)
		}
	}
}

// Without the count only the start limit of the unit bounds the tries, so a try that can not write it does nothing of the run.
// Mutation: going on after the write failed.
func TestUpgradeUnitDoesNothingWithoutTheCount(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	j.handOver(UpgradeConfig{})
	if err := os.Chmod(j.state, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(j.state, 0o700) })
	if f, err := os.CreateTemp(j.state, "probe"); err == nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		t.Skip("this user writes a read-only directory")
	}
	j.log = nil
	if code := j.job(); code != UpgradeFailed || len(j.log) != 0 {
		t.Errorf("exit %d, %v\n%s", code, j.log, j.out)
	}
}

// With no open run, and with a file that can not be read, the unit disables itself and ends with 0: no other try can do better.
func TestUpgradeUnitWithNothingToDo(t *testing.T) {
	for name, content := range map[string]string{"no file": "", "not json": "{", "ended": `{"run":"r","kind":"upgrade","ended":true,"state":"failed","end_sent":true}`} {
		j := withUnitKit(newUpKit(t))
		j.unit.enabled = true
		if content != "" {
			if err := os.MkdirAll(j.state, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(j.state, UpgradeStateFile), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if code := j.job(); code != 0 || j.unit.enabled || !slices.Equal(j.log, []string{"unit disable"}) {
			t.Errorf("%s: exit %d, enabled %v, %v", name, code, j.unit.enabled, j.log)
		}
	}
}

// A host whose systemd does not take the unit is refused with nothing changed.
// Mutation: opening the run and going on in the terminal, or keeping the staged release.
func TestUpgradeWithoutAUnitIsRefusedBeforeTheRunOpens(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	j.unit.startErr = errors.New("systemd is not there")
	code := j.upgrade(UpgradeConfig{})
	if code != UpgradeRefused || !strings.Contains(j.out.String(), "no_unit") || j.state0() != nil || j.unit.stops != 1 {
		t.Fatalf("exit %d, %+v, stops %d\n%s", code, j.state0(), j.unit.stops, j.out)
	}
	if _, err := j.tk.tree.Read("26.12.0"); err == nil {
		t.Error("the refused release stayed staged")
	}
	for _, l := range j.log {
		if l != "unit start" && l != "unit stop" {
			t.Errorf("something was done: %v", j.log)
		}
	}
}

// The command that is typed again over a cut run hands it to the unit with the tries at zero, and goes on in the terminal with a warning
// when no unit takes it: an open run is never refused for the want of one.
// Mutations: keeping the old count, emptying the log of the run that goes on, or refusing.
func TestUpgradeTypedAgainOverACutRun(t *testing.T) {
	for _, noUnit := range []bool{false, true} {
		j := withUnitKit(newUpKit(t))
		j.handOver(UpgradeConfig{})
		j.killIf = func(w string) bool { return w == "raise node-c" }
		j.job()
		j.killIf = nil
		if noUnit {
			j.unit.startErr = errors.New("systemd is not there")
			if code := j.upgrade(UpgradeConfig{}); code != UpgradeOK || !strings.Contains(j.out.String(), "goes on in this terminal") {
				t.Fatalf("exit %d\n%s", code, j.out)
			}
			if st := j.state0(); st.StartedByUnit || st.State != "ok" {
				t.Errorf("%+v", st)
			}
			continue
		}
		j.handOver(UpgradeConfig{})
		if st := j.state0(); st.Tries != 0 || !st.StartedByUnit || !slices.Equal(j.unit.starts, []bool{true, false}) {
			t.Errorf("tries %d, by unit %v, starts %v", st.Tries, st.StartedByUnit, j.unit.starts)
		}
		j.playSystemd()
		if st := j.state0(); st.State != "ok" {
			t.Errorf("%+v\n%s", st, j.out)
		}
	}
}

// `ctrlz rollback` runs in the unit too, and ends by itself after a cut at each call, a kill and a power cut. Without a unit it runs in
// the terminal with a warning: it is the command of a sick host.
// Mutations: a job that takes a rollback for a run it did not write, or a refusal of the rollback when the unit does not start.
func TestRollbackInTheUnit(t *testing.T) {
	upgraded := func() *jobKit {
		k := newUpKit(t)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("the upgrade: %d\n%s", code, k.out)
		}
		k.log, k.ticks = nil, 0
		k.out.Reset()
		return withUnitKit(k)
	}
	handOver := func(j *jobKit) {
		if code := Rollback(context.Background(), RollbackConfig{}, j.env); code != UpgradeHandedOver {
			t.Fatalf("exit %d\n%s", code, j.out)
		}
	}
	probe := upgraded()
	handOver(probe)
	before := probe.ticks
	probe.playSystemd()
	total := probe.ticks - before
	for _, power := range []bool{false, true} {
		for kill := 0; kill <= total; kill++ {
			j := upgraded()
			j.powerCut = power
			handOver(j)
			if kill > 0 {
				j.killAt = j.ticks + kill
			}
			n := j.playSystemd()
			if st := j.state0(); !st.Ended || st.State != "ok" || st.Kind != string(opsrec.KindRollback) || j.link() != "26.11.0" || j.unit.enabled || n > 2 {
				t.Errorf("cut %d, power cut %v: %d tries, %+v\n%s", kill, power, n, st, j.out)
			}
		}
	}
	j := upgraded()
	j.unit.startErr = errors.New("systemd is not there")
	if code := Rollback(context.Background(), RollbackConfig{}, j.env); code != UpgradeOK || !strings.Contains(j.out.String(), "goes on in this terminal") || j.link() != "26.11.0" {
		t.Errorf("exit %d, link %s\n%s", code, j.link(), j.out)
	}
}

// A stop of the unit, or the shutdown of the server, leaves the run open for the next boot and says so.
func TestUpgradeUnitThatIsStopped(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	j.handOver(UpgradeConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	j.cancel, j.cancelAt = cancel, j.ticks+2
	j.out = &bytes.Buffer{}
	j.env.Out = j.out
	if code := UpgradeJob(ctx, j.env); code != UpgradeFailed {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	if st := j.state0(); st.Ended || !j.unit.enabled || !strings.Contains(j.out.String(), "at the next boot") {
		t.Errorf("%+v, enabled %v\n%s", st, j.unit.enabled, j.out)
	}
}

// A floor that can not be read after the failed release's migrate keeps the run open for the unit's next try: a database that is down for a
// moment costs one try and the rollback then happens by itself, and one that stays down costs the tries of the run, not the way back at
// the first look (T407-upgrade-C1).
//
// Mutations: automaticRollback ends the run on the unreadable floor (no rollback for the database that came back, and one try for the
// one that did not); floorUnread ends the run.
func TestTheUnitKeepsARunOpenWhileTheFloorCannotBeRead(t *testing.T) {
	for _, c := range []struct {
		name       string
		unanswered int
		link       string
		rolledBack bool
	}{
		{"down once", 1, "26.11.0", true},
		{"down for good", 1000, "26.12.0", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := withUnitKit(newUpKit(t))
			j.failScript = map[string]error{"apps@26.12.0": errors.New("verb failed")}
			left, read := c.unanswered, j.env.PSQL
			j.env.PSQL = func(ctx context.Context, q string) (string, error) {
				// Only once the step has failed: the preflight reads the same row.
				if strings.Contains(q, "min_code") && j.count("script apps 26.12.0@") > 0 && left > 0 {
					left--
					return "", errors.New("psql: connection refused")
				}
				return read(ctx, q)
			}
			j.handOver(UpgradeConfig{})
			tries := j.playSystemd()
			st := j.state0()
			if !st.Ended || st.RolledBack != c.rolledBack || j.link() != c.link {
				t.Fatalf("after %d tries: %+v, link %s\n%s", tries, st, j.link(), j.out)
			}
			if c.rolledBack && tries != 2 {
				t.Errorf("%d tries for a database that was down once, want 2", tries)
			}
			if !c.rolledBack && (tries <= upgradeTries || st.Error != "interrupted") {
				t.Errorf("%d tries and %q for a database that stayed down", tries, st.Error)
			}
		})
	}
}
