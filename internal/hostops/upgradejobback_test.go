package hostops

// The ways back of a run in its unit that a running migration, a power cut, a release that no longer matches its manifest or an admin
// container that is down can spoil (p7-admin-ops 10.11.3 to 10.11.5). Same kit as upgradejob_test.go.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// hungTry is what a try of the unit answers when it would wait for a migration that never ends: `settle` without `cut` has no deadline.
const hungTry = -10

func typedRollback(j *jobKit) int {
	j.t.Helper()
	return Rollback(context.Background(), RollbackConfig{}, j.env)
}

// cutAt hands a run of a new upgrade to the unit and kills its first try at the first call that begins with prefix.
func cutAt(j *jobKit, prefix string) {
	j.t.Helper()
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return strings.HasPrefix(w, prefix) }
	if code := j.job(); code != killedTry {
		j.t.Fatalf("exit %d\n%s", code, j.out)
	}
	j.killIf = nil
}

func (j *jobKit) damage(rel string) {
	j.t.Helper()
	if err := os.WriteFile(filepath.Join(j.tk.tree.Opt, "releases", rel, "images", "panel.tar"), []byte("changed"), 0o644); err != nil {
		j.t.Fatal(err)
	}
}

// A try that goes forward waits for the migration an earlier try left, for as long as it takes. A run that goes back stops it: a person
// who types a rollback, a failure that was judged, and tries that are used up. Each ends on the release that ran before.
// Mutations: waiting on the way back (the rollback a person typed never ends), or cutting on the way forward.
func TestUpgradeUnitGivesUpAHungMigrationOnTheWayBack(t *testing.T) {
	t.Run("forward", func(t *testing.T) {
		j := withUnitKit(newUpKit(t))
		cutAt(j, "script migrate 26.12.0")
		j.hung = true
		if code := j.job(); code != hungTry {
			t.Fatalf("a try that goes forward cut the migration: %d\n%s", code, strings.Join(j.log, "\n"))
		}
	})
	for _, c := range []struct {
		name string
		back func(j *jobKit)
		kind opsrec.Kind
	}{
		{"a typed rollback", func(j *jobKit) {
			if code := typedRollback(j); code != UpgradeHandedOver {
				j.t.Fatalf("exit %d\n%s", code, j.out)
			}
		}, opsrec.KindRollback},
		{"a judged failure", func(j *jobKit) {
			st := j.state0()
			st.SetStep(opsrec.StepStack, opsrec.StepFailed)
			st.Error = "stack_failed"
			if err := j.st.Write(st); err != nil {
				j.t.Fatal(err)
			}
		}, opsrec.KindUpgrade},
		{"the tries used up", func(j *jobKit) {
			st := j.state0()
			st.Tries = upgradeTries
			if err := j.st.Write(st); err != nil {
				j.t.Fatal(err)
			}
		}, opsrec.KindUpgrade},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := withUnitKit(newUpKit(t))
			cutAt(j, "script migrate 26.12.0")
			j.hung = true
			c.back(j)
			j.log = nil
			if code := j.job(); code != UpgradeOK {
				t.Fatalf("exit %d, the way back did not end\n%s\n%s", code, strings.Join(j.log, "\n"), j.out)
			}
			st := j.state0()
			if !st.Ended || st.Kind != string(c.kind) || j.link() != "26.11.0" || st.StackDown {
				t.Errorf("%+v, link %s\n%s", st, j.link(), j.out)
			}
			// The ClickHouse half of the migration that was cut is run once more.
			if j.index("script settle 26.12.0@26.12.0 cut") != 0 || j.index("script migrate-analytics 26.12.0") < 0 {
				t.Errorf("%s", strings.Join(j.log, "\n"))
			}
		})
	}
}

// A command typed after a power cut, before the unit has run, marks what the boot may have done. The boot starts the release the link
// names, so its migrate may be moving or done, and nothing of it is in upgrade.json.
// Mutations: not looking at the boot in Rollback, in run or in abandon; writing the boot over without the marks.
func TestUpgradeTypedAfterAPowerCut(t *testing.T) {
	// afterHost is a cut between the move of the link and the first word of the stack step.
	afterHost := func(t *testing.T) *jobKit {
		j := withUnitKit(newUpKit(t))
		cutAt(j, "script stop-apps")
		st := j.state0()
		delete(st.Steps, opsrec.StepStack)
		st.StackDown = false
		if err := j.st.Write(st); err != nil {
			t.Fatal(err)
		}
		j.reboot()
		j.log = nil
		return j
	}
	t.Run("rollback while Postgres is starting", func(t *testing.T) {
		j := afterHost(t)
		j.psqlErr = errors.New("starting up")
		if code := typedRollback(j); code != UpgradeFailed || j.link() != "26.12.0" || j.state0().Ended || j.unit.starts != nil && len(j.unit.starts) != 1 {
			t.Fatalf("exit %d, link %s, starts %v: an unreadable floor was taken for the old one\n%s", code, j.link(), j.unit.starts, j.out)
		}
	})
	t.Run("rollback, then the boot raises the floor", func(t *testing.T) {
		j := afterHost(t)
		if code := typedRollback(j); code != UpgradeHandedOver {
			t.Fatalf("exit %d\n%s", code, j.out)
		}
		if st := j.state0(); !st.AnalyticsStarted || !st.MigrateStarted {
			t.Errorf("the rollback does not carry what the boot may have done: %+v", st)
		}
		// The boot's own migrate finishes before the unit, which is ordered after it, runs.
		j.minCode = 178
		j.playSystemd()
		st := j.state0()
		if st.exitCode() != UpgradeWayBackClosed || st.Rollback != "min_code" || j.link() != "26.12.0" || j.index("script stop-apps") >= 0 {
			t.Errorf("%+v, link %s\n%s", st, j.link(), strings.Join(j.log, "\n"))
		}
	})
	t.Run("the same upgrade", func(t *testing.T) {
		j := afterHost(t)
		j.handOver(UpgradeConfig{})
		st := j.state0()
		if !st.MigrateStarted || !st.AnalyticsStarted || st.Steps[opsrec.StepStack] == "" {
			t.Fatalf("the boot was written over without its marks: %+v", st)
		}
		j.minCode = 178
		j.failScript = map[string]error{"data@26.12.0": errors.New("postgres does not start")}
		j.playSystemd()
		if st = j.state0(); st.exitCode() != UpgradeWayBackClosed || j.link() != "26.12.0" {
			t.Errorf("%+v, link %s\n%s", st, j.link(), j.out)
		}
	})
	t.Run("the same upgrade over a lost link", func(t *testing.T) {
		j := afterHost(t)
		if err := j.tk.tree.Switch("26.11.0"); err != nil {
			t.Fatal(err)
		}
		j.handOver(UpgradeConfig{})
		j.playSystemd()
		if st := j.state0(); st.State != "ok" || j.link() != "26.12.0" || j.index("applyhost") < 0 {
			t.Errorf("the run ended with the link on the old release: %+v, link %s\n%s", st, j.link(), j.out)
		}
	})
	t.Run("abandon", func(t *testing.T) {
		j := afterHost(t)
		if code := AbandonUpgrade(context.Background(), j.env); code != UpgradeOK {
			t.Fatalf("exit %d\n%s", code, j.out)
		}
		if st := j.state0(); st.CutMigration() != "26.12.0" {
			t.Errorf("the closed run does not say the migration may have begun: %+v", st)
		}
	})
}

// cutBeforeTheSwitch leaves a way back cut at the load of the older images, with the link still on the new release: the automatic one of a
// run whose data services did not come up, or a rollback a person typed over a run cut before its migrate.
func cutBeforeTheSwitch(t *testing.T, typed bool) *jobKit {
	t.Helper()
	j := withUnitKit(newUpKit(t))
	if typed {
		cutAt(j, "script stop-apps")
		if code := typedRollback(j); code != UpgradeHandedOver {
			t.Fatalf("exit %d\n%s", code, j.out)
		}
	} else {
		j.handOver(UpgradeConfig{})
		j.failScript = map[string]error{"data@26.12.0": errors.New("postgres does not start")}
	}
	j.killIf = func(w string) bool { return w == "compose load" && j.state0().RollingBack != "" }
	if code := j.job(); code != killedTry || j.link() != "26.12.0" {
		t.Fatalf("exit %d, link %s\n%s", code, j.link(), j.out)
	}
	j.killIf, j.failScript = nil, nil
	return j
}

// A way back without a leading migrate reads the floor once more just before the link moves: it was cut after it was judged, and the
// boot started the release being left, which applied a contract migration. A Postgres that does not answer then is asked again by the
// next try: the link does not move over a floor nobody has seen.
// Mutations: no second read, a boot that marks nothing on a run that is going back, or an unreadable floor taken for the old one.
func TestUpgradeUnitReadsTheFloorAgainBeforeTheSwitch(t *testing.T) {
	for _, c := range []struct {
		name  string
		typed bool // a rollback a person typed, in place of the automatic one
		floor int64
		late  bool // Postgres does not answer the first try after the boot
	}{
		{"automatic, the floor rose", false, 178, false},
		{"automatic, the floor did not", false, 170, false},
		{"typed, the floor rose", true, 178, false},
		{"typed, the floor did not", true, 170, false},
		{"automatic, the floor rose and Postgres is late", false, 178, true},
		{"automatic, the floor did not and Postgres is late", false, 170, true},
		{"typed, the floor rose and Postgres is late", true, 178, true},
		{"typed, the floor did not and Postgres is late", true, 170, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := cutBeforeTheSwitch(t, c.typed)
			j.reboot()
			j.minCode = c.floor
			j.log = nil
			if c.late {
				j.psqlErr = errors.New("starting up")
				if code := j.job(); code != UpgradeFailed || j.state0().Ended || j.link() != "26.12.0" || j.index("script stop-apps") >= 0 || !j.unit.enabled {
					t.Fatalf("exit %d, link %s: the way back did not wait for the floor\n%s", code, j.link(), j.out)
				}
				j.psqlErr = nil
			}
			j.playSystemd()
			st := j.state0()
			if c.floor > 170 {
				if st.exitCode() != UpgradeWayBackClosed || j.link() != "26.12.0" || st.StackDown || j.count("compose up") != 1 {
					t.Errorf("%+v, link %s\n%s", st, j.link(), strings.Join(j.log, "\n"))
				}
				return
			}
			if !st.Ended || j.link() != "26.11.0" || j.index("script migrate-analytics 26.12.0") < 0 {
				t.Errorf("the ClickHouse half the boot may have left was not finished: %+v, link %s\n%s", st, j.link(), strings.Join(j.log, "\n"))
			}
		})
	}
	// A Postgres that never answers ends the run at the bound of its tries, on the release that was in use, with that release brought up.
	for _, typed := range []bool{false, true} {
		j := cutBeforeTheSwitch(t, typed)
		j.reboot()
		j.psqlErr = errors.New("down")
		j.log = nil
		j.playSystemd()
		if st := j.state0(); !st.Ended || st.State != "failed" || st.Error != "interrupted" || j.link() != "26.12.0" || j.unit.enabled ||
			j.index("script stop-apps") >= 0 || st.StackDown {
			t.Errorf("typed %v: %+v, link %s\n%s", typed, st, j.link(), strings.Join(j.log, "\n"))
		}
	}
	// A run that never started a migration keeps the judgement it was given: nothing it did can have moved the floor.
	j := cutBeforeTheSwitch(t, false)
	j.psqlErr = errors.New("down")
	j.playSystemd()
	if st := j.state0(); !st.Ended || j.link() != "26.11.0" {
		t.Errorf("%+v, link %s\n%s", st, j.link(), j.out)
	}
}

// A release that no longer matches its manifest after the link moved is left: the run goes back, and nothing of its directory is run or
// started. With the way back closed the panel stays as it is and the unit starts nothing.
// Mutations: closing the run and starting the release, its leading migrate or ClickHouse retry from the changed files, or an `up` without
// the check.
func TestUpgradeUnitLeavesAReleaseThatNoLongerVerifies(t *testing.T) {
	for _, c := range []struct {
		name string
		at   string // the call the first try dies at
		harm func(j *jobKit)
	}{
		{"before the migration", "script stop-apps", func(j *jobKit) { j.damage("26.12.0") }},
		{"after the migration", "script ready 26.12.0", func(j *jobKit) { j.damage("26.12.0") }},
		{"a release.json that does not read", "script stop-apps", func(j *jobKit) {
			if err := os.WriteFile(filepath.Join(j.tk.tree.Opt, "releases", "26.12.0", "release.json"), []byte("{"), 0o644); err != nil {
				j.t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			j := withUnitKit(newUpKit(t))
			cutAt(j, c.at)
			c.harm(j)
			j.log = nil
			j.playSystemd()
			st := j.state0()
			if !st.RolledBack || st.Error != "not_kept" || st.exitCode() != UpgradeRolledBack || j.link() != "26.11.0" {
				t.Errorf("%+v, link %s\n%s", st, j.link(), j.out)
			}
			for _, verb := range []string{"script migrate 26.12.0", "script migrate-analytics 26.12.0", "script apps 26.12.0"} {
				if j.index(verb) >= 0 {
					t.Errorf("%q ran from files that do not match their manifest\n%s", verb, strings.Join(j.log, "\n"))
				}
			}
		})
	}
	t.Run("no way back", func(t *testing.T) {
		below := newUpKitMin(t, versionBelow())
		j := withUnitKit(below)
		j.handOver(UpgradeConfig{Yes: true})
		j.killIf = func(w string) bool { return strings.HasPrefix(w, "script stop-apps") }
		j.job()
		j.killIf = nil
		j.damage("26.12.0")
		j.log = nil
		j.playSystemd()
		st := j.state0()
		if st.exitCode() != UpgradeWayBackClosed || j.count("compose up") != 0 || !st.StackDown {
			t.Errorf("the unit started a release it can not verify: %+v\n%s", st, strings.Join(j.log, "\n"))
		}
		if !strings.Contains(j.out.String(), "do not match its manifest, so the panel is not started") {
			t.Errorf("%s", j.out)
		}
	})
	// The run can not be finished for another reason, and the release on the link is the changed one.
	t.Run("the release it came from is gone", func(t *testing.T) {
		j := withUnitKit(newUpKit(t))
		cutAt(j, "script stop-apps")
		j.damage("26.12.0")
		if err := os.RemoveAll(filepath.Join(j.tk.tree.Opt, "releases", "26.11.0")); err != nil {
			t.Fatal(err)
		}
		j.log = nil
		j.playSystemd()
		if st := j.state0(); st.Error != "from_not_kept" || j.count("compose up") != 0 {
			t.Errorf("%+v\n%s", st, strings.Join(j.log, "\n"))
		}
	})
	// A rollback of an upgrade that ended well, cut in its leading migrate, with a file of the release being left damaged since: the next
	// try, the same command typed again, and a host without a unit all go back without running anything of it.
	for _, how := range []string{"the unit", "typed again", "typed again without a unit"} {
		t.Run("a rollback that was cut, "+how, func(t *testing.T) {
			k := newUpKit(t)
			if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
				t.Fatalf("%d\n%s", code, k.out)
			}
			j := withUnitKit(k)
			if code := typedRollback(j); code != UpgradeHandedOver {
				t.Fatalf("exit %d\n%s", code, j.out)
			}
			j.killIf = func(w string) bool { return strings.HasPrefix(w, "script migrate 26.12.0") }
			if code := j.job(); code != killedTry {
				t.Fatalf("exit %d\n%s", code, j.out)
			}
			j.killIf = nil
			j.reboot()
			j.damage("26.12.0")
			j.log = nil
			switch how {
			case "typed again":
				if code := typedRollback(j); code != UpgradeHandedOver {
					t.Fatalf("exit %d\n%s", code, j.out)
				}
				j.playSystemd()
			case "typed again without a unit":
				j.unit.startErr = errors.New("systemd is not there")
				if code := typedRollback(j); code != UpgradeOK {
					t.Fatalf("exit %d\n%s", code, j.out)
				}
			default:
				j.playSystemd()
			}
			st := j.state0()
			if !st.Ended || st.State != "ok" || st.Unverified != "26.12.0" || j.link() != "26.11.0" {
				t.Errorf("%+v, link %s\n%s", st, j.link(), j.out)
			}
			for _, verb := range []string{"script migrate 26.12.0", "script migrate-analytics 26.12.0"} {
				if j.index(verb) >= 0 {
					t.Errorf("%q ran from files that do not match their manifest\n%s", verb, strings.Join(j.log, "\n"))
				}
			}
		})
	}
	// A rollback typed later runs nothing of those files either.
	t.Run("a rollback after it", func(t *testing.T) {
		k := newUpKit(t)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("%d\n%s", code, k.out)
		}
		st := k.state0()
		st.Unverified = "26.12.0"
		if err := k.st.Write(st); err != nil {
			t.Fatal(err)
		}
		k.log = nil
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.index("script migrate 26.12.0") >= 0 {
			t.Errorf("exit %d\n%s", code, strings.Join(k.log, "\n"))
		}
	})
}

// The row of the end of a run and its audit notes are sent by the unit when a kill or an admin container that was down left them, so that
// a failed run raises its alert with nobody there. It does not come back for ever.
// Mutations: disabling the unit of an ended run without looking, or coming back without a bound.
func TestUpgradeUnitSendsWhatTheEndOwes(t *testing.T) {
	for _, c := range []struct {
		name string
		down func(j *jobKit, down bool)
	}{
		{"the note", func(j *jobKit, down bool) { j.rec.failNote = map[string]bool{EventReleaseUpgraded: down} }},
		{"the row", func(j *jobKit, down bool) { j.rec.failRec = down }},
	} {
		for _, back := range []bool{true, false} {
			j := withUnitKit(newUpKit(t))
			j.handOver(UpgradeConfig{})
			c.down(j, true)
			if code := j.job(); code != UpgradeFailed || !j.state0().Ended || !j.unit.enabled {
				t.Fatalf("%s: exit %d, enabled %v\n%s", c.name, code, j.unit.enabled, j.out)
			}
			if back {
				c.down(j, false)
				n := j.playSystemd()
				if st := j.state0(); n != 1 || !st.EndSent || pendingNotes(st) || j.lastRun().State == opsrec.StateRunning || j.unit.enabled {
					t.Errorf("%s: %d tries, %+v\n%s", c.name, n, st, j.out)
				}
				continue
			}
			if n := j.playSystemd(); n != upgradeTries-1 || j.unit.enabled || !j.state0().Ended {
				t.Errorf("%s: %d tries after the first, enabled %v\n%s", c.name, n, j.unit.enabled, j.out)
			}
		}
	}
}

// killed runs a typed command and says whether a kill of its process ended it.
func (j *jobKit) killed(command func()) (dead bool) {
	defer func() {
		if r := recover(); r != nil {
			if r != errKilled {
				panic(r)
			}
			dead = true
		}
	}()
	command()
	return false
}

// rowOf is the last state sent of the run with this id.
func (j *jobKit) rowOf(id string) (state opsrec.State) {
	for _, r := range j.rec.runs {
		if r.ID == id {
			state = r.State
		}
	}
	return state
}

// A rollback typed over an open upgrade is cut at each outside call of the command. Until the write that replaces it the upgrade stays
// open, so systemd has a run to take up and the panel never stays half upgraded. Without a unit the command is typed again. Either way
// the run ends with the apps up, and nothing that the closed upgrade owes is lost.
// Mutations: the end of the open upgrade persisted before the run of the rollback is written, or what the closed upgrade owes dropped.
func TestRollbackTypedOverAnOpenUpgradeCutAtEachCall(t *testing.T) {
	for _, at := range []string{"script stop-apps", "script apps 26.12.0"} {
		for _, unit := range []bool{true, false} {
			open := func() (*jobKit, string) {
				j := withUnitKit(newUpKit(t))
				j.env.Rec = cutRec{j.env.Rec, j.upKit}
				cutAt(j, at)
				if !unit {
					j.unit.startErr = errors.New("systemd is not there")
				}
				return j, j.state0().Run
			}
			want := UpgradeHandedOver
			if !unit {
				want = UpgradeOK
			}
			probe, _ := open()
			before := probe.ticks
			if code := typedRollback(probe); code != want {
				t.Fatalf("%s, unit %v: exit %d\n%s", at, unit, code, probe.out)
			}
			total := probe.ticks - before
			if total == 0 {
				t.Fatalf("%s, unit %v: nothing to cut", at, unit)
			}
			for kill := 1; kill <= total; kill++ {
				j, upgrade := open()
				j.killAt = j.ticks + kill
				if !j.killed(func() { typedRollback(j) }) {
					t.Fatalf("%s, unit %v: the command was not cut at %d", at, unit, kill)
				}
				call := j.log[len(j.log)-1]
				j.killAt = 0
				if unit {
					j.playSystemd()
				} else if st := j.state0(); !st.Ended || pendingNotes(st) || !st.EndSent {
					typedRollback(j)
				}
				st := j.state0()
				if !st.Ended || st.State != "ok" || st.StackDown || pendingNotes(st) || !st.EndSent || (unit && j.unit.enabled) {
					t.Errorf("%s, unit %v, cut %d (%s): %+v\n%s", at, unit, kill, call, st, j.out)
				}
				// The command was cut before it replaced the upgrade, which the unit then finishes; or the rollback ran, and the upgrade it
				// closed says so.
				switch st.Kind {
				case string(opsrec.KindUpgrade):
					if j.link() != "26.12.0" || j.rowOf(upgrade) != opsrec.StateOK {
						t.Errorf("%s, unit %v, cut %d (%s): link %s, row %s", at, unit, kill, call, j.link(), j.rowOf(upgrade))
					}
				default:
					if j.link() != "26.11.0" || j.rowOf(upgrade) != opsrec.StateFailed || !slices.Contains(j.rec.notes, EventReleaseUpgraded) {
						t.Errorf("%s, unit %v, cut %d (%s): link %s, row %s, notes %v", at, unit, kill, call, j.link(), j.rowOf(upgrade), j.rec.notes)
					}
				}
			}
		}
	}
}

// The rollback that closed an open upgrade carries its row and its audit note until the admin container has taken them, and the unit
// comes back for them as for its own.
// Mutations: the closed upgrade's record sent once and forgotten, or left out of what an ended run still owes.
func TestRollbackOverAnOpenUpgradeCarriesWhatItOwes(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	cutAt(j, "script stop-apps")
	upgrade := j.state0().Run
	if code := typedRollback(j); code != UpgradeHandedOver {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	if st := j.state0(); st.Closed == nil || st.Closed.Run != upgrade || st.Closed.State != "failed" || len(j.rec.notes) != 0 {
		t.Fatalf("%+v, notes %v", st, j.rec.notes)
	}
	j.rec.failNote = map[string]bool{EventReleaseUpgraded: true}
	if code := j.job(); code != UpgradeFailed {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	st := j.state0()
	if !st.Ended || st.State != "ok" || st.Closed == nil || st.exitCode() != UpgradeNotesPending || !j.unit.enabled || j.rowOf(upgrade) != opsrec.StateFailed {
		t.Fatalf("%+v, row %s\n%s", st, j.rowOf(upgrade), j.out)
	}
	j.rec.failNote = nil
	j.playSystemd()
	if st = j.state0(); st.Closed != nil || st.exitCode() != UpgradeOK || j.unit.enabled || !slices.Contains(j.rec.notes, EventReleaseUpgraded) {
		t.Errorf("%+v, notes %v\n%s", st, j.rec.notes, j.out)
	}
}
