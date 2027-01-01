package hostops

// The program of the unit of a run (p7-admin-ops 10.11.3 and 10.11.4): `ctrlz upgrade --job`. It asks nothing and takes up whatever run is
// open in upgrade.json: the first start, a try after a kill and the start after a boot are the same act. The engine, its steps and its
// rules are those of a run in a terminal; what is added here is the count of the tries, the end of a run that runs out of them, what a
// boot may have done outside the run, and what becomes of a migration whose client was killed.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

const (
	// upgradeTries is how often the unit takes a run up in one direction, forward or back, since a person last asked for it.
	upgradeTries = 5
	// upgradeNodeWait is how long a run that is taken up again waits for the admin container before it watches the nodes: after a boot of
	// the panel they need a moment to come back, and that must not read as a node that failed.
	upgradeNodeWait = 5 * time.Minute
	// backupFreshFor is how old the backup of an earlier process of the run may be when the panel moves, and backupReadyWait how long a
	// backup that was made again waits for the minute run to show the WAL.
	backupFreshFor  = time.Hour
	backupReadyWait = 10 * time.Minute
	// bootIDFile names the boot the kernel runs in.
	bootIDFile = "/proc/sys/kernel/random/boot_id"
)

// UpgradeJob takes up the open run. The caller holds the host lock and has seen that no restore or adoption is open. It returns the exit
// of the unit: 0 when no run is open any more, whatever its end, and 1 when systemd is to try again.
func UpgradeJob(ctx context.Context, env UpgradeEnv) int {
	st, err := env.State.Read()
	if err != nil {
		// Another try would read the same bytes, and a run must not be started over them.
		env.say("upgrade: %v; nothing is changed: look at the file under the ops directory, and at `ctrlz upgrade --status`", err)
		env.disableUnit(ctx)
		return UpgradeOK
	}
	if st == nil {
		env.disableUnit(ctx)
		return UpgradeOK
	}
	if st.Ended {
		return env.finishEnded(ctx, st)
	}
	link, _ := env.Tree.Current()
	// The count of the try, the boot and what the boot may have done go to disk in one write and before anything is done, so that a try
	// that is killed has counted and the next one still knows.
	st.Tries++
	st.StartedByUnit = true
	booted := env.noteBoot(st, link)
	r := &upgradeRun{env: env, st: st, started: st.started(), job: true}
	if err := env.State.Write(st); err != nil {
		// Without the count only the start limit of the unit bounds the tries, so nothing of the run is done.
		env.say("upgrade: upgrade.json could not be written, so nothing of the run is done: %v", err)
		r.upOnce(ctx)
		return UpgradeFailed
	}
	r.takeUp(ctx, booted)
	after, err := env.State.Read()
	if err != nil || (after != nil && !after.Ended) {
		return UpgradeFailed
	}
	return env.finishEnded(ctx, after)
}

// finishEnded is what is left of a run that has ended: its row and its audit notes, which a kill after the end, or an admin container
// that does not answer, leaves unsent. A row that stays at running raises no alert, and nobody is there to type the command again, so
// the unit comes back for them, a few times, before it leaves them to the next command.
func (env UpgradeEnv) finishEnded(ctx context.Context, st *UpgradeState) int {
	if st != nil {
		flushEnd(ctx, env, st)
		noted := flushNotes(ctx, env, st)
		if !noted || (env.Rec != nil && !st.EndSent) {
			if ctx.Err() != nil {
				return UpgradeFailed
			}
			st.EndTries++
			if env.State.Write(st) == nil && st.EndTries < upgradeTries {
				env.say("%s: the record of the end of the run is not complete yet; it is sent again", st.Kind)
				return UpgradeFailed
			}
			env.say("%s: the record of the end of the run is not complete; the next `ctrlz upgrade` or `ctrlz rollback` sends it", st.Kind)
		}
	}
	env.disableUnit(ctx)
	return UpgradeOK
}

// noteBoot marks on an open run what another boot than the one it last recorded may have done to it, and says whether there was one.
// Whoever reads an open run calls it before anything is judged from the state and before the boot is written over: the unit, and a
// command that is typed after a power cut, which may come before the unit does.
func (env UpgradeEnv) noteBoot(st *UpgradeState, link string) bool {
	boot := env.bootID()
	if st == nil || st.Ended || boot == "" {
		return false
	}
	booted := st.BootID != "" && st.BootID != boot
	st.BootID = boot
	if booted {
		afterBoot(st, link)
	}
	return booted
}

// afterBoot marks what a boot may have done to an open run: ctrlz-panel.service brings up the release the link names, migrations
// included, outside the run.
func afterBoot(st *UpgradeState, link string) {
	if st.NodesOnly {
		return
	}
	if st.Kind == string(opsrec.KindRollback) {
		// A rollback of an upgrade that had not migrated, cut before the switch: the boot started the release being left.
		if st.NoLeadMigrate && link == st.From {
			st.MigrateStarted, st.AnalyticsStarted = true, true
		}
		return
	}
	if st.SwitchedAt == "" {
		return
	}
	if st.RollingBack != "" {
		// The way back was cut before the switch: the boot started the release being left.
		if link == st.To {
			st.MigrateStarted, st.AnalyticsStarted = true, true
		}
		return
	}
	if link != st.To {
		// The rename of the link was lost with the power: step host puts it in place again.
		if st.StepDone(opsrec.StepHost) {
			st.SetStep(opsrec.StepHost, opsrec.StepRunning)
		}
		return
	}
	// The migrations of the new release may have run, so the stack step counts as begun: without that a way back would take a floor it
	// can not read for the old one, or move only the link back under a stack that is the new release already.
	st.MigrateStarted, st.AnalyticsStarted = true, true
	if w := st.Steps[opsrec.StepStack]; w == "" || w == opsrec.StepPending {
		st.SetStep(opsrec.StepStack, opsrec.StepRunning)
	}
}

// takeUp does one try of the open run r.st. It returns nothing: what it did is in upgrade.json.
func (r *upgradeRun) takeUp(ctx context.Context, booted bool) {
	env, st := r.env, r.st
	if st.Tries > 1 || booted {
		env.say("%s: the run of release %s to %s is taken up again (try %d of %d)", st.Kind, st.From, st.To, st.Tries, upgradeTries)
	}
	link, _ := env.Tree.Current()
	// Before anything is done: it only reads, and what it finds decides what happens to a migration of an earlier try.
	word := r.load(link, booted)
	// A try that was killed may have left a migration running in its own container, which the data services must not be recreated under
	// (10.11.5). A try that goes forward waits for it, however long it takes. A run that goes back, or ends here, gives that migration up
	// and stops it: waiting would hold the way back behind the very thing it goes back from, for ever when it hangs.
	var cut []string
	if word != "" || st.goingBack() || st.Unverified != "" || st.Tries > upgradeTries {
		cut = []string{upgradescript.SettleCut}
	}
	k, err := env.Tree.Read(link)
	if err != nil {
		// Any kept release will do: settle reads no file of it, it only needs a directory to stand in.
		k, err = env.Tree.Read(st.From)
	}
	if err == nil {
		if err := env.Script.Do(ctx, "settle", k.Dir, cut...); err != nil {
			if ctx.Err() != nil {
				return
			}
			env.say("%s: the containers of an earlier try could not be looked at (%d)", st.Kind, ExitCode(err))
			if st.Tries <= upgradeTries {
				return
			}
		}
	}
	if word != "" {
		r.giveUp(ctx, word)
		return
	}
	if st.Unverified != "" {
		_ = env.State.Write(st)
	}
	switch {
	case st.Unverified == st.To && !st.goingBack():
		env.say("upgrade: the files of release %s do not match its manifest: nothing more is run from it, and release %s comes back", st.To, st.From)
		r.turnBack(ctx, "not_kept")
	case st.Tries > upgradeTries:
		r.outOfTries(ctx)
	case st.RollingBack != "":
		r.record(ctx, opsrec.StateRunning)
		r.resumeAny(ctx, st)
	case st.Kind != string(opsrec.KindUpgrade):
		// A rollback that is open names its target; one that does not is not a run this tool wrote.
		r.giveUp(ctx, "failed")
	case st.failedStep() != "":
		step := st.failedStep()
		r.record(ctx, opsrec.StateRunning)
		env.say("upgrade: step %s was judged failed (%s) and the run was cut before it ended", step, st.Error)
		r.conclude(ctx, step, st.StoppedNode != "")
	default:
		r.takenUp = st.Tries > 1 || booted
		if r.takenUp && !st.StepDone(opsrec.StepNodes) {
			r.waitForNodes(ctx)
		}
		r.record(ctx, opsrec.StateRunning)
		r.steps(ctx)
	}
}

// load reads the releases of the run from releases/, which needs no archive: r.current is the one the run came from, or the one a rollback
// leaves, and r.target the one it goes to. It answers the word of a run that no other try can finish.
func (r *upgradeRun) load(link string, booted bool) string {
	env, st := r.env, r.st
	upgrade := st.Kind == string(opsrec.KindUpgrade)
	// Once an upgrade has moved the link, or was about to, a release whose files are wrong is left and not only refused.
	moved := upgrade && st.SwitchedAt != ""
	// The command that started the first try verified the files a moment ago; a later try does not know what happened in between.
	later := st.Tries > 1 || booted
	to, toErr := env.Tree.Read(st.To)
	// A way back hashes the release it goes to by itself, and needs the files of the release it leaves only when it runs them. A rollback
	// that is marked already was begun before, by this run's earlier try or by a command that was cut, so its files are looked at too.
	if moved && st.Unverified != st.To && (toErr != nil || (later || st.RollingBack != "") && (!st.goingBack() || st.runsLeftFiles()) && env.Tree.VerifyKept(to) != nil) {
		st.Unverified = st.To
	}
	from, err := env.Tree.Read(st.From)
	if err != nil {
		return "from_not_kept"
	}
	if toErr != nil {
		if !moved {
			return "not_kept"
		}
		to = env.Tree.asRecorded(st)
	}
	// The link names the release the run came from, or, once it moved, the one the run goes to.
	if link != st.From && !(link == st.To && (!upgrade || moved)) {
		return "link_moved"
	}
	if upgrade && !moved && !st.goingBack() && later && env.Tree.VerifyKept(to) != nil {
		return "not_kept"
	}
	r.current, r.target = from, to
	return ""
}

// asRecorded is the release a run moved to as upgrade.json says it, for the way back from one whose release.json or manifest.json no
// longer reads. It holds only what that way looks at; the signed floor of the release is in versions.json since step 4.
func (t ReleaseTree) asRecorded(st *UpgradeState) KeptRelease {
	return KeptRelease{Name: st.To, Dir: filepath.Join(t.releases(), st.To), Info: release.ReleaseInfo{Release: st.To, Code: st.Code},
		Manifest: &signv1.Manifest{Version: st.Manifest}}
}

// waitForAdmin waits, in the unit only, for the admin container to answer: after a boot the unit can be ahead of it, and a backup that
// starts then would fail a healthy run.
func (r *upgradeRun) waitForAdmin(ctx context.Context) {
	env := r.env
	if !r.job {
		return
	}
	_, err := env.Admin.Nodes(ctx)
	for until := env.Clock.Now().Add(upgradeNodeWait); err != nil && ctx.Err() == nil && env.Clock.Now().Before(until); {
		env.Clock.Sleep(nodeReadEvery)
		_, err = env.Admin.Nodes(ctx)
	}
}

// waitForNodes gives the panel and the nodes time to come back before step 3 judges them.
func (r *upgradeRun) waitForNodes(ctx context.Context) {
	env := r.env
	env.say("upgrade: waiting for the panel and the nodes to answer")
	for until := env.Clock.Now().Add(upgradeNodeWait); ctx.Err() == nil && env.Clock.Now().Before(until); env.Clock.Sleep(nodeReadEvery) {
		if _, err := env.Admin.Nodes(ctx); err == nil {
			break
		}
	}
	// Step 3 judges the nodes: the watch of the preflight only lets those that are coming back get there.
	if ctx.Err() == nil {
		// Its verdict and its notice are dropped: step 3 judges each read for itself, and looks at the other half of the global pair
		// before each raise (pairCheck).
		_ = NodePreflight(ctx, env.Admin, skipSet(r.st.Skip), env.Clock, func(string, ...any) {})
	}
}

// outOfTries ends a run that was cut too often: forward, by the way back of a failed upgrade and its rules; on the way back, or where the
// panel has not moved, by the end of the run.
func (r *upgradeRun) outOfTries(ctx context.Context) {
	env, st := r.env, r.st
	switch {
	case st.goingBack():
		env.say("%s: the run was cut %d times on its way back; it stops here", st.Kind, upgradeTries)
		r.stop(ctx)
	case st.tested():
		env.say("upgrade: the release passed its test and the run was cut %d times after it: what is left is not done (other bundles of the release may not be imported, and old releases are not removed)", upgradeTries)
		if st.NodesOnly {
			r.end(ctx, "ok", UpgradeOK, "nodes only: the release is staged; run the command again without --nodes-only to move the panel")
			return
		}
		r.writeNotesAndEnd(ctx)
	case st.SwitchedAt == "":
		env.say("upgrade: the run was cut %d times before the panel moved; it stops here", upgradeTries)
		st.Error = "interrupted"
		r.end(ctx, "failed", UpgradeFailed, "nothing changed on the panel")
	default:
		env.say("upgrade: the run was cut %d times on its way forward", upgradeTries)
		r.turnBack(ctx, "interrupted")
	}
}

// turnBack ends the forward course of a run whose link has moved: the automatic rollback of 10.5 with its rules. word is why.
func (r *upgradeRun) turnBack(ctx context.Context, word string) {
	env, st := r.env, r.st
	step := opsrec.StepFinish
	for _, s := range []string{opsrec.StepHost, opsrec.StepStack, opsrec.StepHealth} {
		if !st.StepDone(s) {
			step = s
			break
		}
	}
	env.say("upgrade: the run is judged failed in step %s (%s)", step, word)
	// A stack step that never began stays unbegun, so that the way back does not recreate a stack that nothing touched.
	if step == opsrec.StepStack && !r.stackStarted() {
		step = opsrec.StepHost
	}
	// The judgement goes to disk, so that a try after a kill goes back and not forward; the tries of the way back start with this one.
	st.SetStep(step, opsrec.StepFailed)
	st.Error, st.Tries = word, 1
	_ = env.State.Write(st)
	r.conclude(ctx, step, false)
}

// stop ends a run that neither way can finish within its tries.
func (r *upgradeRun) stop(ctx context.Context) {
	r.st.Error = "interrupted"
	const line = "the way back did not come to its end: look at the panel; what is left is a restore from the backup made at the start of the run"
	if r.st.Kind == string(opsrec.KindUpgrade) {
		r.endWithNote(ctx, UpgradeFailed, line)
		return
	}
	r.end(ctx, "failed", UpgradeFailed, line)
}

// giveUp ends a run that no other try can finish, the way `upgrade --abandon` ends one, with the word of why.
func (r *upgradeRun) giveUp(ctx context.Context, word string) {
	env, st := r.env, r.st
	env.say("%s: the run of release %s to %s can not be finished (%s); it is closed as `ctrlz upgrade --abandon` closes a run", st.Kind, st.From, st.To, word)
	r.upOnce(ctx)
	if err := r.closeRun(ctx, word, ""); err != nil {
		env.say("%s: upgrade.json could not be written: %v", st.Kind, err)
	}
}

func (env UpgradeEnv) disableUnit(ctx context.Context) {
	if env.Unit == nil {
		return
	}
	if err := env.Unit.Disable(context.WithoutCancel(ctx)); err != nil {
		env.say("upgrade: warning: the unit of the run was not disabled (%v); at a boot it finds no open run and ends", err)
	}
}

func (env UpgradeEnv) bootID() string {
	if env.BootID != nil {
		return env.BootID()
	}
	b, err := os.ReadFile(bootIDFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
