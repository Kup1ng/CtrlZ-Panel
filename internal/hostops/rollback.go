package hostops

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// `ctrlz rollback` and the automatic rollback of a failed `ctrlz upgrade` (p7-admin-ops 10.9 item 5): the previous release's images and
// Compose files on the newer schema. No migration is undone and no ApplyHost runs, so the newer tool and units stay (9.1); the nodes stay
// on the new release.

// planRollback finds the release a rollback goes to and judges whether the way is open. The word is "open" or one of
// opsrec.RollbackClosed; the four tests run in that order.
//
// unmigratedFrom is the release an open upgrade came from when that upgrade has not migrated, and empty otherwise: see judgeWay.
//
// from is the release the run that put cur in use came from, empty when there is none. It is the previous release whenever it is kept and
// below cur: a failed attempt that was rolled back, or a release staged by an earlier run that stopped at a node, can sit between the two
// by manifest version, and going "back" to the release that failed its health check would be no rollback at all (C3-R3-1).
func (e UpgradeEnv) planRollback(ctx context.Context, cur KeptRelease, unmigratedFrom, from string) (prev KeptRelease, word string, err error) {
	prev, found := e.runPrevious(cur, from)
	if !found {
		prev, found, err = e.previousOf(cur)
		if err != nil {
			return KeptRelease{}, "", err
		}
	}
	if !found {
		return KeptRelease{}, "no_previous", nil
	}
	word, err = e.judgeWay(ctx, cur, prev, unmigratedFrom != "" && unmigratedFrom == prev.Name)
	return prev, word, err
}

// cameBefore says prev is a release below cur in both orders: the manifest version, which the signed chain keeps, and the dotted name, which
// is the one the operator and min_from read. A kept release in which the two disagree (a hotfix of an older line staged after a newer
// release) is no "previous" of the other (C3-SEC-R2-3).
func cameBefore(prev, cur KeptRelease) bool {
	if prev.Manifest.Version >= cur.Manifest.Version {
		return false
	}
	c, err := release.CompareVersions(prev.Name, cur.Name)
	return err == nil && c < 0
}

// runPrevious is the release a run came from, when it is kept and below cur in both orders.
func (e UpgradeEnv) runPrevious(cur KeptRelease, from string) (KeptRelease, bool) {
	if from == "" || from == cur.Name {
		return KeptRelease{}, false
	}
	k, err := e.Tree.Read(from)
	if err != nil || !cameBefore(k, cur) {
		return KeptRelease{}, false
	}
	return k, true
}

// previousOf is the kept release a rollback from cur goes to: the highest manifest version below cur's that is also below it by name.
func (e UpgradeEnv) previousOf(cur KeptRelease) (prev KeptRelease, found bool, err error) {
	kept, err := e.Tree.Kept()
	if err != nil {
		return KeptRelease{}, false, err
	}
	for _, k := range kept {
		if cameBefore(k, cur) && (!found || k.Manifest.Version > prev.Manifest.Version) {
			prev, found = k, true
		}
	}
	return prev, found, nil
}

// judgeWay runs the four tests of a way back from cur to prev, in order, and returns "open" or a closing word. It is the one place the files
// of prev are hashed: they are several GiB with the image archives, the apps are stopped when an automatic rollback runs it, and a second
// pass in doRollback would be downtime for nothing (C3-R2-9); callers pass verified=true on to doRollback.
//
// floorFallback is set for a run that never started its repair or its migrate (MigrateStarted is unset). When the floor cannot be read
// (the data services of the new release did not come up, so Postgres is down) the floor is then taken to be at most prev's own code:
// nothing the run did can have raised it, and the start check of every service has kept it at or below the code of the release that was
// running. A run that did start them may have applied a contract migration before it failed, so for it an unreadable floor stays an error
// and the link stays where it is (C3-SEC-R3-1).
func (e UpgradeEnv) judgeWay(ctx context.Context, cur, prev KeptRelease, floorFallback bool) (string, error) {
	if err := e.Tree.VerifyKept(prev); err != nil {
		return "not_kept", nil
	}
	min, err := e.liveMinCode(ctx)
	if err != nil {
		if !floorFallback {
			return "", err
		}
		min = prev.Info.Code
	}
	if min > prev.Info.Code {
		return "min_code", nil
	}
	below, err := e.belowMinVersion(cur, prev)
	if err != nil {
		return "", err
	}
	if below {
		return "below_min_version", nil
	}
	return "open", nil
}

// belowMinVersion says prev's manifest version is under the min_version of the release in use or under the highest min_version this host
// has ever put in use (versions.json): the mark is what keeps a second rollback from slipping under a floor that only the release before the
// one in use signed (C3-SEC-R3-3).
func (e UpgradeEnv) belowMinVersion(cur, prev KeptRelease) (bool, error) {
	if errors.Is(manifest.CheckRollbackTarget(cur.Manifest, prev.Manifest.Version), manifest.ErrBelowMinVersion) {
		return true, nil
	}
	v, err := trust.ReadVersions(e.Tree.Trust)
	if err != nil {
		return false, errors.New("versions.json could not be read")
	}
	return prev.Manifest.Version < v.MinVersion, nil
}

// errWayClosedByFloor is doRollback's answer when the leading migrate raised the floor above what prev can read: nothing was switched, and
// the way back is a restore (C3-SEC-R2-1).
var errWayClosedByFloor = errors.New("the migrate of the release being left moved the floor past the release going back")

// liveMinCode reads the floor of schema_compat from the running database.
func (e UpgradeEnv) liveMinCode(ctx context.Context) (int64, error) {
	out, err := e.PSQL(ctx, "SELECT min_code FROM ctrlz.schema_compat;\n")
	if err != nil {
		return 0, errors.New("the floor of the schema could not be read")
	}
	v, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return 0, errors.New("the floor of the schema is not a number")
	}
	return v, nil
}

// RestoreLine is what a closed way back prints for the word min_code: the restore under the previous release, from the second before the
// switch, and the last day that backup is still open (14 days after it). switched is the SwitchedAt of upgrade.json.
func RestoreLine(prev KeptRelease, switched string) (line, last string) {
	t, ok := restoreT(switched)
	if !ok {
		return "sudo ctrlz restore full --release " + prev.Name + " --to <the second before the upgrade>", ""
	}
	return "sudo ctrlz restore full --release " + prev.Name + " --to " + t.Format(opsrec.TimeLayout), t.Add(restoreWindow).Format(opsrec.TimeLayout)
}

// restoreT is the second before the switch, the T of a restore line.
func restoreT(switched string) (time.Time, bool) {
	t, err := time.Parse(opsrec.TimeLayout, switched)
	if err != nil {
		return time.Time{}, false
	}
	return t.Add(-time.Second).UTC(), true
}

// sayClosed tells the operator why the way back is closed and what is left.
func (e UpgradeEnv) sayClosed(word string, prev KeptRelease, switched string) {
	switch word {
	case "no_previous":
		e.say("rollback: no earlier release is kept on this host")
	case "not_kept":
		e.say("rollback: the files of release %s do not match its manifest", prev.Name)
	case "min_code":
		line, last := RestoreLine(prev, switched)
		e.say("rollback: the database has moved past what release %s can read (min_code)", prev.Name)
		e.say("  the way back is a restore: %s", line)
		if last != "" {
			e.say("  the backup of that second stays open until %s", last)
		}
	case "below_min_version":
		e.say("rollback: the release in use forbids going back to %s (min_version); only a newer release helps", prev.Name)
	}
}

// judgeRollback records on the state whether the way back is open after this run, and where it goes or how it is closed. A way that cannot
// be judged is left unrecorded: the record then says nothing, which is better than a word that may be wrong.
func (r *upgradeRun) judgeRollback(ctx context.Context) {
	prev, word, err := r.env.planRollback(ctx, r.target, "", r.st.From)
	if err != nil {
		return
	}
	r.noteWay(prev, word)
}

// noteWay puts a judged way on the state: open with its target, or a closing word, with the T of the restore line for min_code.
func (r *upgradeRun) noteWay(prev KeptRelease, word string) {
	r.st.Rollback = word
	// The release a way back goes to, and for min_code the one the restore line names.
	if word == "open" || word == "min_code" {
		r.st.RollbackTo = prev.Name
	}
	if t, ok := restoreT(r.st.SwitchedAt); ok && word == "min_code" {
		r.st.RestoreUntil = t.Format(opsrec.TimeLayout)
	}
}

// doRollback puts prev in use: when leadMigrate is set the failed release's migrate once (its Up changes nothing and CheckReach runs),
// then prev's images, the link, versions.json (panel only), the stack under prev's files, and the end test.
//
// leadMigrate is false for an automatic rollback of a run whose own migrate did not end: that migrate is the step that failed, it would
// bring the failed release's data services up again (the very thing that may be broken) and leave the panel down on its failure, while
// prev's own migrate decides from the schema alone whether the database is one it can run on (C3-R1-1, C3-SEC-1). A rollback that is
// finished after a kill runs the same steps again; each of them can be repeated.
func doRollback(ctx context.Context, env UpgradeEnv, cur, prev KeptRelease, leadMigrate, verified bool) error {
	// verified says judgeWay hashed prev a moment ago in this run; a rollback finished after a kill has not, and does it here.
	if !verified {
		if err := env.Tree.VerifyKept(prev); err != nil {
			return &stepError{word: "not_kept", err: err}
		}
	}
	if leadMigrate {
		if err := env.Script.Do(ctx, "migrate", cur.Dir); err != nil {
			return &stepError{word: "stack_failed", err: errors.New("the migrate of the release in use failed")}
		}
		// The floor was judged before this migrate, and the migrate applies every migration of the release being left, a contract one
		// included. Read it again before anything is switched: a floor above prev's code closes the way back, and the link must not move
		// to a release whose own migrate would refuse the database (C3-SEC-R2-1).
		min, err := env.liveMinCode(ctx)
		if err != nil {
			return &stepError{word: "stack_failed", err: errors.New("the floor of the schema could not be read after the migrate")}
		}
		if min > prev.Info.Code {
			return errWayClosedByFloor
		}
	}
	if err := loadImageDir(ctx, env.Compose, prev.Dir+"/images", true); err != nil {
		return &stepError{word: "image_refused", err: err}
	}
	if err := env.Tree.Switch(prev.Name); err != nil {
		return &stepError{word: "host_failed", err: err}
	}
	if err := trust.UpdateVersions(env.Tree.Trust, func(v *trust.Versions) { v.Panel = prev.Name }); err != nil {
		return &stepError{word: "host_failed", err: err}
	}
	if err := bringUpStack(ctx, env.Script, prev, false, nil, nil); err != nil {
		return err
	}
	if err := checkServicesOf(ctx, env, prev); err != nil {
		return &stepError{word: "unhealthy", err: err}
	}
	return nil
}

// automaticRollback is step 7 of a failed upgrade. It ends the run with 7 when the previous release is back and healthy, 8 when the way is
// closed, 1 when it is not healthy either.
//
// A way back that is closed ends the run with the panel on the new release and no audit note: the table of 10.9 writes release.upgraded
// when step 6 passed or after an automatic rollback, and neither happened. HostClassVersions is left on the old version too, so
// update_available stays on for the release that did not install (C3-R1-9).
func (r *upgradeRun) automaticRollback(ctx context.Context) int {
	env := r.env
	// The release the run came from, whatever the tree holds besides: the highest kept release below the target may be another one (one
	// that a hand rollback left kept), and the floor and min_code are judged for the release that is put back (C3-R2-3).
	prev, err := env.Tree.Read(r.st.From)
	word := ""
	switch {
	case err != nil:
		prev, word = KeptRelease{Name: r.st.From}, "not_kept"
	case !cameBefore(prev, r.target):
		word = "no_previous"
	case !r.stackStarted():
		// The failure was in step 4 (the link or versions.json) and the stack of step 5 has not been touched: the containers of the release
		// that ran are still serving. Only the link and versions.json go back; a full rollback would stop and recreate every data service
		// of a healthy panel (C3-SEC-R3-2).
		return r.hostStepRollback(ctx, prev)
	default:
		word, err = env.judgeWay(ctx, r.target, prev, !r.st.touchedSchema())
		if err != nil {
			env.say("rollback: %v", err)
			return r.endWithNote(ctx, UpgradeFailed, "the way back could not be judged")
		}
	}
	if word != "open" {
		r.noteWay(prev, word)
		env.sayClosed(word, prev, r.st.SwitchedAt)
		return r.endWithNote(ctx, UpgradeWayBackClosed, "")
	}
	// The marker goes to disk before the first change of the rollback.
	r.st.RollingBack = prev.Name
	_ = env.State.Write(r.st)
	return r.rollBack(ctx, prev, true)
}

// closedAfterMigrate ends a rollback whose leading migrate moved the floor above prev's code: nothing was switched, the way back is a
// restore, and the line says which (exit 8).
func (r *upgradeRun) closedAfterMigrate(ctx context.Context, prev KeptRelease) int {
	r.noteWay(prev, "min_code")
	r.st.RollingBack = ""
	if r.st.Error == "" {
		r.st.Error = "failed"
	}
	r.env.sayClosed("min_code", prev, r.st.SwitchedAt)
	return r.endWithNote(ctx, UpgradeWayBackClosed, "")
}

// rollBack does the rollback a run has marked in upgrade.json and ends the run. verified says the files of prev were hashed in this run.
func (r *upgradeRun) rollBack(ctx context.Context, prev KeptRelease, verified bool) int {
	env := r.env
	env.say("rollback: release %s", prev.Name)
	if err := doRollback(ctx, env, r.target, prev, r.st.Migrated, verified); err != nil {
		if ctx.Err() != nil {
			return r.interrupted("rollback")
		}
		if errors.Is(err, errWayClosedByFloor) {
			return r.closedAfterMigrate(ctx, prev)
		}
		env.say("rollback: %v", err)
		return r.endWithNote(ctx, UpgradeFailed, "release "+prev.Name+" did not come up either: the way back is a restore from the backup made at the start of this run")
	}
	return r.rolledBackOK(ctx, prev)
}

// stackStarted says step 5 began: its first verb stops the apps.
func (r *upgradeRun) stackStarted() bool {
	w := r.st.Steps[opsrec.StepStack]
	return w != "" && w != opsrec.StepPending
}

// hostStepRollback undoes a step 4 that failed after SwitchedAt was set: the link goes back to prev, versions.json is made to name it, and
// the release that never stopped is asked whether it still answers. The images, units and tool of the new release that step 4 already put
// in place stay, as in every rollback (the tool of the newer release runs the older one).
func (r *upgradeRun) hostStepRollback(ctx context.Context, prev KeptRelease) int {
	env := r.env
	env.say("rollback: the stack was not touched; the link and versions.json go back to release %s", prev.Name)
	if err := env.Tree.Switch(prev.Name); err != nil {
		env.say("rollback: %v", err)
		return r.endWithNote(ctx, UpgradeFailed, "the link could not be put back to release "+prev.Name+": check /opt/ctrlz/current")
	}
	// A write that failed in step 4 left versions.json as it was; one that fails again here is not needed when the file already names prev.
	if v, err := trust.ReadVersions(env.Tree.Trust); err != nil || v.Panel != prev.Name {
		if err := trust.UpdateVersions(env.Tree.Trust, func(v *trust.Versions) { v.Panel = prev.Name }); err != nil {
			env.say("rollback: versions.json could not be written: %v", err)
			return r.endWithNote(ctx, UpgradeFailed, "versions.json does not name release "+prev.Name+" and the trust directory cannot be written")
		}
	}
	if err := checkServicesOf(ctx, env, prev); err != nil {
		if ctx.Err() != nil {
			return r.interrupted("rollback")
		}
		env.say("rollback: %v", err)
		return r.endWithNote(ctx, UpgradeFailed, "release "+prev.Name+" is not answering: the way back is a restore from the backup made at the start of this run")
	}
	return r.rolledBackOK(ctx, prev)
}

// endWithNote ends a failed run whose link moved and owes the audit event of the release change (C3-R3-7): the host log is no longer the
// only trace of an upgrade that ended with the panel on the new release or on none that was checked. A note that cannot be written is told
// and stays in upgrade.json for the next run of the command.
func (r *upgradeRun) endWithNote(ctx context.Context, code int, line string) int {
	code = r.end(ctx, "failed", code, line)
	if r.st.SwitchedAt != "" && r.writeNotes(ctx) != UpgradeOK {
		r.env.say("upgrade: an audit note is waiting; run the command again to write it")
	}
	return code
}

// rolledBackOK ends a run whose previous release is in use again and healthy.
func (r *upgradeRun) rolledBackOK(ctx context.Context, prev KeptRelease) int {
	env := r.env
	r.st.RolledBack = true
	r.st.RollingBack = ""
	r.dropFailedTarget(ctx, prev)
	r.st.Ended, r.st.State = true, "failed"
	_ = env.State.Write(r.st)
	r.record(ctx, opsrec.StateFailed)
	env.say("upgrade: release %s is in use again, healthy; the upgrade to %s failed (%s)", prev.Name, r.st.To, r.st.Error)
	if code := r.writeNotes(ctx); code != UpgradeOK {
		env.say("upgrade: an audit note is waiting; run the command again to write it")
	}
	return UpgradeRolledBack
}

// dropFailedTarget takes the release that failed out of releases/ once the previous release is in use again and healthy, with the image tags
// no kept release names. A kept copy would be the newest release by manifest version, a candidate for "previous" of the next upgrade and
// one of the three Prune keeps, and the release that actually ran could be dropped for it (C3-R3-1). The signed file restages it. The
// release in use is never removed (Unstage); a failure here is told and never ends the run.
func (r *upgradeRun) dropFailedTarget(ctx context.Context, prev KeptRelease) {
	env, t := r.env, r.target
	if t.Name == "" || t.Name == prev.Name {
		return
	}
	tags := imageTags(t.Dir)
	env.Tree.Unstage(t)
	kept, err := env.Tree.Kept()
	if err != nil {
		return
	}
	stay := map[string]bool{}
	for _, k := range kept {
		for _, tag := range imageTags(k.Dir) {
			stay[tag] = true
		}
	}
	var drop []string
	for _, tag := range tags {
		if !stay[tag] {
			drop = append(drop, tag)
		}
	}
	if len(drop) > 0 {
		if err := env.Script.Do(ctx, "image-rm", prev.Dir, drop...); err != nil {
			env.say("upgrade: the images of the failed release were not all removed")
		}
	}
}

// resumeRollback finishes the automatic rollback of an upgrade that died in the middle of it.
func (r *upgradeRun) resumeRollback(ctx context.Context, st *UpgradeState) int {
	env := r.env
	prev, err := env.Tree.Read(st.RollingBack)
	if err != nil {
		env.say("upgrade: the release %s the rollback was going to is not readable", st.RollingBack)
		return UpgradeFailed
	}
	target, err := env.Tree.Read(st.To)
	if err != nil {
		env.say("upgrade: the release %s the run moved to is not readable", st.To)
		return UpgradeFailed
	}
	r.st, r.target, r.started = st, target, st.started()
	env.say("upgrade: finishing the rollback to release %s that an earlier run began", prev.Name)
	return r.rollBack(ctx, prev, false)
}

// RollbackConfig is the command line of `ctrlz rollback` (the confirmation is the caller's).
type RollbackConfig struct{}

// Rollback runs `ctrlz rollback`.
func Rollback(ctx context.Context, _ RollbackConfig, env UpgradeEnv) int {
	r := &upgradeRun{env: env}
	prevState, err := env.State.Read()
	if err != nil {
		env.say("rollback: %v", err)
		return UpgradeFailed
	}
	cur, err := r.readCurrent()
	if err != nil {
		env.say("rollback: %v", err)
		return UpgradeFailed
	}
	r.current, r.target = cur, cur
	// A rollback that ended well and has only its note left writes it and stops.
	if prevState != nil && prevState.Ended && prevState.Kind == string(opsrec.KindRollback) && prevState.State == "ok" && pendingNotes(prevState) {
		r.st = prevState
		return r.writeNotes(ctx)
	}
	if prevState != nil && !prevState.Ended && prevState.RollingBack != "" {
		return r.resumeAny(ctx, prevState)
	}
	open := prevState != nil && !prevState.Ended && prevState.Kind == string(opsrec.KindUpgrade)
	if open && cur.Name != prevState.To {
		// The upgrade has not moved the panel: the panel is on the release it was, and going back would take it below that one, past the
		// release the nodes were being raised for. The way on is the same upgrade command (C3-SEC-3).
		env.say("rollback: refused (upgrade_open_not_switched): the upgrade of release %s to %s has not moved the panel; run that `ctrlz upgrade` command again to go on, or `ctrlz upgrade --abandon` to close the run", prevState.From, prevState.To)
		return UpgradeRefused
	}
	// An open upgrade that has not migrated has not touched the schema: the release it came from can be judged without a readable floor,
	// and the failed release's migrate is not the first thing the rollback runs (C3-R2-5, C3-SEC-R2-1).
	unmigrated := ""
	if open && !prevState.touchedSchema() {
		unmigrated = prevState.From
	}
	switched, ranFrom := "", ""
	if prevState != nil && prevState.To == cur.Name {
		switched = prevState.SwitchedAt
		// The release in use came from an upgrade, open or ended well: that run's own From is the previous release (C3-R3-1). A rollback
		// run that put cur in use has no From to go back to.
		if prevState.Kind == string(opsrec.KindUpgrade) && (!prevState.Ended || prevState.State == "ok") {
			ranFrom = prevState.From
		}
	}
	prev, word, err := env.planRollback(ctx, cur, unmigrated, ranFrom)
	if err != nil {
		env.say("rollback: %v", err)
		return UpgradeFailed
	}
	if word != "open" {
		env.sayClosed(word, prev, switched)
		return UpgradeWayBackClosed
	}
	if open && prev.Name != prevState.From {
		env.say("rollback: refused (not_from): the open upgrade came from release %s, and the release before %s that is kept is %s", prevState.From, cur.Name, prev.Name)
		return UpgradeRefused
	}
	r.st = &UpgradeState{
		Run: newRunID(), Kind: string(opsrec.KindRollback), From: cur.Name, To: prev.Name, Manifest: prev.Manifest.Version, ManifestFrom: cur.Manifest.Version,
		Code: prev.Info.Code, StartedAt: env.Now().UTC().Format(opsrec.TimeLayout), RollingBack: prev.Name,
		// The T of a restore line, should the leading migrate close the way back after all; and whether that migrate runs at all, which a
		// rerun after a kill must decide the same way.
		SwitchedAt: switched, NoLeadMigrate: unmigrated != "",
	}
	if open {
		// The open upgrade is over now: it moved the panel to the release being left, and its row says it failed instead of running for ever.
		old := &upgradeRun{env: env, st: prevState, started: prevState.started(), target: cur, current: cur}
		prevState.Ended, prevState.State = true, "failed"
		old.record(ctx, opsrec.StateFailed)
		// The upgrade moved the panel to the release being left, and nothing else will write its audit event now (C3-R3-7).
		old.writeNotes(ctx)
	}
	r.started = r.st.started()
	_ = env.State.Write(r.st)
	r.record(ctx, opsrec.StateRunning)
	env.say("rollback: release %s to %s", cur.Name, prev.Name)
	return r.finishRollbackCommand(ctx, cur, prev, true)
}

// resumeAny finishes the rollback that the open state names, whether it began as a command or as the automatic rollback of an upgrade.
func (r *upgradeRun) resumeAny(ctx context.Context, st *UpgradeState) int {
	env := r.env
	if st.Kind == string(opsrec.KindUpgrade) {
		return r.resumeRollback(ctx, st)
	}
	prev, err := env.Tree.Read(st.RollingBack)
	if err != nil {
		env.say("rollback: the release %s the rollback was going to is not readable", st.RollingBack)
		return UpgradeFailed
	}
	leaving, err := env.Tree.Read(st.From)
	if err != nil {
		env.say("rollback: the release %s the rollback was leaving is not readable", st.From)
		return UpgradeFailed
	}
	r.st, r.started = st, st.started()
	env.say("rollback: finishing the rollback to release %s that an earlier run began", prev.Name)
	return r.finishRollbackCommand(ctx, leaving, prev, false)
}

// finishRollbackCommand runs doRollback of a rollback command (r.st is its state) and ends it. The lead migrate is the one the command
// began with: an open upgrade that had not migrated never gets the failed release's migrate from a rollback (C3-SEC-R2-1).
func (r *upgradeRun) finishRollbackCommand(ctx context.Context, leaving, prev KeptRelease, verified bool) int {
	env := r.env
	if err := doRollback(ctx, env, leaving, prev, !r.st.NoLeadMigrate, verified); err != nil {
		if ctx.Err() != nil {
			return r.interrupted("rollback")
		}
		if errors.Is(err, errWayClosedByFloor) {
			return r.closedAfterMigrate(ctx, prev)
		}
		var se *stepError
		r.st.Error = "failed"
		if errors.As(err, &se) {
			r.st.Error = se.word
		}
		env.say("rollback: %v", err)
		return r.end(ctx, "failed", UpgradeFailed, fmt.Sprintf("release %s did not come up: nothing is undone; the way back is a restore from a backup", prev.Name))
	}
	r.st.RollingBack = ""
	r.st.Ended, r.st.State = true, "ok"
	_ = env.State.Write(r.st)
	r.record(ctx, opsrec.StateOK)
	env.say("rollback: release %s is in use", prev.Name)
	return r.writeNotes(ctx)
}

// pendingNotes says a run has audit events it has not written.
func pendingNotes(st *UpgradeState) bool {
	for _, e := range expectedNotes(st) {
		if !st.NoteWritten(e.name) {
			return true
		}
	}
	return false
}
