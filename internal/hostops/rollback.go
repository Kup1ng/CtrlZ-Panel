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
// opsrec.RollbackClosed; the five tests run in the order of the words below: no_previous, not_kept, below_min_version, min_code, below_nodes.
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
	if err != nil || word != "open" {
		return prev, word, err
	}
	// The fifth test is made here and not in judgeWay: the automatic rollback of a failed upgrade goes to the release the run came from
	// through judgeWay, and it must never be refused for a node bundle that the failed run itself raised (W22 C3, F2).
	below, err := e.belowNodes(ctx, cur, prev)
	if err != nil {
		return KeptRelease{}, "", err
	}
	if below {
		word = "below_nodes"
	}
	return prev, word, nil
}

// belowNodes says the rollback would take the panel more than one release under the nodes. The pair window of 10.1 is one release in each
// direction: a node of N works with a panel of N and N-1, and nothing is promised for N-2 (SEC-R3-3, 14(j)). versions.json holds the highest
// node bundle version this host asked any node to take (stepNodes raises it before the first raise, so a --nodes-only run and a run that
// stopped at a node count too; raiseVersions, never lowered, and a first raise that no node accepted is taken back), and release.json
// carries each release's own node_version, so the test is numbers against numbers.
//
// The way is closed when the nodes are above the release in use (it is already a step down: after the first rollback from N to N-1 they
// sit at N's bundle). Whatever prev carries: panel releases often share a node bundle, and a chain of rollbacks over releases that share
// one would walk the panel several releases under nodes of N (C3-SEC-W22R2-1). Two exceptions: a prev with a higher bundle than the release in use, which narrows the gap, and a hotfix of the line: the same node bundle
// and a name that differs only in the last number (26.12.1 back to 26.12.0), which is a step inside the line and not a step down it.
//
// The mark says a node was asked to take a version, not that one did (C3-W22R2-1). When the admin container answers, the nodes' own running
// and target versions decide: if none is above the bundle of the release in use, the mark overstates and the way is open. A node's target
// counts unless its report at that target is a failure, since a node that failed does not look again until the target is cleared. When the
// admin cannot be read (the panel is down, which is when a rollback is wanted) the mark alone decides, the safe side. The restore of 9.6
// is not judged here: it replaces the database with a backup and states its own release (C3-SEC-W22-2).
func (e UpgradeEnv) belowNodes(ctx context.Context, cur, prev KeptRelease) (bool, error) {
	v, err := trust.ReadVersions(e.Tree.Trust)
	if err != nil {
		return false, errors.New("versions.json could not be read")
	}
	if v.Node <= cur.Info.NodeVersion || prev.Info.NodeVersion > cur.Info.NodeVersion || sameLineHotfix(cur, prev) {
		return false, nil
	}
	if top, ok := e.highestNodeVersion(ctx); ok && top <= cur.Info.NodeVersion {
		return false, nil
	}
	return true, nil
}

// nodesReadWait is how long a rollback waits for the admin container's list of nodes before it judges from versions.json alone.
const nodesReadWait = 30 * time.Second

// highestNodeVersion is the highest node bundle version any node of the panel runs or is asked to run, and false when the admin container
// does not answer in time. A revoked node is no longer one the panel serves.
func (e UpgradeEnv) highestNodeVersion(ctx context.Context) (uint64, bool) {
	if e.Admin == nil {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(ctx, nodesReadWait)
	defer cancel()
	all, err := e.Admin.Nodes(ctx)
	if err != nil {
		return 0, false
	}
	var top uint64
	for _, n := range all {
		if n.Status == "revoked" {
			continue
		}
		if n.RunningVersion != nil && *n.RunningVersion > top {
			top = *n.RunningVersion
		}
		if n.TargetVersion != nil && *n.TargetVersion > 0 && uint64(*n.TargetVersion) > top && !failed(n, uint64(*n.TargetVersion)) {
			top = uint64(*n.TargetVersion)
		}
	}
	return top, true
}

// sameLineHotfix says prev is a hotfix of cur's own line: the same node bundle, and release names that differ only in the last number.
func sameLineHotfix(cur, prev KeptRelease) bool {
	if cur.Info.NodeVersion != prev.Info.NodeVersion {
		return false
	}
	a, b := strings.Split(cur.Name, "."), strings.Split(prev.Name, ".")
	if len(a) != len(b) || len(a) < 2 || cur.Name == prev.Name {
		return false
	}
	for i := 0; i < len(a)-1; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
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

// judgeWay runs the tests of a way back from cur to prev (not_kept, below_min_version, min_code), in order, and returns "open" or a closing word. It is the one place the files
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
	// The signed floor is judged before the database's: a restore under prev is what a closed min_code prints, and SwitchReleaseForRestore
	// refuses exactly the releases that are below a min_version, so a restore line for such a release would send the operator to a
	// refusal in the middle of an outage (C3-SEC-W22-3).
	below, err := e.belowMinVersion(cur, prev)
	if err != nil {
		return "", err
	}
	if below {
		return "below_min_version", nil
	}
	min, err := e.liveMinCode(ctx)
	if err != nil {
		if !floorFallback {
			return "", floorError{err}
		}
		min = prev.Info.Code
	}
	if min > prev.Info.Code {
		return "min_code", nil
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

// errWayClosedByFloor is doRollback's answer when the floor moved above what prev can read after the way was judged, by the leading
// migrate or by a boot that started the release being left: nothing was switched, and the way back is a restore (C3-SEC-R2-1).
var errWayClosedByFloor = errors.New("the floor of the schema moved past the release going back")

// errFloorUnread is the answer when the floor can not be read and the schema may have been touched, from doRollback just before the link
// would move and from judgeWay: nothing was switched, and the run stays open to read it again.
var errFloorUnread = errors.New("the floor of the schema could not be read before the link moves")

// floorError is judgeWay's failure to read the floor. It is errFloorUnread to errors.Is, and keeps the text of what failed for the
// command that prints it.
type floorError struct{ error }

func (floorError) Is(target error) bool { return target == errFloorUnread }

// floorUnread leaves a way back open that nothing was switched of. The unit takes it up again, within the count of its tries, after
// which it stops with the panel up on the release the link names; without a unit a person types the command again. Ending the run here
// would give the way back up for a database that may only be starting.
func (r *upgradeRun) floorUnread() int {
	_ = r.env.State.Write(r.st)
	again := "run `sudo ctrlz rollback` when the database answers"
	if r.job {
		again = "it is tried again"
	}
	r.env.say("rollback: the floor of the schema could not be read, so the link is not moved and the run stays open; %s", again)
	return UpgradeFailed
}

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
		return "sudo ctrlz restore full --release " + prev.Name + " --to <the second before the upgrade> --last-worked TIME --identity FILE", ""
	}
	return "sudo ctrlz restore full --release " + prev.Name + " --to " + t.Format(opsrec.TimeLayout) + " --last-worked TIME --identity FILE", t.Add(restoreWindow).Format(opsrec.TimeLayout)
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
	case "below_nodes":
		e.say("rollback: the nodes already run a node bundle newer than the one the release in use carries; going back to %s would put the panel more than one release below them (the pair window), so only a newer release helps", prev.Name)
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
//
// A release that st names as unverified is left and nothing of its directory is run: no leading migrate and no ClickHouse retry.
//
// st is the run this rollback belongs to. When it says the ClickHouse part of the migrate of the release being left may have begun and did
// not end, that part may have stopped between the DROP and the CREATE of a view (p5-analytics 3.5), and no older release makes that view again, so its hub would
// insert with a rollup missing. `migrate-analytics` of the failed release is run once more, alone: after prev's `migrate`, which has left
// ClickHouse up, and before prev's apps start, so that nothing inserts beside it. A retry that ran well is written on st, so that a later
// restore does not tell of views that are there (J46-host2-1).
func doRollback(ctx context.Context, env UpgradeEnv, cur, prev KeptRelease, st *UpgradeState, leadMigrate, verified bool) error {
	// verified says judgeWay hashed prev a moment ago in this run; a rollback finished after a kill has not, and does it here.
	if !verified {
		if err := env.Tree.VerifyKept(prev); err != nil {
			return &stepError{word: "not_kept", err: err}
		}
	}
	// A typed rollback that is run by the unit, or taken up again, runs the leading migrate and the ClickHouse retry from the release
	// being left, whose files no command has looked at. One that no longer matches its manifest is left as in an upgrade's way back,
	// which load has judged (10.11.4): else its damaged compose file would fail the leading migrate, and the same again each time the
	// command is typed.
	if !verified && st.Kind == string(opsrec.KindRollback) && st.Unverified != cur.Name && st.runsLeftFiles() && env.Tree.VerifyKept(cur) != nil {
		env.say("rollback: the files of release %s do not match its manifest: nothing more is run from it", cur.Name)
		st.Unverified = cur.Name
		_ = env.State.Write(st)
	}
	trusted := st.Unverified != cur.Name
	lead := leadMigrate && trusted
	if lead {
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
	// Without a leading migrate the floor was last read when the way was judged, and since then a boot may have started the release being
	// left, or a migration that was still moving may have committed. It is read once more while the link still names that release: a
	// floor above prev's code closes the way. One that can not be read is taken as judgeWay takes it (C3-SEC-R3-1): once the schema may
	// have been touched, the link does not move over a floor nobody has seen.
	if !lead {
		if link, _ := env.Tree.Current(); link == cur.Name {
			min, err := env.liveMinCode(ctx)
			switch {
			case ctx.Err() != nil:
				return ctx.Err()
			case err != nil && (leadMigrate || st.touchedSchema()):
				return errFloorUnread
			case err == nil && min > prev.Info.Code:
				return errWayClosedByFloor
			}
		}
	}
	if err := env.Tree.Switch(prev.Name); err != nil {
		return &stepError{word: "host_failed", err: err}
	}
	if err := trust.UpdateVersions(env.Tree.Trust, func(v *trust.Versions) { v.Panel = prev.Name }); err != nil {
		return &stepError{word: "host_failed", err: err}
	}
	cut := st.migrateCut() && trusted
	if st.migrateCut() && !trusted {
		env.say("rollback: the ClickHouse migration of release %s is not run again, since its files do not match its manifest: statistics views may be missing until an upgrade to a newer release ends", cur.Name)
	}
	if err := bringUpStack(ctx, env.Script, prev, false, func(verb string) error {
		// The mark of a stack that may be down (10.11.4). A write that fails does not hold back a way back.
		if verb == "stop-apps" && !st.StackDown {
			st.StackDown = true
			_ = env.State.Write(st)
		}
		return nil
	}, func(verb string, err error) {
		switch {
		case verb == "apps" && err == nil:
			st.StackDown = false
		case verb == "migrate" && err == nil && cut && env.finishAnalytics(ctx, cur):
			st.AnalyticsFinished = true
			_ = env.State.Write(st)
		}
	}); err != nil {
		return err
	}
	if err := checkServicesOf(ctx, env, prev); err != nil {
		return &stepError{word: "unhealthy", err: err}
	}
	return nil
}

// analyticsWait bounds the retry of finishAnalytics: the verb itself waits ten minutes for a server, and the panel is down meanwhile.
// The end of the bound is a TERM to host-upgrade.sh, which removes the migration's container before it returns (hostexec.termVerb), so
// nothing still changes the views when the apps of the older release start.
const analyticsWait = 3 * time.Minute

// finishAnalytics runs the ClickHouse migrations of cur once, best effort: the panel going back is worth more than its statistics, so a
// failure is told, with what it costs, and the rollback goes on. A cancel of the rollback itself is not told: the run is finished later.
// The answer says the migrations ran to their end.
func (e UpgradeEnv) finishAnalytics(ctx context.Context, cur KeptRelease) bool {
	bounded, cancel := context.WithTimeout(ctx, analyticsWait)
	defer cancel()
	err := e.Script.Do(bounded, "migrate-analytics", cur.Dir)
	if err != nil && ctx.Err() == nil {
		e.say("rollback: the ClickHouse migration of release %s did not finish: statistics views may be missing, and the queries answered until then are left out of those statistics", cur.Name)
		e.say("  run an upgrade to %s or a newer release to its end", cur.Name)
	}
	return err == nil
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
			if ctx.Err() != nil {
				return r.interrupted("rollback")
			}
			// A database that does not answer may be starting, or the failed release's own services hold it down for a moment. Ending the
			// run for it would give up the way back for good, so it stays open (T407-upgrade-C1).
			if errors.Is(err, errFloorUnread) {
				return r.floorUnread()
			}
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

// closedAfterMigrate ends a rollback that found, before the switch, that the floor had moved above prev's code since the way was judged:
// nothing was switched, the way back is a restore, and the line says which (exit 8).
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
	r.st.StepAt = env.Now().UTC().Format(opsrec.TimeLayout)
	if err := doRollback(ctx, env, r.target, prev, r.st, r.st.Migrated, verified); err != nil {
		if ctx.Err() != nil {
			return r.interrupted("rollback")
		}
		if errors.Is(err, errWayClosedByFloor) {
			return r.closedAfterMigrate(ctx, prev)
		}
		if errors.Is(err, errFloorUnread) {
			return r.floorUnread()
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
// in place stay, as in every rollback (the tool of the newer release runs the older one). The link does not go back below the floor this
// host recorded (10.12.5): an earlier try of the step may have written versions.json and been cut before the run said so.
func (r *upgradeRun) hostStepRollback(ctx context.Context, prev KeptRelease) int {
	env := r.env
	// A link that names prev already (its rename was lost with the power) is not being put back: prev is what runs and what starts.
	if link, _ := env.Tree.Current(); link != prev.Name && r.belowRecordedFloor(prev) {
		return r.closedAtHostStep(ctx, prev)
	}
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

// belowRecordedFloor says prev is under the highest min_version this host has put in use (versions.json). A file that can not be read is
// judged by the floor of the release the run moves to, which is the highest this run can have written.
func (r *upgradeRun) belowRecordedFloor(prev KeptRelease) bool {
	var floor uint64
	if v, err := trust.ReadVersions(r.env.Tree.Trust); err == nil {
		floor = v.MinVersion
	} else if r.target.Manifest != nil {
		floor = r.target.Manifest.MinVersion
	}
	return prev.Manifest.Version < floor
}

// closedAtHostStep ends a run that failed in step 4 with that floor above prev: nothing is switched. It differs from the other closed ways
// back in what runs now, which the operator has to know before anything restarts: the services of prev, under a link that names the new
// release. After a restart of the server that is no longer so, and a power loss is a likely way here, so the line does not claim it.
func (r *upgradeRun) closedAtHostStep(ctx context.Context, prev KeptRelease) int {
	env := r.env
	r.noteWay(prev, "below_min_version")
	env.sayClosed("below_min_version", prev, r.st.SwitchedAt)
	if r.st.Unverified == r.target.Name || env.Tree.VerifyKept(r.target) != nil {
		env.say("rollback: the link is not moved. Unless the server has restarted since the switch, the services of release %s still run. The files of release %s do not match its manifest: repair them before ctrlz-panel.service or the server is restarted, which would start them", prev.Name, r.target.Name)
	} else {
		env.say("rollback: the link is not moved. Unless the server has restarted since the switch, the services of release %s still run; a restart of ctrlz-panel.service or of the server starts release %s", prev.Name, r.target.Name)
	}
	env.say("rollback: if the server has restarted since the switch, release %s is what runs: check it with `sudo ctrlz doctor`", r.target.Name)
	return r.endWithNote(ctx, UpgradeWayBackClosed, "")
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
	r.st.Ended, r.st.State, r.st.Exit = true, "failed", UpgradeRolledBack
	// The end is on disk before the failed release goes: a kill after its directory was removed and before this write would leave
	// RollingBack in upgrade.json, naming a run that no command can finish because the release it moved to is gone (C3-R4-2). The
	// directory goes before the record, so the row does not list it as staged, and the slow image-rm verb goes after both. A failed
	// release that stays kept after a kill is harmless: the previous release is read from the run and not from the tree.
	_ = env.State.Write(r.st)
	drop := r.unstageFailedTarget(prev)
	r.recordEnd(ctx, opsrec.StateFailed)
	r.removeFailedImages(ctx, prev, drop)
	env.say("upgrade: release %s is in use again, healthy; the upgrade to %s failed (%s)", prev.Name, r.st.To, r.st.Error)
	if code := r.writeNotes(ctx); code != UpgradeOK {
		env.say("upgrade: an audit note is waiting; run the command again to write it")
	}
	return UpgradeRolledBack
}

// unstageFailedTarget takes the release that failed out of releases/ once the previous release is in use again and healthy, and returns the
// image tags that no kept release names. A kept copy would be the newest release by manifest version, a candidate for "previous" of the
// next upgrade and one of the three Prune keeps, and the release that actually ran could be dropped for it (C3-R3-1). The signed file
// restages it. The release in use is never removed (Unstage).
func (r *upgradeRun) unstageFailedTarget(prev KeptRelease) []string {
	env, t := r.env, r.target
	if t.Name == "" || t.Name == prev.Name {
		return nil
	}
	tags := imageTags(t.Dir)
	env.Tree.Unstage(t)
	kept, err := env.Tree.Kept()
	if err != nil {
		return nil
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
	return drop
}

// removeFailedImages removes the image tags unstageFailedTarget named; a failure is told and never ends the run.
func (r *upgradeRun) removeFailedImages(ctx context.Context, prev KeptRelease, drop []string) {
	if len(drop) == 0 {
		return
	}
	if err := r.env.Script.Do(ctx, "image-rm", prev.Dir, drop...); err != nil {
		r.env.say("upgrade: the images of the failed release were not all removed")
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
	// The unit has read it already, and stands in for one that no longer reads.
	target := r.target
	if target.Name != st.To {
		if target, err = env.Tree.Read(st.To); err != nil {
			env.say("upgrade: the release %s the run moved to is not readable", st.To)
			return UpgradeFailed
		}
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
	// An earlier run that ended and whose row never left says "running" for ever on the page (C3-W22R2-3).
	flushEnd(ctx, env, prevState)
	// A power cut may have come before this command: what the boot may have done to an open run is marked before anything is judged
	// from its state.
	env.noteBoot(prevState, cur.Name)
	// A rollback that ended well and has only its note left writes it and stops. It says so: the exit code is 0 and no release moved, which
	// an operator who repeats the command to go one release further back would otherwise read as success (C3-W22R2-4).
	if prevState != nil && prevState.Ended && prevState.Kind == string(opsrec.KindRollback) && prevState.State == "ok" && pendingNotes(prevState) {
		r.st = prevState
		code := r.writeNotes(ctx)
		if code == UpgradeOK {
			env.say("rollback: the audit note of the earlier rollback is written, and nothing else was done; run the command again to go back further")
		}
		return code
	}
	if prevState != nil && !prevState.Ended && prevState.RollingBack != "" {
		r.st = prevState
		if r.toUnit(ctx) {
			return UpgradeHandedOver
		}
		return r.resumeAny(ctx, prevState)
	}
	// An ended run of another kind may still owe its audit event, and the new state is about to replace its file. A rollback is wanted
	// when the panel is sick, which is also when the note cannot be written, so it is not refused for that: the loss is told.
	// What an earlier rollback closed is not lost with its state: the new one takes it over and sends it (10.11.2).
	var owed *UpgradeState
	if !flushNotes(ctx, env, prevState) {
		if owed = prevState.Closed; owed == nil {
			env.say("rollback: the audit note of the earlier run (release %s to %s) could not be written and is lost with this run; the host log is its only trace", prevState.From, prevState.To)
		} else {
			env.say("rollback: the audit note of the upgrade of release %s to %s, which an earlier rollback closed, could not be written; it goes with this run", owed.From, owed.To)
		}
	}
	open := prevState != nil && !prevState.Ended && prevState.Kind == string(opsrec.KindUpgrade)
	if open && cur.Name != prevState.To {
		// The upgrade has not moved the panel: the panel is on the release it was, and going back would take it below that one, past the
		// release the nodes were being raised for. The way on is the same upgrade command (C3-SEC-3).
		env.say("rollback: refused (upgrade_open_not_switched): the upgrade of release %s to %s has not moved the panel; run that `ctrlz upgrade` command again to go on, or `ctrlz upgrade --abandon` to close the run", prevState.From, prevState.To)
		return UpgradeRefused
	}
	// The upgrade run that put cur in use, whatever its end: open, ended well, failed with the way back closed, or abandoned. What that run
	// did to the database is in its own state, and a rollback judges from it. One that has not started its repair or its migrate has not
	// touched the schema: the release it came from can be judged without a readable floor. One that has not finished its migrate leaves the
	// failed release's migrate out of the rollback, as the automatic rollback does, because that migrate may be the step that failed or
	// hung (C3-R2-5, C3-SEC-R2-1, C3-R4-3, C3-SEC-W22-1). A nodes-only run never moves the link and has nothing to say here.
	ranUp := prevState != nil && prevState.Kind == string(opsrec.KindUpgrade) && prevState.To == cur.Name && !prevState.NodesOnly
	unmigrated, noLeadMigrate := "", false
	if ranUp {
		noLeadMigrate = !prevState.Migrated
		// The floor fallback is for a run that is still open. An ended or abandoned run that never started its migrate says nothing about
		// what started the stack of its release afterwards: `compose up` of that release runs its migrate (api depends on it), and a reboot,
		// the restore of 9.6 or a hand start does that without touching upgrade.json. For such a run an unreadable floor is exit 1 with the
		// link unchanged (C3-SEC-W22R2-3).
		if !prevState.touchedSchema() && !prevState.Ended {
			unmigrated = prevState.From
		}
	}
	// The time the release in use went in use, which is the T of a restore line: from the run that put it in use, or from the rollback that
	// left it where it was after its leading migrate closed the way (C3-W22R3-5).
	switched, ranFrom := prevState.putInUseAt(cur.Name), ""
	if prevState != nil && prevState.To == cur.Name {
		// The release in use came from an upgrade: that run's own From is the previous release (C3-R3-1), whether the run is open, ended
		// well, or ended with the link on the new release. A rollback run that put cur in use has no From to go back to.
		if ranUp {
			ranFrom = prevState.From
		}
	}
	// A rollback that did not come to its end and left the link where it was. Its state replaced the upgrade's, so what it took over from
	// that upgrade, and where it was going, are read from it. Typed again it goes there: chosen afresh it would take the highest release kept
	// below this one, which can be the one the operator had left.
	failedBack := prevState != nil && prevState.Kind == string(opsrec.KindRollback) && prevState.State != "ok" && prevState.From == cur.Name
	if failedBack {
		ranFrom = prevState.To
	}
	prev, word, err := env.planRollback(ctx, cur, unmigrated, ranFrom)
	if err != nil {
		env.say("rollback: %v", err)
		return UpgradeFailed
	}
	// planRollback takes another release when that one is gone. Before the word below, whose restore line would name the other one.
	// A person who abandoned the failed one has given up its target, and gets the release before this one.
	if failedBack && prevState.Error != "abandoned" && word != "no_previous" && prev.Name != prevState.To {
		env.say("rollback: refused (not_from): the rollback that failed was going to release %s, which can not be gone back to any more, and the release before %s that is kept is %s", prevState.To, cur.Name, prev.Name)
		return UpgradeRefused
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
		SwitchedAt: switched, NoLeadMigrate: noLeadMigrate,
		// Carried from the upgrade for the same reason: that its migrate did not end, so the schema may be half changed, and whether its
		// ClickHouse half may have begun, which this rollback, or the rerun that ends it, finishes.
		MigrateStarted:   ranUp && prevState.MigrateStarted && !prevState.Migrated && !prevState.AnalyticsFinished,
		AnalyticsStarted: ranUp && prevState.migrateCut(),
		// When the release this rollback goes back to had gone in use: the upgrade that put cur in use came from it and recorded the time. A
		// second rollback from there counts its restore line from that time, not from the switch of the release just left.
		ToSince: prevState.sinceOfPrevious(cur.Name, prev.Name),
		BootID:  env.bootID(),
		// The run being undone may have stopped the apps: a rollback that ends before it starts them must know (10.11.4).
		StackDown: prevState != nil && prevState.StackDown,
		Closed:    owed,
	}
	// What the failed rollback had taken over from the upgrade it was undoing is taken over again: read only from an upgrade's state these
	// marks were gone, and this run led with the very migrate the upgrade never completed (C51-1-2).
	if failedBack {
		r.st.ToSince = prevState.ToSince
		r.st.NoLeadMigrate = prevState.NoLeadMigrate
		r.st.MigrateStarted = prevState.MigrateStarted
		r.st.AnalyticsStarted = prevState.migrateCut()
	}
	// An earlier try found the files of the release being left wrong: this rollback runs nothing of them either.
	if prevState != nil && prevState.Unverified == cur.Name {
		r.st.Unverified = cur.Name
	}
	if open {
		// The open upgrade is over with the write of the new state and not before it: it moved the panel to the release being left, so its
		// row says it failed instead of running for ever, and nothing else will write its audit event (C3-R3-7). Both travel in the new
		// state and are sent by whoever runs the rollback. Ended on disk any earlier, a command that died here would leave no run for the
		// unit to take up, and the panel half upgraded until a person came.
		closed := *prevState
		closed.Ended, closed.State = true, "failed"
		r.st.Closed = &closed
	}
	r.started = r.st.started()
	env.say("rollback: release %s to %s", cur.Name, prev.Name)
	if r.openRollback(ctx) {
		return UpgradeHandedOver
	}
	r.record(ctx, opsrec.StateRunning)
	return r.finishRollbackCommand(ctx, cur, prev, true)
}

// openRollback writes the state of a new rollback run and says true when a unit has it, started first as for an upgrade. A rollback is the
// command of a sick host, and a full disk or a sick systemd must not close the way back: it is never refused for the want of a unit, and
// goes on in the terminal with a warning.
func (r *upgradeRun) openRollback(ctx context.Context) bool {
	env := r.env
	if env.Unit == nil {
		_ = env.State.Write(r.st)
		return false
	}
	uctx := context.WithoutCancel(ctx)
	err := env.Unit.Start(uctx, true)
	if err == nil {
		r.st.StartedByUnit, r.st.BootID = true, env.bootID()
		if err = env.State.Write(r.st); err == nil {
			return true
		}
	}
	_ = env.Unit.Stop(uctx)
	r.inTerminal(err)
	return false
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
	// The row of an upgrade this rollback closed says it failed from the start of the rollback, not only from its end. With the panel
	// down the send fails, and the end of the run makes it again.
	r.sendClosed(ctx)
	r.st.StepAt = env.Now().UTC().Format(opsrec.TimeLayout)
	if err := doRollback(ctx, env, leaving, prev, r.st, !r.st.NoLeadMigrate, verified); err != nil {
		if ctx.Err() != nil {
			return r.interrupted("rollback")
		}
		if errors.Is(err, errWayClosedByFloor) {
			return r.closedAfterMigrate(ctx, prev)
		}
		if errors.Is(err, errFloorUnread) {
			return r.floorUnread()
		}
		var se *stepError
		r.st.Error = "failed"
		if errors.As(err, &se) {
			r.st.Error = se.word
		}
		env.say("rollback: %v", err)
		code := r.end(ctx, "failed", UpgradeFailed, fmt.Sprintf("release %s did not come up: nothing is undone; the way back is a restore from a backup", prev.Name))
		// What the closed upgrade still owes goes at the end too (10.11.2): the send at the start fails while the panel is down, and a
		// run in a terminal has nobody else to send it.
		r.sendClosed(ctx)
		return code
	}
	r.st.RollingBack = ""
	r.st.Ended, r.st.State = true, "ok"
	_ = env.State.Write(r.st)
	r.recordEnd(ctx, opsrec.StateOK)
	env.say("rollback: release %s is in use", prev.Name)
	return r.writeNotes(ctx)
}

// flushNotes writes the audit events that an ended run still owes, before a new run replaces its upgrade.json (C3-R4-4): the tool told the
// operator to run the command again to write them, and another file or another command would otherwise throw them away. It returns false
// when one could not be written.
func flushNotes(ctx context.Context, env UpgradeEnv, prev *UpgradeState) bool {
	if prev == nil || !prev.Ended || !pendingNotes(prev) {
		return true
	}
	old := &upgradeRun{env: env, st: prev, started: prev.started()}
	return old.writeNotes(ctx) == UpgradeOK
}

// sendClosed sends the row and the audit notes of the upgrade that a typed rollback closed, and takes it out of the state once both are
// gone. What can not be sent stays there for a later try or the next command. It says whether nothing of it is owed.
func (r *upgradeRun) sendClosed(ctx context.Context) bool {
	c := r.st.Closed
	if c == nil {
		return true
	}
	old := &upgradeRun{env: r.env, st: c, started: c.started(), holder: r.st}
	if !c.EndSent && r.env.Rec != nil {
		old.recordEnd(ctx, opsrec.StateFailed)
	}
	if old.writeNotes(ctx) != UpgradeOK || r.env.Rec != nil && !c.EndSent {
		return false
	}
	r.st.Closed = nil
	r.save()
	return true
}

// pendingNotes says a run has audit events it has not written, its own or those of an upgrade it closed.
func pendingNotes(st *UpgradeState) bool {
	if st.Closed != nil {
		return true
	}
	for _, e := range expectedNotes(st) {
		if !st.NoteWritten(e.name) {
			return true
		}
	}
	return false
}
