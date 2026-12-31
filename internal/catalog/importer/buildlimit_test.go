package importer

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// failedVersions are the versions that ended `failed`, and staged those still open.
func failedVersions(d *fakeDB) (failed []int64, staged int) {
	for v, row := range d.versions {
		switch row.State {
		case stateFailed:
			failed = append(failed, v)
		case stateStaged:
			staged++
		}
	}
	return failed, staged
}

// The worker sets no limit, so the one it gets is the 15 minutes of T-158.
//
// Mutations that fail it: New that leaves a zero limit, which ends every build at once; another default.
func TestAnUnsetBuildLimitIsFifteenMinutes(t *testing.T) {
	r := newRig(t, baseMap())
	if r.cat.cfg.BuildLimit != 15*time.Minute {
		t.Fatalf("the limit of a worker is %s", r.cat.cfg.BuildLimit)
	}
}

// A build whose limit ends while it runs is a failed version with `build_timeout`: nothing is released, the alert is raised, no staged row is
// left and the same inputs are not built again.
//
// Mutations that fail it: a build that runs under the constant and not under the setting (it releases); the staged row dropped as for a clean
// stop (no failed version, and every beat builds it again); the report that says `build_error`; failStaged that raises no alert.
func TestABuildThatRunsOutOfTimeIsAFailedVersion(t *testing.T) {
	r := newRig(t, baseMap())
	r.cat.cfg.BuildLimit = time.Nanosecond
	r.step()

	if cur := currentOf(r.db); cur != 0 {
		t.Fatalf("version %d was released by a build over its limit", cur)
	}
	failed, staged := failedVersions(r.db)
	if len(failed) != 1 || staged != 0 {
		t.Fatalf("%d failed and %d staged versions, want 1 and 0: %+v", len(failed), staged, r.db.versions)
	}
	// The context ended the build, so there is no finished report: one with the gate lines means the build ran to its end and only the clock caught it.
	if rep := string(r.db.versions[failed[0]].Report); !strings.Contains(rep, `"error":"build_timeout"`) || strings.Contains(rep, `"lines"`) {
		t.Errorf("the report is %s", rep)
	}
	if !r.buildFailedOpen() {
		t.Errorf("no catalog_build_failed")
	}

	r.db.now = t0.Add(2 * time.Hour)
	r.step()
	if len(r.db.versions) != 1 {
		t.Errorf("the same inputs were built again: %d versions", len(r.db.versions))
	}
}

// The build does not look at its context while it writes its last tables, so one that passes the limit there comes back as built. It is still a
// failed version, and the version in force stays. The clock below makes every build look an hour long while its context never ends.
//
// Mutations that fail it: the limit judged by the context alone, or only when build.Run returns an error.
func TestABuildThatEndsAfterItsLimitIsNotReleased(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	before := currentOf(r.db)
	if before == 0 {
		t.Fatalf("setup: no current version")
	}
	at := r.db.now
	r.cat.cfg.Now = func() time.Time { at = at.Add(time.Hour); return at }
	r.db.now = t0.Add(time.Hour)

	res, v, err := r.cat.maybeBuild(context.Background(), buildPlan{trigger: TriggerAdmin, force: true})
	if err != nil || res != builtFailed {
		t.Fatalf("result %v, %v; want a failed build", res, err)
	}
	row := r.db.versions[v]
	if row.State != stateFailed || currentOf(r.db) != before {
		t.Fatalf("version %d is %s, current %d (was %d)", v, row.State, currentOf(r.db), before)
	}
	// The build was complete, so its report is kept beside the reason.
	if rep := string(row.Report); !strings.Contains(rep, `"error":"build_timeout"`) || !strings.Contains(rep, `"lines"`) {
		t.Errorf("the report is %s", rep)
	}
	if !r.buildFailedOpen() {
		t.Errorf("no catalog_build_failed")
	}
}

// A stop that comes when the build has just ended leaves no staged row and releases nothing, as a stop during the build does (6.4): the next start
// would otherwise call the row a crash. The second reading of the clock is the one right after the build.
//
// Mutations that fail it: a build that came back as built going on to the release although its context has ended.
func TestAStopRightAfterTheBuildDropsTheStagedRow(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	before := currentOf(r.db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reads := 0
	r.cat.cfg.Now = func() time.Time {
		if reads++; reads == 2 {
			cancel()
		}
		return r.db.now
	}

	res, _, err := r.cat.maybeBuild(ctx, buildPlan{trigger: TriggerAdmin, force: true})
	if !errors.Is(err, context.Canceled) || res != builtNothing {
		t.Fatalf("result %v, %v; want nothing built and the stop", res, err)
	}
	if len(r.db.versions) != 1 || currentOf(r.db) != before {
		t.Errorf("after the stop there are %d versions, current %d (was %d)", len(r.db.versions), currentOf(r.db), before)
	}
}
