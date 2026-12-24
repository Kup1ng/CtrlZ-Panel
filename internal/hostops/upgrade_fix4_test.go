package hostops

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// Tests of the review of lane C3 (round 4, W22): each names the finding it holds and the mutation that makes it fail.

// C3-SEC-W22-1: an upgrade killed after the link moved and before its stack started, then abandoned. The rollback only has to move the link
// back; the migrate of the abandoned release would apply migrations this run never applied, and a contract one would close the way for good.
// Mutation: taking the schema facts from an open run only makes the rollback run `script migrate 26.12.0`.
func TestRollbackAfterAbandonOfAnUnmigratedRunOnlyMovesTheLink(t *testing.T) {
	k := killedAt(t, "script stop-apps")
	if k.link() != "26.12.0" {
		t.Fatalf("the link is %s", k.link())
	}
	if code := AbandonUpgrade(context.Background(), k.env); code != UpgradeOK {
		t.Fatalf("abandon: exit %d\n%s", code, k.out)
	}
	if !strings.Contains(k.out.String(), "never started its migrate") {
		t.Errorf("the abandon does not say what the rollback will do: %q", k.out)
	}
	k.log = nil
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.11.0" {
		t.Fatalf("rollback: exit %d, link %s\n%s\n%s", code, k.link(), k.out, strings.Join(k.log, "\n"))
	}
	if k.count("script migrate 26.12.0") != 0 {
		t.Errorf("the rollback ran the migrate of the abandoned release:\n%s", strings.Join(k.log, "\n"))
	}
	if k.count("script migrate 26.11.0") != 1 {
		t.Errorf("the previous release's own migrate did not run once:\n%s", strings.Join(k.log, "\n"))
	}
	// With Postgres down the floor of an abandoned run is not guessed: the stack of its release may have been started since by another route
	// (a reboot, the restore), and that start runs its migrate. The link stays (C3-SEC-W22R2-3). The open run keeps the fallback, which the
	// automatic rollback tests pin.
	// Mutation: keeping the fallback for an ended run moves the link to 26.11.0 here.
	k2 := killedAt(t, "script stop-apps")
	AbandonUpgrade(context.Background(), k2.env)
	k2.psqlErr = errors.New("psql: connection refused")
	k2.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k2.env); code != UpgradeFailed || k2.link() != "26.12.0" || !strings.Contains(k2.out.String(), "floor") {
		t.Errorf("rollback with an unreadable floor: exit %d, link %s\n%s", code, k2.link(), k2.out)
	}
}

// C3-R4-3: an open run that died inside its migrate (the migrate started, did not end). The rollback command leaves the migrate of the failed
// release out, as the automatic rollback does; that migrate may be the step that failed or hung.
// It runs that release's migrate-analytics alone, because the kill may have left a ClickHouse view dropped.
// Mutation: deciding NoLeadMigrate from touchedSchema makes the command run `migrate` of 26.12.0, which fails here, and exit 1; a rollback
// state that does not carry MigrateStarted makes no retry.
func TestRollbackOfARunKilledInsideItsMigrateSkipsThatMigrate(t *testing.T) {
	k := killedAt(t, "script migrate")
	if st := k.state0(); !st.MigrateStarted || st.Migrated {
		t.Fatalf("the state is %+v", st)
	}
	k.failScript = map[string]error{"migrate@26.12.0": errors.New("the migrate hangs or fails")}
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.11.0" {
		t.Fatalf("rollback: exit %d, link %s\n%s\n%s", code, k.link(), k.out, strings.Join(k.log, "\n"))
	}
	if !k.state0().NoLeadMigrate {
		t.Error("the rollback state does not record that the lead migrate was left out")
	}
	if n := k.count("script migrate-analytics 26.12.0@"); n != 1 {
		t.Errorf("the cut ClickHouse migration was retried %d times, want once:\n%s", n, strings.Join(k.log, "\n"))
	}
	// The rollback command's own state says the cut migration was finished (J46-host2-1).
	if cut := k.state0().CutMigration(); cut != "" {
		t.Errorf("after the retry upgrade.json still names %s as cut", cut)
	}
}

// C3-R4-2: the rollback of a failed upgrade writes the ended state before it takes the failed release away. The failed release has an image of
// its own, so the slow image-rm verb runs; a kill there (the verb is the long step) leaves a run that is over, and the same file again is
// not stuck on a release that is gone. Mutation: removing the failed release before the write of the state leaves RollingBack in
// upgrade.json after the kill, and the next run says "the release the run moved to is not readable" for ever.
func TestKillDuringImageRemovalAfterARollbackLeavesAnEndedRun(t *testing.T) {
	newKit := func() *upKit {
		k := newUpKit(t)
		files := upFiles(k.tk, "26.12.0", "26.11.0", 178, true)
		files["images/panel.tar"] = imageTar(t, "ctrlz/panel:only-in-26.12.0", "bbbb2222")
		k.archive = k.tk.k.releaseArchiveAt(t, files, installNow.Add(-2*time.Hour), 1)
		k.readyFails = func(link string) bool { return link == "26.12.0" }
		return k
	}
	probe := newKit()
	if code := probe.upgrade(UpgradeConfig{}); code != UpgradeRolledBack {
		t.Fatalf("the probe: exit %d: %s", code, probe.out)
	}
	i := probe.index("script image-rm")
	if i < 0 {
		t.Fatalf("the failed release's image was never removed: %s", strings.Join(probe.log, ", "))
	}
	k := newKit()
	k.killAt = i + 1
	func() {
		defer func() {
			if r := recover(); r != nil && r != errKilled {
				panic(r)
			}
		}()
		k.upgrade(UpgradeConfig{})
	}()
	k.killAt = 0
	if st := k.state0(); !st.Ended || st.RollingBack != "" || !st.RolledBack {
		t.Fatalf("after the kill the state is %+v, want an ended, rolled back run", st)
	}
	if k.kept("26.12.0") {
		t.Error("the failed release is still kept")
	}
	k.out.Reset()
	if code := k.upgrade(UpgradeConfig{}); code == UpgradeFailed && strings.Contains(k.out.String(), "not readable") {
		t.Errorf("the next run is stuck: %q", k.out)
	}
}

// C3-R4-4: an upgrade that ended with a note waiting (exit 4) and then another file, or a rollback, is started: the note of the first is
// written before upgrade.json is replaced. Mutation: leaving flushNotes out loses release.upgraded of the first run.
func TestPendingNotesOfAnEndedRunAreWrittenBeforeAnotherRunStarts(t *testing.T) {
	notes := func(k *upKit) int { return strings.Count(strings.Join(k.rec.notes, ","), "release.upgraded") }
	t.Run("another file", func(t *testing.T) {
		k := newUpKit(t)
		k.rec.failNote = map[string]bool{"release.upgraded": true}
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeNotesPending {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		c := k.archiveOf("26.13.0", "26.11.0", 179, time.Hour)
		// The admin still cannot take the note: the new run waits and changes nothing.
		if code := k.upgrade(UpgradeConfig{Archive: c}); code != UpgradeRefused || k.link() != "26.12.0" || !strings.Contains(k.out.String(), "notes_pending") {
			t.Fatalf("with the note still unwritable: exit %d, link %s\n%s", code, k.link(), k.out)
		}
		k.rec.failNote = nil
		if code := k.upgrade(UpgradeConfig{Archive: c}); code != UpgradeOK || k.link() != "26.13.0" {
			t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
		}
		if n := notes(k); n != 2 {
			t.Errorf("%d release.upgraded notes, want 2 (one per run): %v", n, k.rec.notes)
		}
	})
	t.Run("rollback", func(t *testing.T) {
		k := newUpKit(t)
		k.rec.failNote = map[string]bool{"release.upgraded": true}
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeNotesPending {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		k.rec.failNote = nil
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.11.0" {
			t.Fatalf("rollback: exit %d, link %s\n%s", code, k.link(), k.out)
		}
		if n := notes(k); n != 1 {
			t.Errorf("%d release.upgraded notes, want 1: %v", n, k.rec.notes)
		}
		// A rollback that cannot write the note of the earlier run still goes (it is wanted when the panel is sick) and says what is lost.
		k2 := newUpKit(t)
		k2.rec.failNote = map[string]bool{"release.upgraded": true}
		k2.upgrade(UpgradeConfig{})
		k2.out.Reset()
		if code := Rollback(context.Background(), RollbackConfig{}, k2.env); code != UpgradeOK || k2.link() != "26.11.0" || !strings.Contains(k2.out.String(), "is lost") {
			t.Errorf("rollback with the note unwritable: exit %d, link %s\n%s", code, k2.link(), k2.out)
		}
	})
}

// C3-R4-5 and C3-SEC-W22-2: a --nodes-only run puts the nodes on the new bundle and the mark in versions.json follows, so a rollback two
// releases under them is closed. Mutation: writing the mark only in step 4 leaves node at 6 and lets the rollback through.
func TestNodesOnlyRunRaisesTheNodeMarkAndTheRollbackBelowItIsClosed(t *testing.T) {
	k := newUpKitNV(t, 1, 6) // 26.11.0 carries 6, 26.12.0 carries 7
	a := k.tk.k.releaseArchiveAt(t, upFilesNV(k.tk, "26.10.0", "26.0.0", 170, false, 5), installNow.Add(-4*time.Hour), 1)
	if _, err := k.tk.tree.Stage(a, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
	if code := k.upgrade(UpgradeConfig{NodesOnly: true}); code != UpgradeOK {
		t.Fatalf("nodes only: exit %d\n%s", code, k.out)
	}
	if v := k.versions(); v.Node != 7 || v.Panel != "26.11.0" {
		t.Fatalf("versions.json = %+v, want node 7 and panel 26.11.0", v)
	}
	k.log = nil
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed || !strings.Contains(k.out.String(), "pair window") {
		t.Fatalf("rollback: exit %d\n%s", code, k.out)
	}
	if k.link() != "26.11.0" || k.index("script") >= 0 {
		t.Errorf("something moved: %s %v", k.link(), k.log)
	}
}

// C3-SEC-W22-2 (the other half): the rule judges the step that is taken. A rollback to a release with the same node bundle as the one in use
// does not widen the gap to the nodes, whatever they were raised to; one that goes below the bundle in use is closed once the nodes are above it.
func TestBelowNodesJudgesTheStepTaken(t *testing.T) {
	dir := t.TempDir()
	e := UpgradeEnv{Tree: ReleaseTree{Trust: dir}}
	rel := func(name string, nv uint64) KeptRelease {
		return KeptRelease{Name: name, Info: release.ReleaseInfo{NodeVersion: nv}}
	}
	for _, c := range []struct {
		name          string
		mark, cur, to uint64
		curN, toN     string
		want          bool
	}{
		{"first rollback, nodes at the bundle in use", 7, 7, 6, "26.12.0", "26.11.0", false},
		{"second rollback, nodes above the bundle in use", 7, 6, 5, "26.11.0", "26.10.0", true},
		{"hotfix of the line, same bundle, nodes above", 8, 7, 7, "26.11.1", "26.11.0", false},
		{"same bundle back to another line, nodes above (C3-SEC-W22R2-1)", 8, 7, 7, "26.11.0", "26.10.0", true},
		{"nodes at the bundle of the release in use, same bundle back", 7, 7, 7, "26.11.0", "26.10.0", false},
		{"going to a higher bundle (the step narrows the gap)", 8, 6, 7, "26.11.0", "26.10.0", false},
	} {
		if err := trust.UpdateVersions(dir, func(v *trust.Versions) { v.Node = c.mark }); err != nil {
			t.Fatal(err)
		}
		if got, err := e.belowNodes(context.Background(), rel(c.curN, c.cur), rel(c.toN, c.to)); err != nil || got != c.want {
			t.Errorf("%s: mark %d, in use %d, back to %d: %v, %v; want %v", c.name, c.mark, c.cur, c.to, got, err, c.want)
		}
	}
}

// C3-R4-6: a hotfix of an older line carries the node bundle its nodes already run or pass; that bundle is "previous" by now, and the run is not
// refused for it. Mutation: demanding the staged or active row without asking who is below ends the run with no_node_bundle.
func TestHotfixWhoseNodeBundleIsPreviousUpgradesWhenNoNodeIsBelow(t *testing.T) {
	k := newUpKit(t)
	k.bundleRows = `[{"kind":"node","version":8,"state":"active"},{"kind":"node","version":7,"state":"previous"}]`
	for _, n := range k.fleet.nodes {
		*n.RunningVersion = 8
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || k.link() != "26.12.0" {
		t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
	}
	if k.count("raise") != 0 {
		t.Errorf("a node was raised:\n%s", strings.Join(k.log, "\n"))
	}
	// A node below the version still needs the bundle held.
	f := newUpKit(t)
	f.bundleRows = k.bundleRows
	if code := f.upgrade(UpgradeConfig{}); code != UpgradeFailed || f.state0().Error != "no_node_bundle" {
		t.Errorf("a node below with no held bundle: exit %d, %+v", code, f.state0())
	}
}

// C3-SEC-W22-3: a way that the signed floor forbids is judged before the database's, so the restore line is never printed for a release that
// SwitchReleaseForRestore refuses. Both closed here: the migrate raised the floor and the release in use forbids going back.
// Mutation: testing min_code first prints a restore line under 26.11.0 for a release the restore would refuse.
func TestFloorAndMinVersionBothClosingNameTheSignedFloor(t *testing.T) {
	min := manifest.VersionNumber(installNow.Add(-3*time.Hour).Unix()) + 1
	k := newUpKitMin(t, min)
	k.minCode = 179 // the migrate of 26.12.0 raised the floor above what 26.11.0 (code 170) reads
	if code := k.upgrade(UpgradeConfig{Yes: true}); code != UpgradeOK {
		t.Fatalf("the upgrade: %d\n%s", code, k.out)
	}
	if st := k.state0(); st.Rollback != "below_min_version" || st.RestoreUntil != "" {
		t.Errorf("the recorded way is %q (restore_until %q), want below_min_version", st.Rollback, st.RestoreUntil)
	}
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed || strings.Contains(k.out.String(), "restore full") {
		t.Errorf("rollback: exit %d, %q: no restore line may be printed for a release the restore refuses", code, k.out)
	}
}

// C3-SEC-W22-6: an older build of a release name does not replace a newer kept build above the one in use; a newer build does.
// Mutation: replacing on any difference of manifest version lets the older file in.
func TestOlderBuildOfAKeptReleaseIsRefused(t *testing.T) {
	k := newUpKit(t)
	// 26.13.0 is kept above the release in use as build 2 (a run that stopped at a node leaves such a copy).
	newer := k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.13.0", "26.11.0", 179, false), installNow.Add(-30*time.Minute), 1)
	older := k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.13.0", "26.11.0", 179, false), installNow.Add(-90*time.Minute), 1)
	if _, err := k.tk.tree.Stage(newer, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
	before, err := k.tk.tree.Read("26.13.0")
	if err != nil {
		t.Fatal(err)
	}
	if code := k.upgrade(UpgradeConfig{Archive: older}); code != UpgradeRefused || !strings.Contains(k.out.String(), "older_build") {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if after, err := k.tk.tree.Read("26.13.0"); err != nil || after.Manifest.Version != before.Manifest.Version {
		t.Errorf("the kept build changed: %v %v", after.Manifest, err)
	}
}
