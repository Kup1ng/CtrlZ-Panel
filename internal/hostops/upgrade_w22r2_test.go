package hostops

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// Tests of the second review of the gap fixes of lane C3 (W22 round 2): each names the finding it holds and the mutation that makes it fail.

// stageOlder keeps release name (carrying node bundle nv) below the release in use, as a rollback target.
func stageOlder(t *testing.T, k *upKit, name string, nv uint64, ago time.Duration) {
	t.Helper()
	a := k.tk.k.releaseArchiveAt(t, upFilesNV(k.tk, name, "26.0.0", 170, false, nv), installNow.Add(-ago), 1)
	if _, err := k.tk.tree.Stage(a, k.tk.root, k.tk.now, 0); err != nil {
		t.Fatal(err)
	}
}

// refusingAdmin answers every raise with a fixed word, as the database function does for a node that is not active or a raise that is
// not allowed; the listing is the fleet's.
type refusingAdmin struct {
	NodeAdmin
	word string
}

func (r refusingAdmin) SetTarget(context.Context, string, uint64) (string, error) { return r.word, nil }

// C3-W22R2-1: a run that stopped at the first node, which failed and kept its old build, raised the mark of versions.json to the new bundle
// although no node took it. The rollback from the release in use, one step down, then ended with below_nodes for good. The nodes' own
// versions decide when the admin container answers. A node that was asked and may still take the bundle (its target stands and it has not
// failed) keeps the way closed.
// Mutation: judging from the mark alone ends the rollback with exit 8 and "pair window" in the first row.
func TestRollbackStaysOpenWhenNoNodeTookTheBundle(t *testing.T) {
	t.Run("the first node failed and kept its build", func(t *testing.T) {
		k := newUpKitNV(t, 1, 6) // 26.11.0 carries 6, 26.12.0 carries 7
		stageOlder(t, k, "26.10.0", 5, 4*time.Hour)
		first := k.fleet.nodes[2] // the fallback of the global pair goes first
		first.failsAfter, first.neverRuns = 20*time.Second, true
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
			t.Fatalf("the upgrade: exit %d\n%s", code, k.out)
		}
		if v := k.versions(); v.Node != 7 {
			t.Fatalf("versions.json node = %d: a node was asked and answered ok, so the mark stays", v.Node)
		}
		k.out.Reset()
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.10.0" {
			t.Fatalf("rollback: exit %d, link %s\n%s", code, k.link(), k.out)
		}
	})
	t.Run("a node was asked and has not failed", func(t *testing.T) {
		k := newUpKitNV(t, 1, 6)
		stageOlder(t, k, "26.10.0", 5, 4*time.Hour)
		k.fleet.nodes[2].neverRuns = true // asked, never reports: it ends in node_timeout with the target in place
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
			t.Fatalf("the upgrade: exit %d\n%s", code, k.out)
		}
		k.out.Reset()
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed || !strings.Contains(k.out.String(), "pair window") || k.link() != "26.11.0" {
			t.Fatalf("rollback: exit %d, link %s\n%s", code, k.link(), k.out)
		}
	})
}

// belowNodes with the admin container: the nodes' versions override a mark that overstates, a node above keeps the way closed, and an
// admin that does not answer leaves the mark alone to decide.
func TestBelowNodesReadsTheNodesWhenTheAdminAnswers(t *testing.T) {
	dir := t.TempDir()
	if err := trust.UpdateVersions(dir, func(v *trust.Versions) { v.Node = 9 }); err != nil {
		t.Fatal(err)
	}
	rel := func(name string, nv uint64) KeptRelease {
		return KeptRelease{Name: name, Info: release.ReleaseInfo{NodeVersion: nv}}
	}
	u := func(v uint64) *uint64 { return &v }
	i := func(v int64) *int64 { return &v }
	cur, prev := rel("26.11.0", 6), rel("26.10.0", 5)
	for _, c := range []struct {
		name  string
		nodes []NodeInfo
		err   error
		want  bool
	}{
		{"no node above the bundle in use", []NodeInfo{{ID: "a", Status: "active", RunningVersion: u(6)}}, nil, false},
		{"a node above it", []NodeInfo{{ID: "a", Status: "active", RunningVersion: u(6)}, {ID: "b", Status: "active", RunningVersion: u(9)}}, nil, true},
		{"a target that stands", []NodeInfo{{ID: "a", Status: "active", RunningVersion: u(6), TargetVersion: i(9)}}, nil, true},
		{"a target the node failed at", []NodeInfo{{ID: "a", Status: "active", RunningVersion: u(6), TargetVersion: i(9), NodeUpgrade: &struct {
			Target uint64 `json:"target"`
			State  string `json:"state"`
			Error  string `json:"error"`
		}{Target: 9, State: "rolled_back"}}}, nil, false},
		{"a revoked node above is no node of the panel", []NodeInfo{{ID: "a", Status: "revoked", RunningVersion: u(9)}}, nil, false},
		{"the admin does not answer: the mark decides", nil, errors.New("down"), true},
	} {
		e := UpgradeEnv{Tree: ReleaseTree{Trust: dir}, Admin: stubNodes{ns: c.nodes, err: c.err}}
		if got, err := e.belowNodes(context.Background(), cur, prev); err != nil || got != c.want {
			t.Errorf("%s: %v, %v; want %v", c.name, got, err, c.want)
		}
	}
}

type stubNodes struct {
	NodeAdmin
	ns  []NodeInfo
	err error
}

func (s stubNodes) Nodes(context.Context) ([]NodeInfo, error) { return s.ns, s.err }

// C3-SEC-W22R2-2: the mark is raised before the first raise and a refusal of that raise left it up, which closed every later rollback and
// stayed above the bundle a node import may take. A first raise that no node accepted takes the old mark back (also the too_soon that
// never ends); one that a node accepted keeps it.
// Mutation: dropping Undo leaves node at 7 here, and the rollback ends with exit 8.
func TestRefusedFirstRaiseTakesTheMarkBack(t *testing.T) {
	for _, word := range []string{"not_active", "too_soon"} {
		t.Run(word, func(t *testing.T) {
			k := newUpKitNV(t, 1, 6)
			stageOlder(t, k, "26.10.0", 5, 4*time.Hour)
			k.env.Admin = refusingAdmin{NodeAdmin: k.fleet, word: word}
			if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
				t.Fatalf("the upgrade: exit %d\n%s", code, k.out)
			}
			if v := k.versions(); v.Node != 6 {
				t.Errorf("versions.json node = %d, want the old mark 6: no node took the bundle", v.Node)
			}
			if st := k.state0(); st.NodeMarked || st.NodeAsked {
				t.Errorf("the state still says a mark was lifted: %+v", st)
			}
			// The mark is also what a node bundle import is held above (bundleimport.go), so it is the old one for that too. The rollback
			// reads the mark first and finds it at the bundle in use, so it stays open even with the admin container down.
			k.env.Admin = stubNodes{err: errors.New("down")}
			k.out.Reset()
			if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.10.0" {
				t.Fatalf("rollback: exit %d, link %s\n%s", code, k.link(), k.out)
			}
		})
	}
	// The first ask answers too_soon and another node is then isolated alone until the stop: no node was asked, whatever word ends the run.
	// Mutation: taking the mark back for the word too_soon alone leaves it up, and the rollback is closed with the admin container down.
	t.Run("too_soon and then a node isolated alone", func(t *testing.T) {
		k := newUpKitNV(t, 1, 6)
		stageOlder(t, k, "26.10.0", 5, 4*time.Hour)
		asked := false
		k.env.Admin = tooSoonThenLone{NodeAdmin: k.fleet, asked: &asked}
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode || k.state0().Error != "node_timeout" || !asked {
			t.Fatalf("the upgrade: exit %d\n%s", code, k.out)
		}
		if v := k.versions(); v.Node != 6 {
			t.Errorf("versions.json node = %d, want the old mark 6: no node took the bundle", v.Node)
		}
		if st := k.state0(); st.NodeMarked || st.NodeAsked || st.InStep != nil {
			t.Errorf("the state still says a node was asked: %+v", st)
		}
		k.env.Admin = stubNodes{err: errors.New("down")}
		k.out.Reset()
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.10.0" {
			t.Fatalf("rollback: exit %d, link %s\n%s", code, k.link(), k.out)
		}
	})
	t.Run("a node accepted a raise: the mark stays", func(t *testing.T) {
		k := newUpKitNV(t, 1, 6)
		k.fleet.nodes[1].failsAfter, k.fleet.nodes[1].neverRuns = 20*time.Second, true // the second node fails; the first took the raise
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
			t.Fatalf("the upgrade: exit %d\n%s", code, k.out)
		}
		if v := k.versions(); v.Node != 7 {
			t.Errorf("versions.json node = %d, want 7: a node was raised", v.Node)
		}
	})
}

// tooSoonThenLone answers every raise too_soon and shows node-a isolated from the first ask on.
type tooSoonThenLone struct {
	NodeAdmin
	asked *bool
}

func (a tooSoonThenLone) SetTarget(context.Context, string, uint64) (string, error) {
	*a.asked = true
	return "too_soon", nil
}

func (a tooSoonThenLone) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := a.NodeAdmin.Nodes(ctx)
	if *a.asked {
		isolate(ns, "node-a")
	}
	return ns, err
}

// C3-SEC-W22R2-1: three releases that share one node bundle, nodes raised to a higher one by a release that is gone. Each rollback step is
// a step down from the nodes, and the old rule (previous below the release in use) never closed the way for releases of one bundle, so the
// panel walked several releases under the nodes. The rule closes at the first step where the nodes are above the release in use and the
// release going back is not a hotfix of its line.
// Mutation: restoring `prev.NodeVersion < cur.NodeVersion` lets the rollback to 26.10.0 through (exit 0).
func TestRollbackChainOverAnUnchangedBundleIsClosedUnderRaisedNodes(t *testing.T) {
	k := newUpKitNV(t, 1, 5) // 26.11.0 in use, bundle 5
	stageOlder(t, k, "26.10.0", 5, 4*time.Hour)
	stageOlder(t, k, "26.9.0", 5, 5*time.Hour)
	if err := trust.UpdateVersions(k.tk.tree.Trust, func(v *trust.Versions) { v.Node = 9 }); err != nil {
		t.Fatal(err)
	}
	for _, n := range k.fleet.nodes {
		*n.RunningVersion = 9
	}
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeWayBackClosed || !strings.Contains(k.out.String(), "pair window") || k.link() != "26.11.0" {
		t.Fatalf("rollback: exit %d, link %s\n%s", code, k.link(), k.out)
	}
	// The same chain with nodes at the bundle in use is a plain rollback.
	for _, n := range k.fleet.nodes {
		*n.RunningVersion = 5
	}
	if err := trust.UpdateVersions(k.tk.tree.Trust, func(v *trust.Versions) { v.Node = 5 }); err != nil {
		t.Fatal(err)
	}
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.10.0" {
		t.Fatalf("rollback with the nodes at the bundle: exit %d, link %s\n%s", code, k.link(), k.out)
	}
}

// endKillRec dies at the first row that is not a running one: the run's end is on disk and its row has not gone.
type endKillRec struct {
	UpgradeRecorder
	armed bool
}

func (r *endKillRec) Record(ctx context.Context, rec opsrec.Record) error {
	if r.armed && rec.Run != nil && rec.Run.State != opsrec.StateRunning {
		panic(errKilled)
	}
	return r.UpgradeRecorder.Record(ctx, rec)
}

// C3-W22R2-3: a run is ended in upgrade.json before its row is sent. A kill between the two left the row at running for ever, and no later
// command sent it. The next command of either kind sends the end row of an ended run whose row is not known to have gone, and says that
// the audit note it then writes is all it did (C3-W22R2-4).
// Mutation: dropping flushEnd leaves the last row at running, in both rows.
func TestKillBeforeTheEndRowIsMadeGoodByTheNextCommand(t *testing.T) {
	kill := func(k *upKit) *endKillRec {
		er := &endKillRec{UpgradeRecorder: k.env.Rec, armed: true}
		k.env.Rec = er
		func() {
			defer func() {
				if r := recover(); r != nil && r != errKilled {
					panic(r)
				}
			}()
			k.upgrade(UpgradeConfig{})
		}()
		er.armed = false
		return er
	}
	t.Run("a good run", func(t *testing.T) {
		k := newUpKit(t)
		kill(k)
		st := k.state0()
		if !st.Ended || st.EndSent || k.lastRun().State != opsrec.StateRunning {
			t.Fatalf("after the kill: state %+v, last row %s", st, k.lastRun().State)
		}
		k.out.Reset()
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("the same file again: exit %d\n%s", code, k.out)
		}
		if r := k.lastRun(); r.State != opsrec.StateOK || r.ID != st.Run {
			t.Errorf("the last row is %s of %s, want ok of %s", r.State, r.ID, st.Run)
		}
		if !k.state0().EndSent {
			t.Error("the end row went, and the state does not say so")
		}
		// C3-W22R2-4: the command wrote the audit note and nothing else, and says so.
		if !strings.Contains(k.out.String(), "nothing else was done") {
			t.Errorf("the output does not say that only the note was written: %q", k.out)
		}
	})
	t.Run("a run that was rolled back", func(t *testing.T) {
		k := newUpKit(t)
		k.readyFails = func(link string) bool { return link == "26.12.0" }
		kill(k)
		st := k.state0()
		if !st.Ended || st.EndSent || !st.RolledBack {
			t.Fatalf("after the kill: state %+v", st)
		}
		if code := Rollback(context.Background(), RollbackConfig{}, k.env); code == UpgradeFailed {
			t.Fatalf("rollback: exit %d\n%s", code, k.out)
		}
		var found bool
		for _, r := range k.rec.runs {
			if r.ID == st.Run && r.State == opsrec.StateFailed {
				found = true
			}
		}
		if !found {
			t.Errorf("the failed row of run %s never went: %+v", st.Run, k.rec.runs)
		}
	})
}

// C3-W22R2-4: a second `ctrlz rollback` that only finds the unwritten audit note of the earlier one writes it, moves nothing, and says so.
// Mutation: removing the line leaves the output silent with exit 0.
func TestRollbackThatOnlyWritesTheEarlierNoteSaysSo(t *testing.T) {
	k := newUpKit(t)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("the upgrade: exit %d\n%s", code, k.out)
	}
	k.rec.failNote = map[string]bool{"release.rolled_back": true}
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeNotesPending || k.link() != "26.11.0" {
		t.Fatalf("the first rollback: exit %d, link %s\n%s", code, k.link(), k.out)
	}
	k.rec.failNote = nil
	k.out.Reset()
	if code := Rollback(context.Background(), RollbackConfig{}, k.env); code != UpgradeOK || k.link() != "26.11.0" {
		t.Fatalf("the second rollback: exit %d, link %s\n%s", code, k.link(), k.out)
	}
	if !strings.Contains(k.out.String(), "nothing else was done") {
		t.Errorf("the output does not say that no release moved: %q", k.out)
	}
}

// C3-SEC-W22R2-3 is pinned by TestRollbackAfterAbandonOfAnUnmigratedRunOnlyMovesTheLink (an abandoned run, an unreadable floor, exit 1 and
// the link unchanged); the open run's fallback by TestFailedMigrateWithAnUnreadableFloorDoesNotRollBackBlind and the automatic rollbacks.

// peekRec reads the panel name of versions.json at the moment a switch row is sent, and can die there.
type peekRec struct {
	fakeRec
	dir   string
	seen  []string
	armed bool
}

func (p *peekRec) Record(ctx context.Context, rec opsrec.Record) error {
	v, _ := trust.ReadVersions(p.dir)
	p.seen = append(p.seen, v.Panel)
	if p.armed {
		panic(errKilled)
	}
	return p.fakeRec.Record(ctx, rec)
}

// C3-SEC-W22R2-4: the row of a restore switch is sent after the link and before versions.json. A call cut anywhere after the link is made
// good by the resume, which sees the link on N and versions.json on the old release and sends the same row again; one cut after the row
// was sent finds versions.json written or not, and both are right. The old order sent it last, so a cut between the file and the row
// left a switch that looked done and a panel class row on the release from before the restore.
// Mutation: sending the row after UpdateVersions makes the first call see versions.json already on 26.11.0, and the resume of a call that
// died in the send sends nothing.
func TestRestoreSwitchRowGoesBeforeVersionsJSON(t *testing.T) {
	tk := newTreeKit(t)
	older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
	if err := tk.tree.Switch("26.12.0"); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = "26.12.0" }); err != nil {
		t.Fatal(err)
	}
	rec := &peekRec{dir: tk.tree.Trust, armed: true}
	in := RestoreSwitch{Tree: tk.tree, Release: "26.11.0", BaseRelease: "26.9.0", Compose: &imageComposer{}, Out: &bytes.Buffer{}, Rec: rec, RunID: "restore-run-2",
		Now: func() time.Time { return installNow }}
	func() {
		defer func() {
			if r := recover(); r != nil && r != errKilled {
				panic(r)
			}
		}()
		_ = SwitchReleaseForRestore(context.Background(), in)
	}()
	if len(rec.seen) != 1 || rec.seen[0] != "26.12.0" {
		t.Fatalf("versions.json named %v when the row was sent, want the old release 26.12.0", rec.seen)
	}
	if got := linkName(t, tk.tree); got != "26.11.0" {
		t.Fatalf("the link names %q after the cut", got)
	}
	rec.armed = false
	if err := SwitchReleaseForRestore(context.Background(), in); err != nil {
		t.Fatalf("the resume: %v", err)
	}
	if len(rec.runs) != 1 || rec.runs[0].Kind != opsrec.KindRollback || rec.runs[0].Detail["from"] != "26.12.0" {
		t.Fatalf("rows %+v: want one rollback row from 26.12.0", rec.runs)
	}
	if v, _ := trust.ReadVersions(tk.tree.Trust); v.Panel != "26.11.0" {
		t.Errorf("versions.json names %q", v.Panel)
	}
}

// C3-W22R2-2: the release in use cannot be read (its directory is the disaster a restore is for), yet the link still names it. The restore
// is judged by the highest min_version of versions.json then, and goes on when N meets it; it is refused only by that floor.
// Mutation: returning the read error of the release in use refuses the second row.
func TestRestoreSwitchWithTheReleaseInUseUnreadable(t *testing.T) {
	tk := newTreeKit(t)
	older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	inUse := tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
	if err := tk.tree.Switch("26.12.0"); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = "26.12.0"; v.MinVersion = inUse.Manifest.Version }); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(inUse.Dir); err != nil {
		t.Fatal(err)
	}
	out := &bytes.Buffer{}
	in := RestoreSwitch{Tree: tk.tree, Release: "26.11.0", BaseRelease: "26.9.0", Compose: &imageComposer{}, Out: out}
	// The mark holds the signed floor of the release that cannot be read, so N below it is refused all the same.
	if err := SwitchReleaseForRestore(context.Background(), in); !errors.Is(err, manifest.ErrBelowMinVersion) {
		t.Fatalf("below the recorded floor: %v", err)
	}
	if got := linkName(t, tk.tree); got != "26.12.0" {
		t.Fatalf("the link moved to %q", got)
	}
	if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.MinVersion = 0 }); err != nil {
		t.Fatal(err)
	}
	if err := SwitchReleaseForRestore(context.Background(), in); err != nil {
		t.Fatalf("with the release in use unreadable: %v", err)
	}
	if got := linkName(t, tk.tree); got != "26.11.0" || !strings.Contains(out.String(), "cannot be read") {
		t.Errorf("link %q, output %q", got, out)
	}
}

// C3-SEC-W22R2-5: `ctrlz install` over the release in use repairs it with the file given, and nothing compared that file with the build kept
// or with the signed floor. An older build of the name would bring back the defect a newer build fixed. Both guards of the upgrade apply;
// the same build and a newer one repair as before, and a kept copy that does not read (the damage a repair is for) judges nothing.
// Mutation: dropping checkRepairGuards lets the older file replace the kept build and the file under the floor in.
func TestRepairInstallRefusesAnOlderBuildAndAFileUnderTheFloor(t *testing.T) {
	skipWithoutPosixLinks(t)
	k := newInstallKit(t)
	newer := k.releaseArchiveAt(t, releaseFiles("26.12.0"), installNow.Add(-time.Hour), 1)
	older := k.releaseArchiveAt(t, releaseFiles("26.12.0"), installNow.Add(-2*time.Hour), 1)
	env, _, _ := k.env(t, goodFacts())
	root, err := trust.DecodeRoot(k.rootBytes)
	if err != nil {
		t.Fatal(err)
	}
	step2 := func(arch string) error {
		s := &installRun{cfg: InstallConfig{Archive: arch}, env: env, root: root, rootBytes: k.rootBytes, catalogPub: k.catPub}
		return s.step2(context.Background())
	}
	tree := ReleaseTree{Opt: env.Paths.Opt, Trust: env.Paths.Trust}
	if err := step2(newer); err != nil {
		if strings.Contains(err.Error(), "symlink") || strings.Contains(err.Error(), "privilege") {
			t.Skipf("this OS cannot make the links: %v", err)
		}
		t.Fatal(err)
	}
	kept, err := tree.Read("26.12.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := step2(older); !errors.Is(err, ErrReleaseOlderBuild) {
		t.Fatalf("an older build over the one in use: %v", err)
	}
	if after, err := tree.Read("26.12.0"); err != nil || after.Manifest.Version != kept.Manifest.Version {
		t.Errorf("the kept build changed: %v %v", after.Manifest, err)
	}
	if err := step2(newer); err != nil {
		t.Fatalf("the same build again (a repair): %v", err)
	}
	// A file under the highest min_version this host put in use is no repair either, whatever the kept copy is.
	if err := trust.UpdateVersions(env.Paths.Trust, func(v *trust.Versions) { v.MinVersion = kept.Manifest.Version + 1 }); err != nil {
		t.Fatal(err)
	}
	if err := step2(newer); !errors.Is(err, manifest.ErrBelowMinVersion) {
		t.Fatalf("a file under the floor: %v", err)
	}
}
