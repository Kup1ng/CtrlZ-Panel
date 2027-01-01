package adminapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// These tests run under -short: GET /ops/upgrade over a fake store. The page is read only, so each one asserts that no audit row was written.

func (r *opsRig) setVersions(json string) {
	dir := r.t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "versions.json"), []byte(json), 0o644); err != nil {
		r.t.Fatal(err)
	}
	r.s.d.Trust = bundleroot.New(dir)
}

func (r *opsRig) setPanelRun(kind, state, detail string) {
	fin := r.now
	r.f.panelRun = &store.OpsUpgradeRun{ID: uuid.New(), Kind: kind, State: state, StartedAt: r.now.Add(-time.Hour), FinishedAt: &fin, Version: "26.12.0", Detail: []byte(detail)}
}

func TestOpsUpgradeBeforeAnyRun(t *testing.T) {
	r := newOpsRig(t)
	r.setVersions(`{"panel":"26.11.0","node":6,"os_debs":0,"reboot_required":false}`)
	r.f.minCode = 178
	var v gen.UpgradeView
	r.get("/ops/upgrade").want(200, "").into(&v)
	if v.State != gen.UpgradeViewStateUpToDate || v.Release != "26.11.0" || v.MinCode != 178 || v.SchemaNumber < 178 || v.LastRun != nil || v.RollbackOpen ||
		v.Staged == nil || v.Nodes == nil || len(v.Staged) != 0 {
		t.Fatalf("%+v", v)
	}
	if len(v.Commands) != 3 || v.Commands[0] != "sudo ctrlz upgrade FILE" || v.Commands[2] != "sudo ctrlz os upgrade FILE" {
		t.Errorf("commands %v", v.Commands)
	}
	if len(r.f.audits) != 0 {
		t.Fatal("a read wrote an audit row")
	}
}

// The state is decided in the order of 10.9 item 11, and the commands follow the way back. Mutation: testing staged before the failure words,
// or offering the rollback line while it is closed, fails a row.
func TestOpsUpgradeStatesAndCommands(t *testing.T) {
	steps := `"step_preflight":"ok","step_backup":"ok","step_nodes":"ok","step_host":"ok","step_stack":"failed","step_health":"pending","step_finish":"pending"`
	cases := []struct {
		name, kind, state, detail string
		want                      gen.UpgradeViewState
		open                      bool
		reason                    string
		commands                  []string
	}{
		{"running", "upgrade", "running", `{"class":"panel","releases":"26.11.0 26.12.0",` + steps + `}`, gen.UpgradeViewStateRunning, false, "", nil},
		{"stopped at a node", "upgrade", "failed", `{"class":"panel","stopped_node":"node-b","error":"node_failed","releases":"26.11.0 26.12.0"}`, gen.UpgradeViewStateStoppedAtNode, false, "", nil},
		{"failed and rolled back", "upgrade", "failed", `{"class":"panel","rolled_back":true,"error":"unhealthy","rollback":"open","rollback_to":"26.10.0","releases":"26.10.0 26.11.0 26.12.0"}`, gen.UpgradeViewStateFailedRolledBack, true, "", []string{"sudo ctrlz rollback"}},
		{"staged", "upgrade", "ok", `{"class":"panel","nodes_only":true,"rollback":"open","releases":"26.10.0 26.11.0 26.12.0"}`, gen.UpgradeViewStateStaged, true, "", []string{"sudo ctrlz rollback"}},
		{"closed by min_code", "upgrade", "ok", `{"class":"panel","rollback":"min_code","rollback_to":"26.10.0","restore_until":"2026-12-04T11:59:59Z","releases":"26.10.0 26.11.0"}`, gen.UpgradeViewStateRollbackClosed, false, "min_code",
			[]string{"sudo ctrlz restore full --release 26.10.0 --to 2026-12-04T11:59:59Z --last-worked TIME --identity FILE"}},
		{"closed, no previous", "upgrade", "ok", `{"class":"panel","rollback":"no_previous","releases":"26.11.0"}`, gen.UpgradeViewStateRollbackClosed, false, "no_previous", nil},
		{"open and up to date", "upgrade", "ok", `{"class":"panel","rollback":"open","rollback_to":"26.10.0","releases":"26.10.0 26.11.0"}`, gen.UpgradeViewStateUpToDate, true, "", []string{"sudo ctrlz rollback"}},
	}
	for _, c := range cases {
		r := newOpsRig(t)
		r.setVersions(`{"panel":"26.11.0","node":7,"os_debs":0,"reboot_required":false}`)
		r.setPanelRun(c.kind, c.state, c.detail)
		var v gen.UpgradeView
		r.get("/ops/upgrade").want(200, "").into(&v)
		if v.State != c.want || v.RollbackOpen != c.open || strOf(v.RollbackClosedReason) != c.reason || v.LastRun == nil || string(v.LastRun.State) != c.state {
			t.Errorf("%s: %+v", c.name, v)
			continue
		}
		for _, line := range c.commands {
			found := false
			for _, got := range v.Commands {
				found = found || got == line
			}
			if !found {
				t.Errorf("%s: %q is not in %v", c.name, line, v.Commands)
			}
		}
		// A closed or absent way back never offers the rollback line, and an open one never offers the restore line.
		has := false
		for _, got := range v.Commands {
			has = has || got == "sudo ctrlz rollback"
		}
		if has != c.open {
			t.Errorf("%s: the rollback line is %v with open=%v", c.name, has, c.open)
		}
	}
	// staged names only the releases above the one in use, in order, and at most the first eight.
	r := newOpsRig(t)
	r.setVersions(`{"panel":"26.11.0","node":7}`)
	r.setPanelRun("upgrade", "ok", `{"class":"panel","releases":"26.9.0 26.10.0 26.11.0 26.12.0 26.12.1 junk 27.1.0"}`)
	var v gen.UpgradeView
	r.get("/ops/upgrade").want(200, "").into(&v)
	if len(v.Staged) != 3 || v.Staged[0] != "26.12.0" || v.Staged[2] != "27.1.0" {
		t.Errorf("staged %v", v.Staged)
	}
	// The steps keep the order of the run and leave out a step the host did not write.
	if len(v.LastRun.Steps) != 0 {
		t.Errorf("steps %v for a record with none", v.LastRun.Steps)
	}
	r.setPanelRun("upgrade", "failed", `{"class":"panel","step_preflight":"ok","step_nodes":"failed","step_backup":"ok"}`)
	r.get("/ops/upgrade").want(200, "").into(&v)
	if len(v.LastRun.Steps) != 3 || v.LastRun.Steps[0].Name != "preflight" || v.LastRun.Steps[1].Name != "backup" || v.LastRun.Steps[2].Name != "nodes" || v.LastRun.Steps[2].State != gen.UpgradeStepStateFailed {
		t.Errorf("steps %+v", v.LastRun.Steps)
	}
}

func TestOpsUpgradeShowsTheNodesAndReadsNoFile(t *testing.T) {
	r := newOpsRig(t)
	// No versions.json at all: the page still answers, with no release.
	age := r.now.Add(-20 * time.Second)
	target := int64(7)
	r.f.nodeRows = []store.NodeUpgradeRow{
		{ID: uuid.New(), Slot: 1, Name: "node-a", TargetVersion: &target, LastHeartbeatAt: &age,
			VersionInfo: []byte(`{"node_version":"x","bundles":[{"kind":"node","installed_version":6}],"node_upgrade":{"target":7,"state":"requested","error":""}}`)},
		{ID: uuid.New(), Slot: 2, Name: "node-b", VersionInfo: []byte(`not json`)},
		{ID: uuid.New(), Slot: 3, Name: "node-c", VersionInfo: []byte(`{"node_upgrade":{"state":"something_new","error":"agent said no"}}`)},
	}
	var v gen.UpgradeView
	r.get("/ops/upgrade").want(200, "").into(&v)
	if v.Release != "" || len(v.Nodes) != 3 {
		t.Fatalf("%+v", v)
	}
	a, b, c := v.Nodes[0], v.Nodes[1], v.Nodes[2]
	if a.Version != "6" || a.Target == nil || *a.Target != "7" || a.State != gen.UpgradeNodeStateRequested || a.HeartbeatAgeS == nil || *a.HeartbeatAgeS != 20 {
		t.Errorf("node a %+v", a)
	}
	if b.State != gen.UpgradeNodeStateIdle || b.Version != "" || b.Target != nil || b.HeartbeatAgeS != nil {
		t.Errorf("node b %+v", b)
	}
	// A state this build does not know is idle, and its error word is still shown.
	if c.State != gen.UpgradeNodeStateIdle || c.Error == nil || *c.Error != "agent said no" {
		t.Errorf("node c %+v", c)
	}
	r.f.minCodeNone = true
	r.get("/ops/upgrade").want(200, "").into(&v)
	if v.MinCode != 0 {
		t.Errorf("a database with no floor shows %d", v.MinCode)
	}
}

// C3-SEC-R3-6: the restore line is a command an operator pastes into a root shell. A rollback_to or restore_until that a writer of ops_runs
// stretched into flags is left out; the values the host tool writes are offered. Mutation: dropping the check offers the injected line.
func TestUpgradeCommandsLeaveOutAnInjectedRestoreLine(t *testing.T) {
	hasRestore := func(lines []string) bool {
		for _, l := range lines {
			if strings.Contains(l, "restore full") {
				return true
			}
		}
		return false
	}
	if !hasRestore(upgradeCommands(false, "min_code", "26.10.0", "2026-12-04T11:59:59Z")) {
		t.Error("the line the host tool writes is not offered")
	}
	for _, c := range [][2]string{
		{"26.11.0 --yes --to 2026-01-01T00:00:00Z --release 1.0.0", "2026-12-04T11:59:59Z"},
		{"26.10.0", "2026-12-04T11:59:59Z --yes"},
		{"26.10.0", "tomorrow"},
	} {
		if hasRestore(upgradeCommands(false, "min_code", c[0], c[1])) {
			t.Errorf("an injected value reached the line: %q %q", c[0], c[1])
		}
	}
}

// A run that moved nothing (a repair install, a stop at a node, --nodes-only) says nothing about the way back, so the page keeps the
// judgement of the run that put the release in use; a run that moved the link, a rolled-back run and a restore's switch do not borrow one
// (C3-W22R3-1).
// Mutation: reading the way back from the newest run alone shows no rollback after the repair; borrowing for every run shows a stale "open".
func TestOpsUpgradeKeepsTheWayBackAcrossARunThatMovedNothing(t *testing.T) {
	judged := store.OpsUpgradeRun{ID: uuid.New(), Kind: "upgrade", State: "ok", StartedAt: time.Now().Add(-48 * time.Hour), Version: "26.12.0",
		Detail: []byte(`{"class":"panel","to":"26.12.0","rollback":"open","rollback_to":"26.11.0"}`)}
	cases := []struct {
		name, kind, state, detail string
		open                      bool
	}{
		{"repair install", "upgrade", "ok", `{"class":"panel","to":"26.12.0","install":true,"step_finish":"ok","releases":"26.11.0 26.12.0"}`, true},
		{"stopped at a node", "upgrade", "failed", `{"class":"panel","to":"27.1.0","stopped_node":"node-b","error":"node_failed","step_host":"pending"}`, true},
		{"nodes only", "upgrade", "ok", `{"class":"panel","to":"27.1.0","nodes_only":true,"step_host":"pending"}`, true},
		{"failed before the link moved", "upgrade", "failed", `{"class":"panel","to":"27.1.0","error":"no_backup"}`, true},
		{"rolled back", "upgrade", "failed", `{"class":"panel","to":"27.1.0","rolled_back":true,"step_host":"ok"}`, false},
		{"restore switch", "rollback", "ok", `{"class":"panel","to":"26.12.0","releases":"26.11.0 26.12.0","step_host":"ok"}`, false},
		// The rows a restore writes as hostops.recordRelease builds them: kind upgrade, from only when the link moved, step_host ok (JR2-SEC-1).
		{"restore switch up", "upgrade", "ok", `{"class":"panel","from":"26.11.0","to":"26.12.0","releases":"26.11.0 26.12.0","step_host":"ok"}`, false},
		{"restore in use", "upgrade", "ok", `{"class":"panel","to":"26.12.0","manifest_version":3,"releases":"26.11.0 26.12.0","step_host":"ok"}`, false},
		{"a run that moved the link", "upgrade", "failed", `{"class":"panel","to":"26.12.0","step_host":"ok","step_stack":"failed"}`, false},
		{"its own judgement wins", "upgrade", "ok", `{"class":"panel","to":"26.12.0","rollback":"no_previous"}`, false},
	}
	for _, c := range cases {
		r := newOpsRig(t)
		r.setVersions(`{"panel":"26.12.0","node":7}`)
		r.setPanelRun(c.kind, c.state, c.detail)
		r.f.judgedRun = &judged
		var v gen.UpgradeView
		r.get("/ops/upgrade").want(200, "").into(&v)
		if v.RollbackOpen != c.open {
			t.Errorf("%s: rollback_open %v, want %v (%+v)", c.name, v.RollbackOpen, c.open, v)
		}
		has := false
		for _, line := range v.Commands {
			has = has || line == "sudo ctrlz rollback"
		}
		if has != c.open {
			t.Errorf("%s: the rollback line is %v", c.name, has)
		}
	}
	// A judgement of another release is not borrowed.
	r := newOpsRig(t)
	r.setVersions(`{"panel":"26.11.0","node":7}`)
	r.setPanelRun("upgrade", "ok", `{"class":"panel","to":"26.11.0","install":true}`)
	r.f.judgedRun = &judged
	var v gen.UpgradeView
	r.get("/ops/upgrade").want(200, "").into(&v)
	if v.RollbackOpen {
		t.Error("the judgement of release 26.12.0 was shown for release 26.11.0")
	}
}
