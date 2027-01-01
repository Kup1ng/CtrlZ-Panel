package adminapi

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// Package C3: the upgrade page (p7-admin-ops 10.7, 10.9 item 11). Read only: the upgrade and the rollback are host commands, and this page
// only shows what the host tool left in ops_runs, what versions.json says, and what the nodes report. It writes nothing and writes no audit
// row, like the backup page.

// maxVersionsFile is the cap on versions.json, a few lines.
const maxVersionsFile = 1 << 14

// upgradeRead is everything the page reads, in one transaction so a run that ends between two reads cannot make the page contradict itself.
type upgradeRead struct {
	run     store.OpsUpgradeRun
	haveRun bool
	// judged is the newest run that judged the way back for the release in use, read only when the newest run moved nothing and so says
	// nothing about it (C3-W22R3-1).
	judged     store.OpsUpgradeRun
	haveJudged bool
	nodes      []store.NodeUpgradeRow
	min        int64
	haveMin    bool
}

// GetOpsUpgrade is GET /ops/upgrade.
func (s *Server) GetOpsUpgrade(ctx context.Context, _ gen.GetOpsUpgradeRequestObject) (gen.GetOpsUpgradeResponseObject, error) {
	var rd upgradeRead
	v := s.readVersions()
	err := s.opsRead(ctx, func(tx opsTx) (err error) {
		if rd.run, rd.haveRun, err = tx.OpsNewestPanelRun(); err != nil {
			return err
		}
		if rd.haveRun && v.Panel != "" && release.ValidName(v.Panel) && leavesWayBackAlone(rd.run.Kind, parseUpgradeDetail(rd.run.Detail)) {
			if rd.judged, rd.haveJudged, err = tx.OpsNewestJudgedPanelRun(v.Panel); err != nil {
				return err
			}
		}
		if rd.nodes, err = tx.NodeUpgradeRows(); err != nil {
			return err
		}
		rd.min, rd.haveMin, err = tx.SchemaMinCode()
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.GetOpsUpgrade200JSONResponse(buildUpgradeView(rd, v, s.now())), nil
}

// readVersions reads versions.json from the trust directory the admin mounts. A file that cannot be read gives the zero value: the page then
// shows no release and no node version, which is better than no page when the host is half installed.
func (s *Server) readVersions() trust.Versions {
	var v trust.Versions
	if s.d.Trust == nil {
		return v
	}
	raw, err := s.d.Trust.ReadFile("versions.json", maxVersionsFile)
	if err != nil || json.Unmarshal(raw, &v) != nil {
		return trust.Versions{}
	}
	return v
}

// upgradeDetail is the part of a run's detail the page reads. The host wrote it through opsrec, so every key is of the closed list; a key of
// another type reads as absent.
type upgradeDetail struct {
	m map[string]json.RawMessage
}

func parseUpgradeDetail(b []byte) upgradeDetail {
	d := upgradeDetail{m: map[string]json.RawMessage{}}
	if json.Unmarshal(b, &d.m) != nil {
		d.m = map[string]json.RawMessage{}
	}
	return d
}

func (d upgradeDetail) str(key string) string {
	var s string
	_ = json.Unmarshal(d.m[key], &s)
	return s
}

func (d upgradeDetail) flag(key string) bool {
	var b bool
	_ = json.Unmarshal(d.m[key], &b)
	return b
}

func (d upgradeDetail) num(key string) int64 {
	var n int64
	_ = json.Unmarshal(d.m[key], &n)
	return n
}

// leavesWayBackAlone says a run judged nothing about the way back and moved nothing that the judgement depends on: a repair install, a
// run that stopped at a node, --nodes-only, or one that failed before the link moved. The panel is on the release it was, so the judgement
// of the run that put that release in use still holds and the page keeps showing it. A run that moved the link, rolled back, or is
// a restore's row (the restore replaced the database) is not one of these: its silence is its answer. The host tool marks such a row with
// step_host ok, the word of a run that put a release in use, so this test needs no key of its own (C3-W22R3-1, JR2-SEC-1).
func leavesWayBackAlone(kind string, d upgradeDetail) bool {
	if d.str("rollback") != "" || d.flag("rolled_back") || kind != string(opsrec.KindUpgrade) {
		return false
	}
	host := d.str("step_host")
	return host == "" || host == opsrec.StepPending
}

// upgradeCommands are the lines the page offers, in the order of 10.7: the closed way back shows the restore line instead of the rollback.
func upgradeCommands(open bool, reason, rollbackTo, restoreUntil string) []string {
	out := []string{"sudo ctrlz upgrade FILE", "sudo ctrlz upgrade --nodes-only FILE"}
	if open {
		out = append(out, "sudo ctrlz rollback")
	}
	// The line is one an operator pastes into a root shell. The two values come from a row any ctrlz_admin writer can set and pass only the
	// word check of opsrec, which allows spaces and dashes, so each must be what the host tool writes: a release name and a timestamp
	// (C3-SEC-R3-6).
	if !open && reason == "min_code" && opsrec.SafeRestoreLine(rollbackTo, restoreUntil) {
		out = append(out, "sudo ctrlz restore full --release "+rollbackTo+" --to "+restoreUntil+" --last-worked TIME --identity FILE")
	}
	return append(out, "sudo ctrlz os upgrade FILE")
}

// buildUpgradeView makes the page from the rows. The state is decided in the order of 10.9 item 11: running, stopped_at_node,
// failed_rolled_back, staged, rollback_closed, up_to_date.
func buildUpgradeView(rd upgradeRead, v trust.Versions, now time.Time) gen.UpgradeView {
	view := gen.UpgradeView{
		Release: v.Panel, Staged: []string{}, Nodes: []gen.UpgradeNode{}, State: gen.UpgradeViewStateUpToDate,
		SchemaNumber: int(migrate.Code()), MinCode: 0,
	}
	if rd.haveMin {
		view.MinCode = int(rd.min)
	}
	for _, n := range rd.nodes {
		view.Nodes = append(view.Nodes, upgradeNodeOf(n, now))
	}
	var det upgradeDetail
	way := det
	if rd.haveRun {
		det = parseUpgradeDetail(rd.run.Detail)
		if n := det.num("schema"); n > 0 {
			view.SchemaNumber = int(n)
		}
		view.LastRun = upgradeRunOf(rd.run, det)
		// The way back is read from the newest run that judged it when the newest run did not (C3-W22R3-1).
		way = det
		if rd.haveJudged {
			way = parseUpgradeDetail(rd.judged.Detail)
		}
		for _, name := range strings.Fields(det.str("releases")) {
			if len(view.Staged) < 8 && newerRelease(name, v.Panel) {
				view.Staged = append(view.Staged, name)
			}
		}
		word := way.str("rollback")
		switch {
		case word == "open":
			view.RollbackOpen = true
		case word != "":
			view.RollbackClosedReason = &word
		}
	}
	view.Commands = upgradeCommands(view.RollbackOpen, strOf(view.RollbackClosedReason), way.str("rollback_to"), way.str("restore_until"))
	view.State = upgradeStateOf(rd.run.State, rd.haveRun, det, len(view.Staged) > 0, view.RollbackClosedReason != nil)
	return view
}

func strOf(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// newerRelease says name is above the release in use. A name that is no dotted decimal is not shown, since it cannot be told from a stale one.
func newerRelease(name, inUse string) bool {
	if inUse == "" {
		return false
	}
	c, err := release.CompareVersions(name, inUse)
	return err == nil && c > 0
}

func upgradeStateOf(runState string, haveRun bool, d upgradeDetail, staged, closed bool) gen.UpgradeViewState {
	switch {
	case haveRun && runState == "running":
		return gen.UpgradeViewStateRunning
	case haveRun && runState == "failed" && d.str("stopped_node") != "":
		return gen.UpgradeViewStateStoppedAtNode
	case haveRun && runState == "failed" && d.flag("rolled_back"):
		return gen.UpgradeViewStateFailedRolledBack
	case staged:
		return gen.UpgradeViewStateStaged
	case closed:
		return gen.UpgradeViewStateRollbackClosed
	}
	return gen.UpgradeViewStateUpToDate
}

func upgradeRunOf(r store.OpsUpgradeRun, d upgradeDetail) *gen.UpgradeRun {
	out := &gen.UpgradeRun{
		Id: r.ID, Kind: gen.UpgradeRunKind(r.Kind), State: gen.UpgradeRunState(r.State), StartedAt: r.StartedAt.UTC(),
		Steps: []gen.UpgradeStep{},
	}
	if r.FinishedAt != nil {
		t := r.FinishedAt.UTC()
		out.FinishedAt = &t
	}
	if r.Version != "" {
		v := r.Version
		out.Version = &v
	}
	for _, name := range opsrec.UpgradeSteps() {
		if w := d.str("step_" + name); w != "" {
			out.Steps = append(out.Steps, gen.UpgradeStep{Name: name, State: gen.UpgradeStepState(w)})
		}
	}
	return out
}

// nodeInfo is the part of nodes.version_info the page reads: the running version of the node bundle and the report of the node's upgrade unit.
// A key that is missing or of another type reads as not reported.
type nodeInfo struct {
	NodeVersion string `json:"node_version"`
	Bundles     []struct {
		Kind             string `json:"kind"`
		InstalledVersion uint64 `json:"installed_version"`
	} `json:"bundles"`
	NodeUpgrade *struct {
		State string `json:"state"`
		Error string `json:"error"`
	} `json:"node_upgrade"`
}

func upgradeNodeOf(n store.NodeUpgradeRow, now time.Time) gen.UpgradeNode {
	var info nodeInfo
	if json.Unmarshal(n.VersionInfo, &info) != nil {
		info = nodeInfo{}
	}
	out := gen.UpgradeNode{NodeId: n.ID, Name: n.Name, State: gen.UpgradeNodeStateIdle, Version: info.NodeVersion}
	for _, b := range info.Bundles {
		if b.Kind == "node" && b.InstalledVersion > 0 {
			out.Version = strconv.FormatUint(b.InstalledVersion, 10)
		}
	}
	if n.TargetVersion != nil {
		t := strconv.FormatInt(*n.TargetVersion, 10)
		out.Target = &t
	}
	if u := info.NodeUpgrade; u != nil {
		if st := gen.UpgradeNodeState(u.State); st.Valid() {
			out.State = st
		}
		if u.Error != "" {
			e := u.Error
			out.Error = &e
		}
	}
	if n.LastHeartbeatAt != nil {
		age := int(now.Sub(*n.LastHeartbeatAt) / time.Second)
		if age < 0 {
			age = 0
		}
		out.HeartbeatAgeS = &age
	}
	return out
}
