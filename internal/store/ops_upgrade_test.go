package store_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// putRun writes one ops_runs row as the host's record would, through the superuser so the test owns every column.
func (f *fixture) putRun(t *testing.T, kind, state string, started time.Time, detail string) {
	t.Helper()
	c := f.superConn(t)
	if _, err := c.Exec(f.ctx, `INSERT INTO ctrlz.ops_runs (id, kind, state, started_at, finished_at, detail) VALUES ($1, $2, $3, $4, $4, $5::jsonb)`,
		uuid.New(), kind, state, started, detail); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) clearRuns(t *testing.T) {
	t.Helper()
	if _, err := f.superConn(t).Exec(f.ctx, `DELETE FROM ctrlz.ops_runs`); err != nil {
		t.Fatal(err)
	}
}

// upgrade_failed judges the newest run of each class: a failed os run still alerts after a later good panel run, and a good os run after it
// closes it; a run that is still running is no failure; a row with no class counts as panel.
// Mutation: judging the newest run of all classes together (the old statement) turns the second row to false.
func TestOpsUpgradeFailedPerClass(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	failed := func() bool {
		var got bool
		if err := worker.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) { got, err = g.OpsUpgradeFailed(); return }); err != nil {
			t.Fatal(err)
		}
		return got
	}
	cases := []struct {
		name string
		rows [][3]string // kind, state, class detail; in time order
		want bool
	}{
		{"no run", nil, false},
		{"a good panel run", [][3]string{{"upgrade", "ok", `{"class":"panel"}`}}, false},
		{"a failed panel run", [][3]string{{"upgrade", "ok", `{"class":"panel"}`}, {"upgrade", "failed", `{"class":"panel"}`}}, true},
		{"a failed panel run, then a good rollback", [][3]string{{"upgrade", "failed", `{"class":"panel"}`}, {"rollback", "ok", `{"class":"panel"}`}}, false},
		{"a failed os run is not closed by a later good panel run", [][3]string{{"upgrade", "failed", `{"class":"os"}`}, {"upgrade", "ok", `{"class":"panel"}`}}, true},
		{"a good os run closes the failed one", [][3]string{{"upgrade", "failed", `{"class":"os"}`}, {"upgrade", "ok", `{"class":"os"}`}}, false},
		{"a failed panel run is not closed by a good os run", [][3]string{{"upgrade", "failed", `{"class":"panel"}`}, {"upgrade", "ok", `{"class":"os"}`}}, true},
		{"a run still running is no failure", [][3]string{{"upgrade", "running", `{"class":"panel"}`}}, false},
		{"a row with no class counts as panel", [][3]string{{"upgrade", "failed", `{}`}, {"upgrade", "ok", `{"class":"os"}`}}, true},
		{"a backup run is none of it", [][3]string{{"base", "failed", `{}`}}, false},
	}
	for _, c := range cases {
		f.clearRuns(t)
		for i, r := range c.rows {
			f.putRun(t, r[0], r[1], base.Add(time.Duration(i)*time.Hour), r[2])
		}
		if got := failed(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}

	// The admin's reads of the page: the newest panel run only, and the live floor.
	f.clearRuns(t)
	f.putRun(t, "upgrade", "ok", base, `{"class":"panel","to":"26.11.0"}`)
	f.putRun(t, "upgrade", "failed", base.Add(time.Hour), `{"class":"os"}`)
	f.putRun(t, "rollback", "ok", base.Add(2*time.Hour), `{"class":"panel","to":"26.10.0"}`)
	f.putRun(t, "upgrade", "ok", base.Add(3*time.Hour), `{"class":"os"}`)
	if err := admin.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
		r, ok, err := g.OpsNewestPanelRun()
		if err != nil || !ok || r.Kind != "rollback" || fmt.Sprint(r.State) != "ok" {
			t.Errorf("the newest panel run is %+v, %v, %v", r, ok, err)
		}
		min, found, err := g.SchemaMinCode()
		if err != nil || !found || min < 178 {
			t.Errorf("the floor is %d, %v, %v", min, found, err)
		}
		_, ok, err = g.OpsNewestPanelRun()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.clearRuns(t)
	if err := admin.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
		if _, ok, err := g.OpsNewestPanelRun(); ok || err != nil {
			t.Errorf("with no run: %v, %v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The fold reads the newest OK run of panel and os, ignores a run that changed nothing (nodes_only), a failed one, one with no version and
// any other class; a rollback counts. Mutation: dropping the state filter reads a failed run, dropping nodes_only reads a staged one.
func TestHostClassVersionsReadsTheNewestGoodRunOfEachClass(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var runs map[string]store.HostRun
	read := func() map[string]int64 {
		if err := worker.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) { runs, err = g.HostClassRuns(); return }); err != nil {
			t.Fatal(err)
		}
		got := map[string]int64{}
		for class, r := range runs {
			got[class] = r.Version
		}
		return got
	}
	f.clearRuns(t)
	if got := read(); len(got) != 0 {
		t.Fatalf("no run: %v", got)
	}
	f.putRun(t, "upgrade", "ok", base, `{"class":"panel","manifest_version":202611010000}`)
	f.putRun(t, "upgrade", "ok", base.Add(time.Hour), `{"class":"os","manifest_version":202611020000}`)
	f.putRun(t, "upgrade", "ok", base.Add(2*time.Hour), `{"class":"panel","manifest_version":202612010000}`)
	f.putRun(t, "upgrade", "failed", base.Add(3*time.Hour), `{"class":"panel","manifest_version":202612020000}`)
	f.putRun(t, "upgrade", "ok", base.Add(4*time.Hour), `{"class":"panel","manifest_version":202612030000,"nodes_only":true}`)
	f.putRun(t, "upgrade", "ok", base.Add(5*time.Hour), `{"class":"panel"}`)
	f.putRun(t, "upgrade", "running", base.Add(6*time.Hour), `{"class":"os","manifest_version":202612040000}`)
	f.putRun(t, "base", "ok", base.Add(7*time.Hour), `{"class":"panel","manifest_version":1}`)
	got := read()
	if len(got) != 2 || got["panel"] != 202612010000 || got["os"] != 202611020000 {
		t.Fatalf("got %v", got)
	}
	// The end of the run is what gives an offline class its age (update_stale): the finished_at of that very run.
	if !runs["panel"].FinishedAt.Equal(base.Add(2*time.Hour)) || !runs["os"].FinishedAt.Equal(base.Add(time.Hour)) {
		t.Errorf("the ends of the runs are %v and %v", runs["panel"].FinishedAt, runs["os"].FinishedAt)
	}
	// A rollback that ended ok is the newest good run of its class: the release in use is the older one again.
	f.putRun(t, "rollback", "ok", base.Add(8*time.Hour), `{"class":"panel","manifest_version":202611010000}`)
	if got := read(); got["panel"] != 202611010000 {
		t.Errorf("after a rollback: %v", got)
	}
}

// C3-W22R3-1: the admin reads the newest panel run that judged the way back for the release in use, whatever newer runs say or leave out.
// A run of another release, of class os, of another kind, with no judgement, or with an empty one is not it.
// Mutation: dropping the `to` condition returns the judgement of another release; dropping the class condition returns an os run's.
func TestOpsNewestJudgedPanelRun(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	f.clearRuns(t)
	f.putRun(t, "upgrade", "ok", base, `{"class":"panel","to":"26.11.0","rollback":"no_previous"}`)
	f.putRun(t, "upgrade", "ok", base.Add(time.Hour), `{"class":"panel","to":"26.12.0","rollback":"open","rollback_to":"26.11.0"}`)
	f.putRun(t, "upgrade", "ok", base.Add(2*time.Hour), `{"class":"panel","to":"26.12.0","install":true}`)
	f.putRun(t, "upgrade", "ok", base.Add(3*time.Hour), `{"class":"panel","to":"26.12.0","rollback":""}`)
	f.putRun(t, "upgrade", "ok", base.Add(4*time.Hour), `{"class":"os","to":"26.12.0","rollback":"open"}`)
	f.putRun(t, "upgrade", "failed", base.Add(5*time.Hour), `{"class":"panel","to":"27.1.0","rollback":"min_code"}`)
	f.putRun(t, "base", "ok", base.Add(6*time.Hour), `{"to":"26.12.0","rollback":"open"}`)
	if err := admin.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
		r, ok, err := g.OpsNewestJudgedPanelRun("26.12.0")
		if err != nil || !ok || !strings.Contains(string(r.Detail), `"rollback_to": "26.11.0"`) && !strings.Contains(string(r.Detail), `"rollback_to":"26.11.0"`) {
			t.Errorf("the judged run for 26.12.0 is %s, %v, %v", r.Detail, ok, err)
		}
		if r, ok, err := g.OpsNewestJudgedPanelRun("26.10.0"); ok || err != nil {
			t.Errorf("a release no run judged: %s, %v, %v", r.Detail, ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The restore's version switch writes a row of its own (hostops.SwitchReleaseForRestore, Rec set and RunID the restore's: kind rollback when the release goes
// down, class panel, manifest_version of the release now in use). It is the newest ok panel run, so the worker's fold sets the class row of T-360 to the
// release the restore runs under. Without that row (the state before the join, when the restore passed no recorder) the class row stays on the newer
// release for ever. The row is built by the same opsrec.UpgradeDetail the host tool uses, so the test reads what the host would send.
func TestHostClassVersionFollowsTheRestoreSwitch(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	panel := func() int64 {
		var runs map[string]store.HostRun
		if err := worker.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) { runs, err = g.HostClassRuns(); return }); err != nil {
			t.Fatal(err)
		}
		return runs["panel"].Version
	}
	detail := func(d opsrec.UpgradeDetail) string {
		b, err := json.Marshal(d.Map())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	f.clearRuns(t)
	f.putRun(t, "upgrade", "ok", base, detail(opsrec.UpgradeDetail{Class: "panel", From: "26.11.0", To: "26.12.0", ManifestVersion: 202612010000}))
	if got := panel(); got != 202612010000 {
		t.Fatalf("after the upgrade: %d", got)
	}
	// `restore full --release 26.11.0`: the switch row, written after the upgrade.
	f.putRun(t, "rollback", "ok", base.Add(time.Hour), detail(opsrec.UpgradeDetail{Class: "panel", From: "26.12.0", To: "26.11.0", ManifestVersion: 202611010000, Releases: []string{"26.11.0", "26.12.0"}}))
	if got := panel(); got != 202611010000 {
		t.Errorf("after the restore's switch the panel class row would read %d, not the release the restore runs under", got)
	}
	// The restore's own row (kind restore) says nothing of the release.
	f.putRun(t, "restore", "ok", base.Add(2*time.Hour), `{}`)
	if got := panel(); got != 202611010000 {
		t.Errorf("a restore row moved the class row to %d", got)
	}
}
