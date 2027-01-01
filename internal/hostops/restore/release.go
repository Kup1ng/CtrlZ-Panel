package restore

import (
	"context"
	"errors"
	"fmt"
)

// ErrNotBuilt is what a seam answers when nothing is wired behind it (a Host that cannot do the work).
var ErrNotBuilt = errors.New("not built yet")

// ReleaseSwitch is what step 4 asks of the host for `restore full --release N` (p7-admin-ops 9.6 step 4).
type ReleaseSwitch struct {
	// Release is N, the kept release the restore runs under.
	Release string
	// BaseRelease is the release the chosen base was made under; N must not be older (a restore must not run older code on newer data).
	BaseRelease string
	// RunID is the id of this restore (restore.json run_id). The row that records the switch derives its id from it, so a resumed restore
	// sends the same row again and never adds one.
	RunID string
}

// ReleaseSwitcher is the version switch of `restore full --release N`: it moves the link of the install tree to the kept release, so the placing of
// secrets and the rest of the restore read that release's Compose file. The real one is hostops.SwitchReleaseForRestore (package C3), wired in
// hostcli. Nothing is stopped or started by it, and both calls are idempotent.
//
// CheckRelease is every refusal of SwitchRelease and changes nothing. It is asked at step 1, so a release that would be refused is known before any
// service stops, and again at the start of step 4, so that a refusal there happens before the open upgrade run is closed and before the link moves.
type ReleaseSwitcher interface {
	CheckRelease(ctx context.Context, sw ReleaseSwitch) error
	SwitchRelease(ctx context.Context, sw ReleaseSwitch) error
}

// UpgradeAbandoner is implemented by a Host that can close an open `ctrlz upgrade` or `ctrlz rollback` run (hostops.AbandonUpgrade, p7-admin-ops
// 10.9 as-built 14(b)). A restore replaces the database and may move the link, so a run that names either is left behind by it: every other
// command refuses while it stays open.
//
// keep is the release the restore is about to switch to ("" when it switches none): the staged copy of an upgrade that never finished must not be
// removed when it is that release (J1).
type UpgradeAbandoner interface {
	AbandonOpenUpgrade(ctx context.Context, keep string) error
}

// SwitchRowAsker is implemented by a Host that can say whether the switch will write its own ops_runs row (hostops.RestoreSwitch.RecordsSwitch). Asked
// once, before the first switch; the answer goes into restore.json (State.SwitchRow).
type SwitchRowAsker interface {
	SwitchWritesRow(ctx context.Context, sw ReleaseSwitch) (bool, error)
}

// InUseRecorder is implemented by a Host that can write the panel class row of the release in use (hostops.RecordRestoreInUse). Step 10 calls it for a
// restore whose switch wrote no row of its own, after the end test and before the restore is closed. Idempotent: the id derives from runID.
type InUseRecorder interface {
	RecordInUse(ctx context.Context, runID string) error
}

// ServiceChecker is implemented by a Host that runs the end test of 10.4 step 6 (hostops.CheckServices) on the stack a restore has started (9.6 step 10).
type ServiceChecker interface {
	CheckServices(ctx context.Context) error
}

func (c Config) releaseSwitch(s *State, p Plan) ReleaseSwitch {
	return ReleaseSwitch{Release: s.Release, BaseRelease: p.Base.Release, RunID: s.RunID}
}

// CheckRelease is step 1's question: would the switch to name be refused. An empty name is no switch. A Host without the seam is refused, so
// `--release` never runs a restore that cannot switch.
func (c Config) CheckRelease(ctx context.Context, name string, p Plan) error {
	if name == "" {
		return nil
	}
	sw, ok := c.Host.(ReleaseSwitcher)
	if !ok {
		return fmt.Errorf("--release %s: this host cannot switch the release: %w", name, ErrNotBuilt)
	}
	return sw.CheckRelease(ctx, ReleaseSwitch{Release: name, BaseRelease: p.Base.Release})
}

// prepareRelease is the first thing step 4 does. In this order: the switch is judged (a refusal changes nothing, not even the open upgrade run);
// the open upgrade or rollback run is closed; the link moves. A kill between any two of them is repeated whole by the resume, and each part is
// idempotent: a judged switch is judged again, a closed run is closed already, and a link on N is success.
func (c Config) prepareRelease(ctx context.Context, s *State, p Plan) error {
	var sw ReleaseSwitcher
	if s.Release != "" {
		var ok bool
		if sw, ok = c.Host.(ReleaseSwitcher); !ok {
			return fmt.Errorf("--release %s: the version switch: %w", s.Release, ErrNotBuilt)
		}
		if err := sw.CheckRelease(ctx, c.releaseSwitch(s, p)); err != nil {
			return err
		}
	}
	// A failure to close the run is told and does not stop a disaster recovery: the run only blocks the commands of an upgrade, and
	// `ctrlz upgrade --abandon` closes it afterwards.
	if a, ok := c.Host.(UpgradeAbandoner); ok {
		if err := a.AbandonOpenUpgrade(ctx, s.Release); err != nil && c.Out != nil {
			fmt.Fprintf(c.Out, "restore: an open upgrade or rollback run could not be closed (%v); run `ctrlz upgrade --abandon` after the restore\n", err)
		}
	}
	if sw == nil {
		return nil
	}
	// Asked once and kept, and saved before the link moves: a kill after the switch finds the answer and does not write a second row at step 10.
	if q, ok := c.Host.(SwitchRowAsker); ok && !s.SwitchRow {
		writes, err := q.SwitchWritesRow(ctx, c.releaseSwitch(s, p))
		if err != nil {
			return err
		}
		if writes {
			s.SwitchRow = true
			if err := Save(Path(c.Ops), *s); err != nil {
				return err
			}
		}
	}
	return sw.SwitchRelease(ctx, c.releaseSwitch(s, p))
}

// ReleaseSeams are the four calls of the real host into package C3 (hostops). They live in hostcli, which holds the root of trust, the install tree
// and the recorder; restore keeps no copy of any of them. A nil Check or Switch refuses `--release` (ErrNotBuilt); a nil Abandon or Services is a
// step that has nothing wired, which only a test leaves so.
type ReleaseSeams struct {
	Check  func(ctx context.Context, sw ReleaseSwitch) error
	Switch func(ctx context.Context, sw ReleaseSwitch) error
	// SwitchRow answers SwitchRowAsker and InUse is InUseRecorder; nil is a host that records nothing (a test).
	SwitchRow func(ctx context.Context, sw ReleaseSwitch) (bool, error)
	InUse     func(ctx context.Context, runID string) error
	// MigrateAnalytics runs the ClickHouse migrations of step 9 through the host tool's own script, for a restore under `--release` (J3).
	MigrateAnalytics func(ctx context.Context) error
	Abandon          func(ctx context.Context, keep string) error
	Services         func(ctx context.Context) error
}

// CheckRelease implements ReleaseSwitcher.
func (h *RealHost) CheckRelease(ctx context.Context, sw ReleaseSwitch) error {
	if h.Releases.Check == nil {
		return fmt.Errorf("--release %s: the version switch is not wired: %w", sw.Release, ErrNotBuilt)
	}
	return h.Releases.Check(ctx, sw)
}

// SwitchRelease implements ReleaseSwitcher.
func (h *RealHost) SwitchRelease(ctx context.Context, sw ReleaseSwitch) error {
	if h.Releases.Switch == nil {
		return fmt.Errorf("--release %s: the version switch is not wired: %w", sw.Release, ErrNotBuilt)
	}
	return h.Releases.Switch(ctx, sw)
}

// AbandonOpenUpgrade implements UpgradeAbandoner.
func (h *RealHost) AbandonOpenUpgrade(ctx context.Context, keep string) error {
	if h.Releases.Abandon == nil {
		return nil
	}
	return h.Releases.Abandon(ctx, keep)
}

// CheckServices implements ServiceChecker.
func (h *RealHost) CheckServices(ctx context.Context) error {
	if h.Releases.Services == nil {
		return nil
	}
	return h.Releases.Services(ctx)
}

// SwitchWritesRow implements SwitchRowAsker.
func (h *RealHost) SwitchWritesRow(ctx context.Context, sw ReleaseSwitch) (bool, error) {
	if h.Releases.SwitchRow == nil {
		return false, nil
	}
	return h.Releases.SwitchRow(ctx, sw)
}

// RecordInUse implements InUseRecorder.
func (h *RealHost) RecordInUse(ctx context.Context, runID string) error {
	if h.Releases.InUse == nil {
		return nil
	}
	return h.Releases.InUse(ctx, runID)
}
