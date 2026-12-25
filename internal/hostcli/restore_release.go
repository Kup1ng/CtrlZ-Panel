package hostcli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The restore's calls into package C3 (p7-admin-ops 9.6 steps 4 and 10, 10.9): the version switch of `restore full --release N`, the closing of an open
// upgrade run, and the end test of the stack. This file only wires them; the work is hostops.SwitchReleaseForRestore, hostops.AbandonUpgrade and
// hostops.CheckServices, which the upgrade and the rollback run too, so a restore and an upgrade can not disagree about what a release may be.

// ReleaseDeps replace the real calls of the restore into the install tree. A nil field is the real one; a test replaces the one it looks at.
type ReleaseDeps struct {
	// Tree reads the install tree with the host's root of trust. It must carry the Root: without one every kept release is refused
	// (ReleaseTree.VerifyKept fails closed), and the restore must never be a way round that.
	Tree func() (hostops.ReleaseTree, error)
	// Check and Switch are hostops.CheckRestoreSwitch and hostops.SwitchReleaseForRestore.
	Check  func(hostops.RestoreSwitch) error
	Switch func(context.Context, hostops.RestoreSwitch) error
}

// restoreRecorder is the recorder of a restore: records go through a one-off admin container, since step 2 stopped the running one, and wait in
// pending/ while there is no database to take them. Every record of one restore (the switch, the closing of an upgrade run, the restore's own row)
// goes through it, so they are sent in order once the admin container is back.
func restoreRecorder(bd BackupDeps) backup.AdminRecorder {
	return backup.AdminRecorder{Run: bd.Run, Pending: filepath.Join(bd.Paths.Ops, "pending"), Oneoff: true}
}

func (d ReleaseDeps) tree(e Env) (hostops.ReleaseTree, error) {
	if d.Tree != nil {
		return d.Tree()
	}
	o := opsEnv(e)
	root, err := trust.ReadRootFile(filepath.Join(o.Paths.Trust, trust.RootFile))
	if err != nil {
		return hostops.ReleaseTree{}, errors.New("the root of trust cannot be read: is this host installed?")
	}
	return hostops.ReleaseTree{Opt: o.Paths.Opt, Trust: o.Paths.Trust, Root: root}, nil
}

// tellCutAnalytics warns when the restore ran the ClickHouse migrations of release cur while another release's migrate never ended. That
// run may have dropped a view and not made it again (p5-analytics 3.5), and an older release has no statement that does (J46-host1-4). The
// rollback finishes such a run; a restore does not, so it says what may be missing. A state that cannot be read is told by the step that
// closes the open run, not here.
func tellCutAnalytics(e Env, store hostops.UpgradeStateStore, cur string) {
	st, err := store.Read()
	if err != nil {
		return
	}
	if cut := st.CutMigration(); cut != "" && cut != cur {
		fmt.Fprintf(e.Stdout, "restore: the migration of release %s did not end and release %s cannot finish it: statistics views may be missing, and the queries answered until then are left out of those statistics\n", cut, cur)
		fmt.Fprintf(e.Stdout, "  run an upgrade to %s or a newer release to its end\n", cut)
	}
}

// wireReleaseSeams gives the real host the four calls of release.go. Wired whatever this command line says: a resume follows restore.json, which
// holds the release.
func wireReleaseSeams(rh *restore.RealHost, e Env, d ReleaseDeps, bd BackupDeps) {
	o := opsEnv(e)
	switchOf := func(sw restore.ReleaseSwitch) (hostops.RestoreSwitch, error) {
		tree, err := d.tree(e)
		if err != nil {
			return hostops.RestoreSwitch{}, err
		}
		return hostops.RestoreSwitch{
			Tree: tree, Release: sw.Release, BaseRelease: sw.BaseRelease, Compose: o.Compose, Out: e.Stdout, Now: e.Now,
			// The restore's own spooling recorder and its run id: the switch is an ops_runs row of the panel class (kind upgrade, or rollback when N is
			// below the release in use), which the worker's fold reads for the class row of T-360, and a resume sends the same row again (C3 F1).
			Rec: restoreRecorder(bd), RunID: sw.RunID,
		}, nil
	}
	rh.Releases = restore.ReleaseSeams{
		Check: func(_ context.Context, sw restore.ReleaseSwitch) error {
			in, err := switchOf(sw)
			if err != nil {
				return err
			}
			// The check never records: no row is made for a call that changes nothing.
			in.Rec, in.RunID = nil, ""
			if d.Check != nil {
				return d.Check(in)
			}
			return hostops.CheckRestoreSwitch(in)
		},
		Switch: func(ctx context.Context, sw restore.ReleaseSwitch) error {
			in, err := switchOf(sw)
			if err != nil {
				return err
			}
			if d.Switch != nil {
				return d.Switch(ctx, in)
			}
			return hostops.SwitchReleaseForRestore(ctx, in)
		},
		// Whether the switch will write its own row, asked before the first switch and kept in restore.json; step 10 writes the in-use row for a restore
		// whose switch wrote none (a restore with no --release, or with the link on N already), so the class row of T-360 names the release in use (J2).
		SwitchRow: func(_ context.Context, sw restore.ReleaseSwitch) (bool, error) {
			in, err := switchOf(sw)
			if err != nil {
				return false, err
			}
			return in.RecordsSwitch()
		},
		InUse: func(ctx context.Context, runID string) error {
			tree, err := d.tree(e)
			if err != nil {
				return err
			}
			return hostops.RecordRestoreInUse(ctx, hostops.RestoreSwitch{Tree: tree, Out: e.Stdout, Now: e.Now, Rec: restoreRecorder(bd), RunID: runID})
		},
		Abandon: func(ctx context.Context, keep string) error {
			// Read first, so a host with no open run (the usual one) needs neither the root of trust nor says anything.
			store := hostops.UpgradeStateStore{Dir: bd.Paths.Ops}
			st, err := store.Read()
			if err != nil {
				return err
			}
			if st == nil || st.Ended {
				return nil
			}
			set, err := restoreUpgradeEnv(e, bd)
			if err != nil {
				return err
			}
			if code := hostops.AbandonUpgradeKeeping(ctx, set, keep); code != hostops.UpgradeOK {
				return fmt.Errorf("the run could not be closed (%d)", code)
			}
			return nil
		},
		MigrateAnalytics: func(ctx context.Context) error {
			set, err := restoreUpgradeEnv(e, bd)
			if err != nil {
				return err
			}
			cur, err := hostops.ReleaseTree{Opt: o.Paths.Opt}.Current()
			if err != nil || cur == "" {
				return errors.New("the release in use cannot be read, so the ClickHouse migrations cannot run")
			}
			if err := set.Script.Do(ctx, "migrate-analytics", filepath.Join(o.Paths.Opt, "releases", cur)); err != nil {
				return err
			}
			tellCutAnalytics(e, hostops.UpgradeStateStore{Dir: bd.Paths.Ops}, cur)
			return nil
		},
		Services: func(ctx context.Context) error {
			set, err := restoreUpgradeEnv(e, bd)
			if err != nil {
				return err
			}
			// host-upgrade.sh takes a directory below releases/ and refuses the link itself, so the link is read: after `--release` it names N.
			cur, err := hostops.ReleaseTree{Opt: o.Paths.Opt}.Current()
			if err != nil || cur == "" {
				return errors.New("the release in use cannot be read, so the end test cannot be made")
			}
			return set.CheckStack(ctx, filepath.Join(o.Paths.Opt, "releases", cur))
		},
	}
}

// restoreUpgradeEnv is the seam set of `ctrlz upgrade` with the restore's own state directory and recorder, so the record of a run that the restore
// closes waits in pending/ like the restore's other records, and what it says goes where the restore's lines go.
func restoreUpgradeEnv(e Env, bd BackupDeps) (hostops.UpgradeEnv, error) {
	set, err := upgradeSeams(e)
	if err != nil {
		return hostops.UpgradeEnv{}, err
	}
	set.State = hostops.UpgradeStateStore{Dir: bd.Paths.Ops}
	set.Rec = restoreRecorder(bd)
	set.Out = e.Stdout
	return set, nil
}

// releaseFlagOK says whether v is a release name as the audit log and the install tree spell it.
func releaseFlagOK(v string) bool { return release.ValidName(v) }
