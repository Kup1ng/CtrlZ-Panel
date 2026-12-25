package hostops

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// AbandonUpgrade closes a run of `ctrlz upgrade` or `ctrlz rollback` that cannot go on (C3-R3-2): an open run whose link was moved by
// something else (`restore full --release`, a hand edit), or whose release is no longer kept, is refused by every other command while it
// stays open (a different file, `ctrlz rollback`, the same file with link_moved or from_not_kept), and nothing else ended it, so the operator
// had to delete /var/lib/ctrlz-ops/upgrade.json by hand. It ends the run as failed with the word "abandoned", records that, takes the
// staged release of an upgrade out again unless it is the one in use, and changes nothing else: the stack, the link and versions.json stay as
// they are, and the lines say what is in use.
//
// The confirmation is the caller's. The restore of 9.6 calls this too, when it finds an open run, so that a restore leaves no run behind
// that names a link it has just moved.
//
// It returns UpgradeOK when the run was closed or there was none to close.
func AbandonUpgrade(ctx context.Context, env UpgradeEnv) int {
	return AbandonUpgradeKeeping(ctx, env, "")
}

// AbandonUpgradeKeeping is AbandonUpgrade that leaves the staged release named keep where it is. The restore of 9.6 step 4 passes the release it is
// about to switch to: an open upgrade whose target is that very release (a run that failed before the link moved) would otherwise have its staged
// copy removed one call before the switch, and the switch would then refuse a release that is not kept, with the data already moved aside and
// no command left that can put the release back (J1, JOIN-SEC-1).
func AbandonUpgradeKeeping(ctx context.Context, env UpgradeEnv, keep string) int {
	st, err := env.State.Read()
	if err != nil {
		env.say("upgrade: %v", err)
		return UpgradeFailed
	}
	if st == nil || st.Ended {
		env.say("upgrade: no run is open; nothing to abandon")
		return UpgradeOK
	}
	// A unit that waits between two tries goes first, so that it does not come back for a run that is closing.
	if env.Unit != nil {
		if err := env.Unit.Stop(ctx); err != nil {
			env.say("upgrade: warning: the unit of the run could not be stopped (%v); it finds the run closed and ends", err)
		}
	}
	cur, _ := env.Tree.Current()
	// A rollback after this reads the closed state: what a boot may have done goes into it first.
	env.noteBoot(st, cur)
	env.say("upgrade: closing the open %s of release %s to %s (step state kept in the record); release %s is in use", st.Kind, st.From, st.To, cur)
	r := &upgradeRun{env: env, st: st, started: st.started()}
	if err := r.closeRun(ctx, "abandoned", keep); err != nil {
		env.say("upgrade: upgrade.json could not be written: %v", err)
		return UpgradeFailed
	}
	if cur == st.To && st.Kind == string(opsrec.KindUpgrade) {
		env.say("upgrade: the panel runs release %s, which that run did not finish; look at it, and `ctrlz rollback` is open when it is not well", cur)
		if !st.touchedSchema() {
			// The rollback reads this from upgrade.json: it leaves out the migrate of the release being left and puts the link back
			// (C3-SEC-W22-1).
			env.say("upgrade: that run never started its migrate, so `ctrlz rollback` only moves the link back to release %s when the floor of the schema can be read", st.From)
		}
	}
	env.say("upgrade: the run is closed; another `ctrlz upgrade FILE` or `ctrlz rollback` can start")
	return UpgradeOK
}

// closeRun ends an open run where it stands, as failed with the word: the record, the staged release of an upgrade (unless it is the one
// in use or keep), and the audit note the change of release owes. The stack, the link and versions.json are left as they are. It is what
// --abandon does, and what the unit does with a run that no other try can finish (10.11.4).
func (r *upgradeRun) closeRun(ctx context.Context, word, keep string) error {
	env, st := r.env, r.st
	cur, _ := env.Tree.Current()
	// The release change is claimed in the audit log only when the link names the release the run moved to; a link that something else moved
	// says nothing about this run.
	if cur != st.To {
		st.SwitchedAt = ""
	}
	st.Ended, st.State, st.Exit = true, "failed", UpgradeFailed
	st.RollingBack = ""
	st.Error = word
	if err := env.State.Write(st); err != nil {
		return err
	}
	r.recordEnd(ctx, opsrec.StateFailed)
	if st.Kind == string(opsrec.KindUpgrade) && st.To != "" && st.To != keep {
		if k, err := env.Tree.Read(st.To); err == nil {
			env.Tree.Unstage(k)
		}
	}
	if code := r.writeNotes(ctx); code != UpgradeOK {
		env.say("upgrade: an audit note is waiting")
	}
	return nil
}
