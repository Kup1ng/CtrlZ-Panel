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
	st, err := env.State.Read()
	if err != nil {
		env.say("upgrade: %v", err)
		return UpgradeFailed
	}
	if st == nil || st.Ended {
		env.say("upgrade: no run is open; nothing to abandon")
		return UpgradeOK
	}
	cur, _ := env.Tree.Current()
	env.say("upgrade: closing the open %s of release %s to %s (step state kept in the record); release %s is in use", st.Kind, st.From, st.To, cur)
	// The release change is claimed in the audit log only when the link names the release the run moved to; a link that something else moved
	// says nothing about this run.
	if cur != st.To {
		st.SwitchedAt = ""
	}
	st.Ended, st.State = true, "failed"
	st.RollingBack = ""
	st.Error = "abandoned"
	if err := env.State.Write(st); err != nil {
		env.say("upgrade: upgrade.json could not be written: %v", err)
		return UpgradeFailed
	}
	r := &upgradeRun{env: env, st: st, started: st.started()}
	r.record(ctx, opsrec.StateFailed)
	if st.Kind == string(opsrec.KindUpgrade) && st.To != "" {
		if k, err := env.Tree.Read(st.To); err == nil {
			env.Tree.Unstage(k)
		}
	}
	if code := r.writeNotes(ctx); code != UpgradeOK {
		env.say("upgrade: an audit note is waiting")
	}
	if cur == st.To && st.Kind == string(opsrec.KindUpgrade) {
		env.say("upgrade: the panel runs release %s, which that run did not finish; look at it, and `ctrlz rollback` is open when it is not well", cur)
	}
	env.say("upgrade: the run is closed; another `ctrlz upgrade FILE` or `ctrlz rollback` can start")
	return UpgradeOK
}
