package admincli

import (
	"context"
	"flag"
	"net/netip"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The notes of the upgrade commands (p7-admin-ops 10.9 item 9): `audit-note release.upgraded`, `release.rolled_back` and `os.upgraded`.
// The host writes them with no admin session. A release name that is no dotted decimal of the closed grammar is written as "none", not
// refused: the row says that an upgrade ran, which matters more than the name, and the host's own log holds the name.

type upgradeNote struct{ from, to, automatic, reboot *string }

// upgradeNoteFlags registers the flags of the upgrade notes on the flag set of audit-note. --to is also the flag of system.restore, and a flag set
// panics when a name is registered twice (the first run of audit-note did, "flag redefined: to"), so the one registered by restoreNoteFlags is
// handed in and shared: the two notes never read it for the same action.
func upgradeNoteFlags(fs *flag.FlagSet, to *string) *upgradeNote {
	return &upgradeNote{
		from:      fs.String("from", "", "release.upgraded, release.rolled_back: the release that was in use"),
		to:        to,
		automatic: fs.String("automatic", "", "release.rolled_back: true when a failed upgrade went back by itself"),
		reboot:    fs.String("reboot_required", "", "os.upgraded: true when the set wants a reboot"),
	}
}

func isUpgradeNote(action string) bool {
	return action == "release.upgraded" || action == "release.rolled_back" || action == "os.upgraded"
}

// boolWord reads the two words the host sends; anything else is a usage error, so a typo is not written as false.
func boolWord(name, v string) (bool, error) {
	switch v {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, usageErr("--%s is true or false", name)
}

func (f *upgradeNote) event(action string) (audit.AdminEvent, error) {
	rel := func(s string) audit.ReleaseName { r, _ := audit.ParseReleaseName(s); return r }
	switch action {
	case "release.upgraded":
		return audit.ReleaseUpgraded{From: rel(*f.from), To: rel(*f.to)}, nil
	case "release.rolled_back":
		auto, err := boolWord("automatic", *f.automatic)
		if err != nil {
			return nil, err
		}
		return audit.ReleaseRolledBack{From: rel(*f.from), To: rel(*f.to), Automatic: auto}, nil
	}
	reboot, err := boolWord("reboot_required", *f.reboot)
	if err != nil {
		return nil, err
	}
	return audit.OSUpgraded{RebootRequired: reboot}, nil
}

func runUpgradeNote(ctx context.Context, env Env, action string, f *upgradeNote) error {
	ev, err := f.event(action)
	if err != nil {
		return err
	}
	return withTools(ctx, env, func(t *Tools) error {
		return t.Store.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			_, err := audit.Admin(g, env.Now(), uuid.Nil, netip.Addr{}, ev)
			return err
		})
	})
}
