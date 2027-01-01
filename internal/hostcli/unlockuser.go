package hostcli

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
)

// runUnlockUser is `sudo ctrlz unlock-user TENANT` (p7-admin-ops 5.8, D64). The throttle keys of a tenant's users are MACs under auth_mac,
// which the admin service does not hold, so the clear is a console act of the api container; this is its door on the host. It writes
// `audit-note user.unlock` to the chained log first and stops if that fails (rule console-state-change-is-audited), then runs
// `ctrlz unlock-user TENANT` in the api container, which writes the tenant event throttle.cleared before it resets anything.
func runUnlockUser(ctx context.Context, e Env, args []string) int {
	if len(args) != 1 {
		return unlockUsage(e)
	}
	// The canonical text only, so what reaches the audit row and the container is the id and nothing a shell or a log could mistake.
	id, err := uuid.Parse(args[0])
	if err != nil || id == uuid.Nil || id.String() != args[0] {
		return unlockUsage(e)
	}
	return guarded(ctx, e, "unlock-user", false, func() int {
		d := e.backupDeps()
		rec := backup.AdminRecorder{Run: d.Run, Pending: filepath.Join(d.Paths.Ops, "pending")}
		if err := rec.NoteErr(ctx, "user.unlock", map[string]string{"tenant": id.String()}); err != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host unlock-user: the audit note was not written, so nothing was cleared (is the admin container up?)")
			return ExitFailed
		}
		out, err := d.Run.Run(ctx, "sh", rec.ScriptPath(), "unlock-user", id.String())
		if len(out) > 0 {
			fmt.Fprint(e.Stdout, string(out))
		}
		if err != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host unlock-user: the api container did not finish the clear; the audit note is written, run the command again")
			return ExitFailed
		}
		return ExitOK
	})
}

func unlockUsage(e Env) int {
	fmt.Fprintln(e.Stderr, "usage: ctrlz-host unlock-user TENANT-ID   clear the login throttle of a locked-out account (writes the audit note first)")
	return ExitUsage
}
