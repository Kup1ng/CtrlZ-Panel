package hostcli

import (
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// A recovery reads one chain from one place. With `--repo DIR` or `--last` that is less than the repository of this server holds once step 3
// has drained the queue into it, and the drained lines are not fed to the recovery: they are outside what the operator said to trust. So a
// restore to the end of the WAL ends before them, which PostgreSQL does without an error, and the command has to say it (p7-admin-ops 9.6).
// It is not a case for --stale-facts: the facts come from the live database as of now, and that flag would release every active claim.

// recoveryLimit names what the recovery reads when that is not the server's own repository as the drain leaves it, or "".
func recoveryLimit(repo, serverRepo string, last *catalog.Anchor) string {
	other := repo != "" && filepath.Clean(repo) != filepath.Clean(serverRepo)
	switch {
	case other && last != nil:
		return fmt.Sprintf("the backups in %s up to catalog line %d", repo, last.N)
	case other:
		return "the backups in " + repo
	case last != nil:
		return fmt.Sprintf("the catalog up to line %d", last.N)
	}
	return ""
}

// sayRecoveryLimit is the warning printed with the plan, before the confirmation is asked for.
func sayRecoveryLimit(w io.Writer, limit, serverRepo string, to time.Time) {
	fmt.Fprintf(w, "warning: this recovery reads %s and nothing else. WAL of this server that is not in there, also what step 3 archives into %s, is not replayed: what was written after %s does not come back, except what the facts bring\n",
		limit, serverRepo, to.UTC().Format(catalog.TimeLayout))
}

// sayNotReplayed tells, after the drain, how much WAL of the server's repository the recovery leaves out. A count that cannot be made is
// told and stops nothing: the data has moved by now.
func sayNotReplayed(w io.Writer, serverRepo string, read []catalog.Line) {
	n, err := restore.SegmentsBeyond(serverRepo, read)
	switch {
	case err != nil:
		fmt.Fprintf(w, "the catalog of %s does not read, so the WAL that this recovery leaves out of it is not counted: %v\n", serverRepo, err)
	case n > 0:
		fmt.Fprintf(w, "%d WAL segment(s) in the repository of this server (%s) are later than the end of what this recovery reads: they are not replayed\n", n, serverRepo)
	}
}
