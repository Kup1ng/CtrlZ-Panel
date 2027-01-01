package hostcli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// The ops_runs row of `restore full` (p7-admin-ops 9.13 item 17, decided by 9.8 and 9.12). It cannot be written before the restored database is up, so
// the host tool records it after restore.json has finished_at. A record that cannot be sent waits in pending/ and is told on standard error; it never
// changes the exit code of a restore that finished.

func recordRestoreDone(ctx context.Context, e Env, cfg restore.Config, be *backup.Env) {
	st, err := restore.Load(restore.Path(cfg.Ops))
	if err != nil || st.FinishedAt == "" {
		return
	}
	// A restore.json written before RunID existed gets its id here and keeps it, so the repeat of this record is still the same row (C1R-8).
	if st.RunID == "" {
		st.RunID = uuid.NewString()
		if err := restore.Save(restore.Path(cfg.Ops), st); err != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full: the ops record was not made: restore.json could not be saved")
			return
		}
	}
	started, err1 := time.Parse(catalog.TimeLayout, st.StartedAt)
	finished, err2 := time.Parse(catalog.TimeLayout, st.FinishedAt)
	if err1 != nil || err2 != nil {
		return
	}
	baseOK, err := be.RecordRestore(ctx, st, started, finished)
	if !baseOK {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: the base after the restore was not taken; `backup run base` takes it, and the alert backup_base_late asks for it until it exists")
	}
	if err != nil {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: the ops record waits in pending/ until the admin container is up")
	}
}

func recordRestoreFailure(ctx context.Context, e Env, cfg restore.Config, be *backup.Env, started time.Time, runErr error) {
	step := 0
	if st, err := restore.Load(restore.Path(cfg.Ops)); err == nil {
		step = st.Step + 1
	}
	if err := be.RecordRestoreFailure(ctx, step, started, runErr); err != nil {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: the ops record of the failure waits in pending/ until the admin container is up")
	}
}

// shareRestoredRepo gives the server's repository to the pull account again (9.5). A restore that found no repository (the operator moved a
// doubtful one aside, then `--repo COPY`) makes a new one that is root's alone, and only `backup init` and `backup allow-pull` share a
// repository. It acts only where the off-site copy was set up on this server, which its authorized_keys says: a rebuilt server has no
// account until `backup allow-pull` makes one. It only looks the group up and never touches the account: one that the operator
// disabled must not work again after a restore (BACKUPFIX-S4-1). A failure is told and does not fail the restore.
func shareRestoredRepo(ctx context.Context, e Env, repo string) {
	d := e.backupDeps()
	home := d.PullHome
	if home == "" {
		home = backup.DefaultPullHome
	}
	if _, err := os.Lstat(filepath.Join(home, ".ssh", "authorized_keys")); err != nil {
		return
	}
	gid, err := d.PullGroup(ctx)
	if err == nil {
		err = backup.ShareRepo(repo, gid)
	}
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: the off-site pull account may not be able to read the repository (%v): run `backup allow-pull` again\n", err)
	}
}

// resumeFinished is `restore full --resume` on a restore.json that already has finished_at: the run was killed or lost its session between that and the ops
// record, so only the record is missing. Run would answer "finished already", and treating that as a failure would write a failed row beside a good restore with
// the advice to fix a cause there is none of (R3-5). The record is written under the id of restore.json, so a second call is an upsert of the same row.
func resumeFinished(ctx context.Context, e Env, cfg restore.Config, be *backup.Env) int {
	recordRestoreDone(ctx, e, cfg, be)
	fmt.Fprintln(e.Stdout, "the restore was finished already; its record is written now")
	return ExitOK
}

// printRestoreSummary is the last output of 9.6 step 10: what the restore revoked or held back, and what a person must still do. It reads restore.json and
// prints words and numbers only. The lines the replay printed above it (`replay:`, `difference:`, `restore_phones:`, `keys:`) say which rows.
func printRestoreSummary(e Env, st restore.State) {
	fmt.Fprintln(e.Stdout, "what the restore revoked or left out is printed above, in the lines that begin with replay:, difference: and restore_phones:")
	var todo []string
	// First, because it has to be done before the first node enrols: the set this restore placed, or a chain the owner doubted, carries
	// the hub's keys of the old server, and a node that enrols now pins them.
	if st.Secrets || st.Last != "" {
		todo = append(todo, "if the old server was stolen or broken into, run `sudo ctrlz rotate hub-identity` before any node enrols: the hub's TLS key, the node CA, the zone CA and the block page root key in use are the old server's, and a thief who read them can pose as the panel. A server that was only lost to a fault keeps them, and its nodes carry on")
	}
	if n := len(st.Rotate); n > 0 {
		todo = append(todo, fmt.Sprintf("%d Endpoints came back with a random identity and were not all rotated: run `ctrlz restore rotate-endpoint`", n))
	}
	if st.KeyLines > 0 {
		todo = append(todo, fmt.Sprintf("%d key lines were put back below the newest: finish each domain with `sudo ctrlz rekey DOMAIN`, which takes the old line out once no row names it (never by hand: `sudo ctrlz keys status` counts the rows that still need it)", st.KeyLines))
	}
	if st.Last != "" {
		// The anchor says the owner doubted the chain after it. The restore line and the new base are signed with the sign.key that was on the server, and a new
		// server got the same key from the secrets set (C1R-SEC-r1-3).
		// `rotate backup-sign` cannot shut the old key out: it introduces the new one by a line the old key signs (C1R-R2-5). `backup init --new`
		// starts a chain the old key never signs (9.4). It reads this server's own repository, which holds the --last line and this restore.
		todo = append(todo, "the restore ran with --last, so the catalog key may be in a thief's hands, and it still signs this chain; `rotate backup-sign` does not shut it out. Start a new repository under a new key now, on this server: `ctrlz backup init --new --verify-key FILE` with your verify.pub, without --last and --repo, since this server's repository holds your line and this restore. Then move the off-site machine to the new chain as that command says")
	}
	todo = append(todo,
		"settle each phone the restore listed under restore_phones with `ctrlz restore phone TENANT`",
		// The web server's volume is not in a backup and no step of a restore runs domain-apply, so a new server serves Caddy's own
		// authority until the hourly timer: an hour in which HSTS locks out a browser that knew the panel.
		"on a new server the web server shows a certificate of its own until the hourly run: once the panel and admin names point here, `sudo sh /opt/ctrlz/current/scripts/domain-apply.sh --certs-only` serves the issued or uploaded one at once",
		"the old data volume stays seven days: `ctrlz restore cleanup` removes it earlier",
		"the nodes compile their state again; they serve their last image meanwhile")
	// Said again at the end, where it is read: the old data volume is still there to compare with.
	if warn := restore.ShortOfTarget(st.To, st.LastCommit); warn != "" {
		todo = append([]string{warn}, todo...)
	}
	fmt.Fprintln(e.Stdout, "what a person must do:")
	for _, t := range todo {
		fmt.Fprintln(e.Stdout, "  - "+t)
	}
}
