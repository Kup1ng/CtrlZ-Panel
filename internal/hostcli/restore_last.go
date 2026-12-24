package hostcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// parseLast reads `--last LINE:HASH` (p7-admin-ops 9.4): the newest catalog line the owner trusts, taken from the off-site copy. "" is no anchor. After a
// server compromise the thief holds sign.key, and a signed `secrets` line made with it is encrypted to the public recipients, so nothing but this anchor tells
// a restore where the owner's chain ends: the verified chain stops at the line, the secrets object is the newest up to it, and a forged line after it is
// never read (13.4 item 2).
func parseLast(v string) (*catalog.Anchor, error) {
	if v == "" {
		return nil, nil
	}
	n, h, ok := strings.Cut(v, ":")
	num, err := strconv.ParseInt(n, 10, 64)
	if !ok || err != nil || num < 1 || len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
		return nil, errors.New("--last takes LINE:HASH, a line number and the 64 hex characters of its hash")
	}
	return &catalog.Anchor{N: num, Hash: h}, nil
}

// formatLast is the text form of an anchor, the one restore.json keeps (State.Last) and parseLast reads back; "" is no anchor.
func formatLast(a *catalog.Anchor) string {
	if a == nil {
		return ""
	}
	return strconv.FormatInt(a.N, 10) + ":" + a.Hash
}

// resumeAnchor says which anchor a `restore full --resume` reads the chain with. The anchor of the run is the one restore.json holds: a resume typed
// without --last must not verify the whole chain, because a `secrets` line signed with a stolen sign.key after the anchor would then verify and be
// the newest set (13.4 item 2). A --last typed again must be the same one; a different one, or one on a run that had none, is refused, since the
// plan and the steps already done were made from the other chain.
func resumeAnchor(held string, given *catalog.Anchor) (*catalog.Anchor, error) {
	if g := formatLast(given); g != "" && g != held {
		if held == "" {
			// Also the case of a restore.json written before the anchor was kept in it (R6-7): its run may have been started with --last, and the file cannot say.
			return nil, errors.New("--last is given to a restore whose restore.json holds no anchor: it was started without one, or by a version that did not keep it there. The plan and the steps already done were made from the whole chain, so a resume cannot narrow it. Before step 3 run `restore abort` and start again with --last; after it, resume without --last, or finish by hand")
		}
		return nil, errors.New("--last differs from the anchor this restore was started with (restore.json holds it); a resume reads the same chain, so leave --last out or give the same one")
	}
	a, err := parseLast(held)
	if err != nil {
		return nil, errors.New("restore.json holds a bad --last anchor")
	}
	return a, nil
}

// anchorRepoProblem is the refusal of a fresh `restore full --last` whose catalog writer would sign on top of lines that the anchor declared untrusted
// (C1R-SEC-r1-3). The restore line, its carried copies and the base after the restore are appended to the repository of this server. Appended to the very
// repository that was read, that is a chain with the lines after the anchor still in it: a `restore` line or a `key` line that a thief signed with the stolen
// sign.key would then sit inside the chain every later verify trusts, and a key line that names a key only the thief holds makes every writer refuse at step 10,
// after the data moved. Appended to a repository of this server that has its own chain, it is a chain this run never verified. Either way the way out is
// the one that needs no extra code: move the repository aside and give it back as --repo, so that the restore seeds a new one cut at the anchor (before step 3).
// verifiedRepo is where the chain was read, serverRepo where the writer appends, ignored the number of lines after the anchor.
func anchorRepoProblem(verifiedRepo, serverRepo string, ignored int) error {
	if filepath.Clean(verifiedRepo) == filepath.Clean(serverRepo) {
		if ignored > 0 {
			return fmt.Errorf("the repository holds %d lines after --last, and the restore would sign its own lines on top of them: move the directory %s aside (a new name beside it) and run again with --repo naming the moved directory, so the restore seeds the repository of this server with the copy cut at the anchor before step 3 drains the WAL", ignored, serverRepo)
		}
		return nil
	}
	own, err := restore.HoldsOwnCatalog(serverRepo)
	if err != nil {
		return err
	}
	if own {
		return fmt.Errorf("the repository of this server (%s) holds a catalog of its own that this run did not verify, and the restore would sign its lines on top of it: move the directory aside (it must not exist afterwards; emptying it is not enough, because the per-minute WAL run would start a chain in it again) and give the moved directory as --repo, so that the restore seeds a new one cut at --last (before step 3)", serverRepo)
	}
	return nil
}

// laterRestoreProblem is the refusal of a fresh `restore full --repo` when the repository of this server records a restore that the chain of --repo
// does not (BACKUPFIX-C1-2). That is the second restore of a new server given the same copy again, or any restore from a copy made before one.
// --resume is not judged: the restore line of the run it goes on with is such a line. Both ways on are told (BACKUPFIX-S2-2): merging moves the
// trust back to this server's files, which is wrong after a break-in and useless when they are damaged. Moving the repository aside passes this
// check, but a live database that records the restore fails the audit check of step 8, since the chain of --repo has no line for it; the message
// says so, because nothing here reads the database's rows.
func laterRestoreProblem(serverRepo string, verified []catalog.Line) error {
	n, err := restore.RestoresNotIn(serverRepo, verified)
	if err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	return fmt.Errorf("the repository of this server (%s) records %d restore(s) that the backups in --repo do not have: a restore from --repo would take a timeline this server has used, and its WAL would collide with what is here. If an earlier restore of this server wrote that repository and you trust the server, copy into it what it lacks from that directory (sudo cp -r --update=none DIR/. %s/) and run this restore without --repo. If that restore was run with --repo and --last after a break-in, copy only the backups and not the catalog files, as the compromise page shows, and run without --repo. If the server or its repository is not trusted or is damaged, do not merge, since the copy keeps every file the server has: move %s aside, so that nothing is left at that path, and run again with --repo DIR, adding --last LINE:HASH when a break-in is possible; the restore then builds a new repository from DIR. That last way needs a database that does not record that restore, such as a new one: with one that does, the run stops at step 8, after the data moved", serverRepo, n, serverRepo, serverRepo)
}

// ownDatabaseOf says whether the live database is the system's own, for the preflight of 9.7: the host answers it when it can (restore.DatabaseOwner), and a host
// that cannot has no database whose state the facts are read from.
func ownDatabaseOf(ctx context.Context, h restore.Host) func() bool {
	o, ok := h.(restore.DatabaseOwner)
	if !ok {
		return func() bool { return false }
	}
	return func() bool { return o.OwnDatabase(ctx) }
}

// factsSourceProblem is the refusal of a restore to a time on a server that has no database of this system to take the facts from (9.7): a new server (no data
// directory, or the fresh cluster `install --restore` made, which has another system identifier) and a database that does not answer. Step 8 needs those facts for
// a point in time, and the scratch recovery that would take them from the archived WAL is not built, so the run would extract, recover and verify and then stop at
// step 8 on every resume, with `restore abort` refused from step 3 on (C1R-R3-1). A restore to the end of the WAL needs no facts from elsewhere: the restored state is
// the newest one. A second restore with --to then takes its facts from that restored database, which is the way the message and the restore guide give
// (scripts/compose-restore-e2e.sh runs it). A host that cannot say (it is not a restore.DatabaseOwner) is not judged here. "" is no problem.
func factsSourceProblem(ctx context.Context, h restore.Host, p restore.Plan) string {
	if p.Target.IsZero() {
		return ""
	}
	o, ok := h.(restore.DatabaseOwner)
	if !ok || o.OwnDatabase(ctx) {
		return ""
	}
	return "a restore to a time needs the facts of the newest state, and this server has no database of this system to take them from (a new server, a database of another system, or one that does not answer); the scratch recovery that would take them from the archived WAL is not built. First restore to the end of the WAL (leave out --to), then run this restore with --to again: the restored database gives the facts. On a server whose backups are a copy from elsewhere, put the whole copy, objects included, into /var/backups/ctrlz/repo first and give neither restore --repo; after a break-in (--last), the compromise page has the steps. Or start the database of this system and run again (the restore guide has the steps)"
}

// sayAnchor tells what --last left out of the chain: lines after it, and objects in the repository that only such lines name. Neither is read.
func sayAnchor(w io.Writer, anchor *catalog.Anchor, rep backup.VerifyReport) {
	if anchor == nil || rep.Chain == nil {
		return
	}
	fmt.Fprintf(w, "--last: %d lines after line %d and %d objects that only they name were left out and are not read\n", rep.Chain.Ignored, anchor.N, rep.AfterAnchor)
}
