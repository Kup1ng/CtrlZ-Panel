package restore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// DefaultBackupScript is scripts/host-backup.sh of the release in use: every docker call of a restore is a verb of it, run by `sh`
// through the host tool's Runner (the repository lets no Go file name a container runtime).
const DefaultBackupScript = "/opt/ctrlz/current/scripts/host-backup.sh"

// Default places on the panel host (p6-ops 9, p7-admin-ops 9.2). The data directory of the PostgreSQL 18 image is below the volume
// `pgdata`, which Compose mounts at /var/lib/postgresql.
const (
	DefaultPGData   = "/var/lib/docker/volumes/ctrlz_pgdata/_data/18/docker"
	DefaultFeed     = "/run/ctrlz-walfeed"
	DefaultConfDir  = "/opt/ctrlz/current/deploy/compose/postgres"
	feedTmpfsBytes  = 2 << 30
	maxConfBytes    = 1 << 20
	promotionWaitIv = time.Second
)

// Psql is the facts.Scripter of the real host: the `psql` verb of host-backup.sh in the database ctrlz, the script on standard input
// (never on a command line, so it is in no process list).
type Psql struct {
	Run    hostops.Runner
	Script string
}

func (p Psql) script() string {
	if p.Script != "" {
		return p.Script
	}
	return DefaultBackupScript
}

// RunScript implements facts.Scripter. An error carries the exit code and the mark the script stopped at (ScriptError), never psql's own
// text, which may hold a row of the facts.
func (p Psql) RunScript(ctx context.Context, script string) (string, error) {
	out, err := hostops.RunStdinFacts(ctx, p.Run, strings.NewReader(script), "sh", p.script(), "psql")
	if err != nil {
		return "", scriptError("database", out, err)
	}
	return string(out), nil
}

// RealHost is the Host of a restore on a real panel server (p7-admin-ops 9.6). It owns no logic of the restore: the order of the steps, the
// state file and the refusals are Config's. It does the work on the machine, through verbs of host-backup.sh and a few file operations that
// it keeps inside the directories it was given, and it calls the replay of the facts (package facts).
type RealHost struct {
	Run    hostops.Runner
	Script string
	// PGData is the host path of the data directory, ConfDir the release's postgres configuration, Feed the tmpfs of the WAL feed, Ops the
	// directory of restore.json (/var/lib/ctrlz-ops).
	PGData, ConfDir, Feed, Ops string
	// PGUID is the postgres user of the image, which owns the data directory and the files of the new timeline's archive notice.
	PGUID int
	Now   func() time.Time
	// Drain runs the `wal` run until its queue is empty (step 3); the host tool wires it to backup.Env.WALRun, which this package cannot
	// import (backup imports restore).
	Drain func(ctx context.Context) error
	// ArchiveHistory seals the history file of the new timeline into the repository and gives it its `wal` line (step 7); the host tool
	// wires it to backup.Env.ArchiveHistory.
	ArchiveHistory func(ctx context.Context, name string, content []byte) error
	// SysID is the system identifier the catalog names: the live database is "the newest database there is" only when it has it.
	SysID string
	// Lines are the verified catalog lines, for the heads the restore line carries and the audit sequence.
	Lines []catalog.Line
	// Ask is given the differences of a closing-only replay and returns the typed answers `facts` or `restored`; nil means none are given.
	Ask func(diffs []string) (machines, domain string, err error)
	// AuditVerify runs `ctrlz-admin audit-verify` against the verified heads and restore lines; nil skips it.
	AuditVerify func(ctx context.Context) (ok bool, err error)
	// ClickHouse restores the set of the line step 9 chose (`--clickhouse`); nil refuses the flag.
	ClickHouse func(ctx context.Context, line catalog.Line) error
	// Out receives what the restore prints (counts, the Endpoints to rotate, masked phones); never a secret or a whole number.
	Out io.Writer
	// Poll is the pause between looks at the recovery container; a test sets it short.
	Poll time.Duration
	// MemAvailable measures the memory the feed tmpfs may take at step 5; nil reads /proc/meminfo.
	MemAvailable func() (uint64, error)

	// Container names the container of the scratch verbs ("" is the default scratch of a tenant restore): a rehearsal has one of its own.
	Container string

	// RehearsalScript is scripts/host-rehearsal.sh and RehearsalDir the root-only directory it works in ("" is the real one): a test points both elsewhere.
	RehearsalScript, RehearsalDir string

	// rpw are the passwords of this rehearsal's database roles, random for the run and wiped by SweepRehearsal.
	rpw map[string]secret.Bytes

	// chpw are the six ClickHouse passwords of the rehearsal's own ClickHouse (check 7 on a machine with no panel, rehearsalch.go), random for the run and wiped by
	// RehearsalCHStop and SweepRehearsal.
	chpw map[string]secret.Bytes

	// ImageOf, when set, answers the image of a Compose service from the staged release's own release.yml in place of the verbs that ask Compose (images.go, J4-D1).
	ImageOf ImageOfFunc

	// Releases are the calls into the install tree of package C3: the version switch of step 4, the closing of an open upgrade run, and the end test
	// of step 10 (release.go). hostcli wires them; a zero value has no switch and refuses `--release`.
	Releases ReleaseSeams

	// Secrets is where a `secrets` object is placed from and to (step 4, p7-admin-ops 9.13 item 17); a zero value is the real host.
	Secrets SecretsConfig

	keepPath, keepSHA   string
	keepNone, dbStopped bool
	pinned, pinnedSHA   string
	promotion           Promotion
}

func (h *RealHost) script() string {
	if h.Script != "" {
		return h.Script
	}
	return DefaultBackupScript
}

func (h *RealHost) now() time.Time { return appclock.Or(h.Now)() }

func (h *RealHost) pguid() int {
	if h.PGUID == 0 {
		return DefaultPGUID
	}
	return h.PGUID
}

func (h *RealHost) say(format string, a ...any) {
	if h.Out != nil {
		fmt.Fprintf(h.Out, format+"\n", a...)
	}
}

func (h *RealHost) verb(ctx context.Context, verb string, args ...string) (string, error) {
	out, err := h.Run.Run(ctx, "sh", append([]string{h.script(), verb}, args...)...)
	if err != nil {
		return "", fmt.Errorf("%s failed (%d)", verb, hostops.ExitCode(err))
	}
	return strings.TrimSpace(string(out)), nil
}

func (h *RealHost) psql() Psql { return Psql{Run: h.Run, Script: h.script()} }

// factsPrefix names the pinned files: facts-<random>.jsonl in the ops directory.
const factsPrefix, factsSuffix = "facts-", ".jsonl"

// removeFacts removes every pinned facts file of the ops directory but keep ("" keeps none): a restore that is killed leaves a file as secret as
// a base, and a repeated step 2 takes new facts (9.6 step 2). Nothing is removed before the replacement exists.
func (h *RealHost) removeFacts(keep string) error {
	ents, err := os.ReadDir(h.Ops)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		n := e.Name()
		if filepath.Join(h.Ops, n) != keep && strings.HasPrefix(n, factsPrefix) && strings.HasSuffix(n, factsSuffix) {
			errs = append(errs, facts.Remove(filepath.Join(h.Ops, n)))
		}
	}
	if keep == "" {
		h.pinned, h.pinnedSHA = "", ""
	}
	return errors.Join(errs...)
}

// PinnedFacts implements FactsPinner.
func (h *RealHost) PinnedFacts() (string, string) { return h.pinned, h.pinnedSHA }

// ResumeFacts implements FactsResumer: what the first step 2 decided, read from restore.json by a run that repeats the step.
func (h *RealHost) ResumeFacts(path, sum string, none, dbStopped bool) {
	h.keepPath, h.keepSHA, h.keepNone, h.dbStopped = path, sum, none, dbStopped
}

// keptFacts says whether the facts that restore.json names are still the pinned file: inside the ops directory, named as such a file is, and
// with the recorded hash. A file that fails any of these is not kept.
func (h *RealHost) keptFacts() bool {
	if h.keepPath == "" || filepath.Dir(h.keepPath) != filepath.Clean(h.Ops) {
		return false
	}
	n := filepath.Base(h.keepPath)
	if !strings.HasPrefix(n, factsPrefix) || !strings.HasSuffix(n, factsSuffix) {
		return false
	}
	return facts.Verify(h.keepPath, h.keepSHA) == nil
}

// StopServices is step 2: every service but postgres stops, then the facts are taken and pinned (9.7). A run that goes on before step 3
// has finished calls it again, so what happened in between counts. The facts come from the live database only when it is the system's own
// (its identifier is the catalog's): on a new server the live database is the fresh one `install --restore` made, and the newest state is
// the restored one itself.
//
// A repeat after step 3 has stopped postgres cannot ask it for anything. It then keeps what the first run decided: the pinned file, when the
// file is still there with its hash, or the finding that there are no facts to take. It never deletes the file before it knows what
// replaces it, since without the facts a restore to a time stops at step 8 with the old data already moved (C1-r1-1).
func (h *RealHost) StopServices(ctx context.Context) error {
	if _, err := h.verb(ctx, "svc-stop"); err != nil {
		return err
	}
	ours, err := h.ownDatabase(ctx)
	if h.dbStopped && !ours {
		// Step 3 has recorded that the data was moved, so whatever answers now (nothing, or a fresh cluster that a service restart initialised
		// with a new system identifier) is not the state the facts were taken from. The first run's decision stands (C1-r2-2).
		switch {
		case h.keepNone:
			h.pinned, h.pinnedSHA = "", ""
			h.say("the live database is stopped or is not this system's and the first run found no state of this system to take facts from: none are taken")
			return nil
		case h.keptFacts():
			h.pinned, h.pinnedSHA = h.keepPath, h.keepSHA
			h.say("the live database is stopped or is not this system's: the facts of the first run are kept")
			return nil
		}
		return errors.New("the live database is stopped or is not this system's and the pinned facts of the first run are missing or changed, so they cannot be taken again: the old data is under the pre-restore name in restore.json")
	}
	if err != nil && h.noDataDirectory() {
		// `install --restore` leaves no cluster: it skips the stack, so Compose never made the pgdata volume or the data directory in it, and
		// no postgres container exists to answer. There is nothing to take facts from and nothing to lose, which is the new server this command
		// exists for (C1R-R2-1). A database that does not answer while a data directory exists is another case, below.
		if err := h.removeFacts(""); err != nil {
			return err
		}
		h.say("there is no database on this server yet (a new server): the facts need a scratch recovery or the old volume, and there is no live state to replay")
		return nil
	}
	if err != nil {
		// A database that does not answer is a system that is stopped already: the old volume holds the newest state (9.7), and recovering
		// it in a container is not built here, so the run stops before anything is moved. A database that cannot be started is restored as
		// on a new server once the operator has moved its directory aside, so the text names that directory.
		return fmt.Errorf("the live database does not answer, so the facts cannot be taken. If it cannot be started, stop postgres, move %s aside (keep it) and restore to the end of the WAL, as the restore guide says: %w", h.PGData, err)
	}
	if !ours {
		if err := h.removeFacts(""); err != nil {
			return err
		}
		h.say("the live database is not this system's (a new server): the facts need a scratch recovery or the old volume, and there is no live state to replay")
		return nil
	}
	f, err := facts.Take(ctx, h.psql())
	if err != nil {
		return err
	}
	path, sum, err := facts.Pin(h.Ops, f)
	if err != nil {
		return err
	}
	// The older files go only now that the new one is on disk.
	h.pinned, h.pinnedSHA = path, sum
	if err := h.removeFacts(path); err != nil {
		return err
	}
	for _, l := range f.LeftOut {
		h.say("facts: left out, the schema lacks it: %s", l)
	}
	return nil
}

// ownDatabase asks the live database for its system identifier and says whether it is the one the catalog names. err is the database not answering
// (stopped, or not there yet), which is not the same as a database of another system.
func (h *RealHost) ownDatabase(ctx context.Context) (bool, error) {
	out, err := h.psql().RunScript(ctx, "SELECT 'sysid|' || system_identifier FROM pg_control_system();\n")
	return err == nil && h.SysID != "" && strings.Contains(out, "sysid|"+h.SysID), err
}

// noDataDirectory says that the data directory is not there at all: a server whose stack has never run. Any other answer of the file system (a
// directory, a file, an error that is not "not found") means a cluster may exist, and the caller must not take it for a new server.
func (h *RealHost) noDataDirectory() bool {
	_, err := os.Lstat(h.PGData)
	return errors.Is(err, os.ErrNotExist)
}

// OwnDatabase implements DatabaseOwner: true only when the live database answers and has the system identifier of the catalog. A fresh cluster that
// `install --restore` made on a new server answers with another identifier, so it is not the newest state of this system (R6-1 of the C1R review).
func (h *RealHost) OwnDatabase(ctx context.Context) bool {
	ours, _ := h.ownDatabase(ctx)
	return ours
}

// DrainWAL is step 3's first half: postgres stops, then the `wal` run repeats until its queue is empty, so the repository holds every segment
// and history file of the old timeline.
func (h *RealHost) DrainWAL(ctx context.Context) error {
	if _, err := h.verb(ctx, "pg-stop"); err != nil {
		return err
	}
	// A new server has no data directory and so no queue of the old timeline; the drain also needs sign.key, which arrives in step 4 (C1R-4).
	if _, err := os.Lstat(h.PGData); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if h.Drain == nil {
		return errors.New("no WAL drain is wired")
	}
	return h.Drain(ctx)
}

// PlanMoveAside names where the data directory goes: beside it, in the same volume, so the move is a rename and nothing is copied. "" when
// there is no data directory.
func (h *RealHost) PlanMoveAside(ctx context.Context) (string, error) {
	// The level above the data directory is inside the volume the postgres container writes (it is stopped by now). A link it left there would
	// make the move and the extraction after it work on a directory of the host, so it stops the run here, with nothing moved.
	if err := requireDir(filepath.Dir(h.PGData)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := os.Lstat(h.PGData); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return h.PGData + ".pre-restore-" + h.now().UTC().Format("20060102T150405Z"), nil
}

// MoveAsideData renames the data directory to name and nothing else. P7A5-r2-1: a resume that finds the fresh data directory in place (a
// service restart ran initdb) while the old data is under name is refused, with the two paths, and never merged or nested: a shell `mv data
// name` would put the fresh cluster inside the old one. A directory that is gone while name exists is a move that already happened.
func (h *RealHost) MoveAsideData(ctx context.Context, name string) error {
	if filepath.Dir(name) != filepath.Dir(h.PGData) || !strings.HasPrefix(filepath.Base(name), filepath.Base(h.PGData)+".pre-restore-") {
		return errors.New("the name for the old data is not beside the data directory")
	}
	_, dataErr := os.Lstat(h.PGData)
	_, nameErr := os.Lstat(name)
	dataThere, nameThere := dataErr == nil, nameErr == nil
	if dataErr != nil && !errors.Is(dataErr, os.ErrNotExist) {
		return dataErr
	}
	if nameErr != nil && !errors.Is(nameErr, os.ErrNotExist) {
		return nameErr
	}
	switch {
	case dataThere && nameThere:
		return fmt.Errorf("the old data is already under %s and a data directory is in place again at %s: decide by hand which one is the old data (a restore never merges them)", name, h.PGData)
	case !dataThere && nameThere:
		return nil
	case !dataThere && !nameThere:
		return fmt.Errorf("neither the data directory %s nor %s exists", h.PGData, name)
	}
	return os.Rename(h.PGData, name)
}

// DataDir and FeedDir are the host paths of the new data directory and of the WAL feed, and WorkDir that of the host's own plain copies.
func (h *RealHost) DataDir() string { return h.PGData }
func (h *RealHost) FeedDir() string { return h.Feed }
func (h *RealHost) WorkDir() string { return WorkDir(h.Ops) }

// InstallConfig replaces the four files of the data directory by the release's own (step 5), and makes the feed (a tmpfs of the host, 2 GiB,
// root-owned). The feed is made here because it must exist when Config.prepareFeed makes req/ and out/ in it, and the files in it must be
// there before the container starts: a Docker tmpfs volume exists only while a container mounts it (P7A5-r3-1).
func (h *RealHost) InstallConfig(ctx context.Context, dataDir string) error {
	if dataDir != h.PGData {
		return errors.New("the configuration goes to the data directory of the restore only")
	}
	for _, name := range []string{"postgresql.conf", "pg_hba.conf", "pg_ident.conf", "postgresql.auto.conf"} {
		b, err := os.ReadFile(filepath.Join(h.ConfDir, name))
		switch {
		case err == nil:
			if len(b) > maxConfBytes {
				return fmt.Errorf("%s of the release is over its size limit", name)
			}
		case errors.Is(err, os.ErrNotExist) && (name == "pg_ident.conf" || name == "postgresql.auto.conf"):
			// The release has no file of either name: an empty one replaces what the base brought, so no mapping and no setting of the old
			// system survives (a base taken under another release comes with that release's own).
			b = []byte("# ctrlz restore: the release has none\n")
		default:
			return err
		}
		tmp, err := os.CreateTemp(dataDir, ".conf-*")
		if err != nil {
			return err
		}
		_, err = tmp.Write(b)
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Chmod(tmp.Name(), 0o600)
		}
		if err == nil {
			err = os.Rename(tmp.Name(), filepath.Join(dataDir, name))
		}
		if err != nil {
			_ = os.Remove(tmp.Name())
			return err
		}
	}
	// Only a full restore makes the check: it has stopped the stack, so MemAvailable is what the tmpfs can have. A scratch recovery of `restore tenant` and
	// a rehearsal run beside the whole running stack, where MemAvailable is low on a healthy server and the feed holds at most the segments it prefetches, so
	// refusing there would refuse every tenant's request and every rehearsal (C1R-SEC-r2-2).
	if !h.isScratch() {
		if err := h.checkFeedMemory(ctx); err != nil {
			return err
		}
	}
	_, err := h.verb(ctx, "feed-create")
	return err
}

var (
	imageRe   = regexp.MustCompile(`^[0-9A-Za-z._:@/-]+$`)
	historyRe = regexp.MustCompile(`^([0-9A-F]{8})\.history$`)
)

// Recover is step 6: fetch.sh goes into the feed, the container starts with no network and no key, and the host answers its WAL requests
// until the server accepts writes. The new timeline is then read from its history file, the container is removed, the recovery settings
// are taken out of postgresql.auto.conf, and the history file is marked for archiving: with archive_mode off in the container PostgreSQL
// made no `.ready` for it, and a chain without it could never be restored through (9.6 step 6: "the new timeline is archived from here").
func (h *RealHost) Recover(ctx context.Context, rec Recovery, pump func(context.Context) error) (Promotion, error) {
	if err := h.putFetchScript(); err != nil {
		return Promotion{}, err
	}
	image, err := h.postgresImage(ctx)
	if err != nil {
		return Promotion{}, err
	}
	// A container of an earlier try is removed first: the name is fixed, so a second start would fail.
	if _, err := h.verb(ctx, "recover-stop"); err != nil {
		return Promotion{}, err
	}
	if _, err := h.verb(ctx, "recover-start", image, h.PGData, h.Feed); err != nil {
		return Promotion{}, err
	}
	stop := func() { _, _ = h.Run.Run(context.WithoutCancel(ctx), "sh", h.script(), "recover-stop") }
	poll := h.Poll
	if poll == 0 {
		poll = promotionWaitIv
	}
	for {
		if err := ctx.Err(); err != nil {
			stop()
			return Promotion{}, err
		}
		if err := pump(ctx); err != nil {
			stop()
			return Promotion{}, err
		}
		state, err := h.verb(ctx, "recover-state")
		if err != nil {
			stop()
			return Promotion{}, err
		}
		if strings.HasPrefix(state, "exited") || state == "none" {
			stop()
			return Promotion{}, fmt.Errorf("the recovery container ended before it promoted (%s)", state)
		}
		if p, err := h.verb(ctx, "recover-promoted"); err == nil && p == "t" {
			break
		}
		select {
		case <-ctx.Done():
			stop()
			return Promotion{}, ctx.Err()
		case <-time.After(poll):
		}
	}
	at := h.now()
	var last time.Time
	if !rec.Immediate && !rec.Target.IsZero() {
		last = h.lastCommit(ctx, rec.Target)
	}
	// Stopped, not killed: PostgreSQL ends its checkpoint, and the history file and the first segment of the new timeline are on disk.
	stop()
	pr, err := h.afterPromotion(rec, at)
	if err != nil {
		return Promotion{}, err
	}
	pr.LastCommit = last
	h.promotion = pr
	return pr, nil
}

// lastCommit is the time of the newest commit that the recovery to a time replayed, printed as it is learned. It is the check on step 1
// that does not rest on the catalog's own times: a clock that was wrong while the WAL was written stops a recovery early and without an
// error. The zero time means PostgreSQL did not say (or the release restored under is older than this verb), which stops nothing.
func (h *RealHost) lastCommit(ctx context.Context, target time.Time) time.Time {
	out, err := h.verb(ctx, "recover-last-commit")
	n, perr := strconv.ParseInt(out, 10, 64)
	if err != nil || perr != nil || n <= 0 {
		return time.Time{}
	}
	last := time.Unix(n, 0).UTC()
	h.say("the newest change that came back is of %s (the time asked: %s)", stamp(last), stamp(target))
	if warn := ShortOfTarget(stamp(target), stamp(last)); warn != "" {
		h.say("%s", warn)
	}
	return last
}

// shortOfTarget is how far before the time asked the newest change may be before the restore says so. A running server commits at least
// every five minutes (its status row, 9.4), so a longer silence is either a server that was down then or changes that did not come back.
const shortOfTarget = 15 * time.Minute

// ShortOfTarget is the warning of a restore to the time `to` whose newest replayed change is of `last`, or "". Both are restore.json's.
func ShortOfTarget(to, last string) string {
	t, terr := time.Parse(catalog.TimeLayout, to)
	l, lerr := time.Parse(catalog.TimeLayout, last)
	if terr != nil || lerr != nil || t.Sub(l) <= shortOfTarget {
		return ""
	}
	return fmt.Sprintf("WARNING: the newest change that came back is of %s, %d minutes before the time asked (%s). If the server was running between the two, changes are missing, which a clock that was wrong then can cause: compare the data before you delete the old data volume, or restore to the end of the WAL (leave out --to)",
		last, int(t.Sub(l)/time.Minute), to)
}

func (h *RealHost) putFetchScript() error {
	root, err := os.OpenRoot(h.Feed)
	if err != nil {
		return err
	}
	defer root.Close()
	// Written through the root so a link the container planted cannot redirect it; 0755 root-owned, so the container can run it and not change it.
	f, err := root.OpenFile("fetch.sh", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, err = f.Write(FetchScript())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return root.Chmod("fetch.sh", 0o755)
}

// afterPromotion reads the new timeline, takes the recovery settings away and queues the history file for the archive.
func (h *RealHost) afterPromotion(rec Recovery, at time.Time) (Promotion, error) {
	// The recovery container had this directory and ran over the content of a backup: it is read and written below an os.Root, so that no link it
	// holds sends root outside it.
	root, err := os.OpenRoot(h.PGData)
	if err != nil {
		return Promotion{}, err
	}
	defer root.Close()
	ents, err := fs.ReadDir(root.FS(), "pg_wal")
	if err != nil {
		return Promotion{}, err
	}
	best, name := 0, ""
	for _, e := range ents {
		if m := historyRe.FindStringSubmatch(e.Name()); m != nil {
			n, _ := strconv.ParseUint(m[1], 16, 32)
			if int(n) > best {
				best, name = int(n), e.Name()
			}
		}
	}
	if best <= rec.Timeline {
		return Promotion{}, fmt.Errorf("the server promoted but wrote no history file above timeline %d", rec.Timeline)
	}
	b, err := readDataFile(root, path.Join("pg_wal", name))
	if err != nil {
		return Promotion{}, err
	}
	fork := ""
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			fork = f[1] // the last line is the newest fork: where the new timeline left its parent
		}
	}
	if fork == "" {
		return Promotion{}, errors.New("the history file of the new timeline names no fork position")
	}
	if err := h.dropRecoverySettings(root); err != nil {
		return Promotion{}, err
	}
	// The archiver of the real server picks up `.ready` files at its start. Created by root, then given to the postgres user: a file that
	// the user cannot rename to `.done` would be archived again at every start.
	ready := path.Join("pg_wal", "archive_status", name+".ready")
	if err := root.MkdirAll(path.Dir(ready), 0o700); err != nil {
		return Promotion{}, err
	}
	// Exclusive: a marker that is there already (a run that goes on) is the marker.
	f, err := root.OpenFile(ready, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		err = f.Close()
	}
	if err != nil && !errors.Is(err, os.ErrExist) {
		return Promotion{}, err
	}
	if u := h.pguid(); u >= 0 {
		if err := root.Lchown(ready, u, u); err != nil {
			return Promotion{}, err
		}
	}
	return Promotion{At: at, Timeline: best, ForkLSN: fork}, nil
}

// maxDataFile bounds the text files of the data directory that a restore reads: a history file or postgresql.auto.conf.
const maxDataFile = 1 << 20

// readDataFile reads one of them below the data directory. PostgreSQL's containers write in there, so anything but a small regular file
// is refused: a FIFO would hang the restore and a sparse file would fill the memory of the host.
func readDataFile(root *os.Root, rel string) ([]byte, error) {
	fi, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxDataFile {
		return nil, fmt.Errorf("%s is not a small regular file", rel)
	}
	return root.ReadFile(rel)
}

// KeepHistory implements HistoryKeeper. The file is read from the data directory, where PostgreSQL keeps every history file, so a resume
// finds it as well as the run that made it.
func (h *RealHost) KeepHistory(ctx context.Context, timeline int) error {
	if h.ArchiveHistory == nil {
		return errors.New("no archive of the history file is wired")
	}
	root, err := os.OpenRoot(h.PGData)
	if err != nil {
		return err
	}
	defer root.Close()
	name := fmt.Sprintf("%08X.history", timeline)
	b, err := readDataFile(root, path.Join("pg_wal", name))
	if err != nil {
		return err
	}
	err = h.ArchiveHistory(ctx, name, b)
	if errors.Is(err, ErrHistoryNotKept) {
		h.say("WARNING: %v. A restore to a point after this one may not be possible from this repository: put right what this names (the recipients with `ctrlz backup recipients FILE`), then take a new base with `ctrlz backup run base`", err)
		return nil
	}
	return err
}

// dropRecoverySettings cuts the block step 5 appended (confMarker to the end) and removes recovery.signal if PostgreSQL left it. root is the data
// directory.
func (h *RealHost) dropRecoverySettings(root *os.Root) error {
	b, err := readDataFile(root, "postgresql.auto.conf")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if i := strings.Index(string(b), confMarker); i >= 0 {
		if err := writeRooted(root, "postgresql.auto.conf", b[:i], 0o600); err != nil {
			return err
		}
		if u := h.pguid(); u >= 0 {
			if err := root.Lchown("postgresql.auto.conf", u, u); err != nil {
				return err
			}
		}
	}
	if err := root.Remove("recovery.signal"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Verify is step 7: the real server starts on the recovered data, every login role gets its password from its secret file, the bootstrap
// repair and `migrate` (with its CheckReach) run, and the result must be on a timeline above the base's and at the base's migration level or
// above.
func (h *RealHost) Verify(ctx context.Context, base catalog.Line) error {
	for _, v := range []string{"pg-up", "set-passwords", "bootstrap-repair", "migrate"} {
		if _, err := h.verb(ctx, v); err != nil {
			return err
		}
	}
	out, err := h.psql().RunScript(ctx, "SELECT 'tl|' || timeline_id FROM pg_control_checkpoint();\nSELECT 'mig|' || coalesce(max(version_id), 0) FROM ctrlz.schema_migrations;\n")
	if err != nil {
		return err
	}
	var tl, mig int
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok {
			continue
		}
		n, _ := strconv.Atoi(v)
		switch k {
		case "tl":
			tl = n
		case "mig":
			mig = n
		}
	}
	if tl <= base.Timeline {
		return fmt.Errorf("the recovered server is on timeline %d, which is not above the base's %d", tl, base.Timeline)
	}
	if mig < base.Migration {
		return fmt.Errorf("the recovered schema is at migration %d, below the base's %d", mig, base.Migration)
	}
	return nil
}

// ReplayFacts is step 8: the facts replay (9.7), the audit sequence, the audit-verify, and the heads of the restore line. With no pinned facts
// (a new server) a restore to the end of the WAL is itself the newest state and replays nothing, but what it holds open is ended
// (facts.End); a restore to a time needs the facts, and without them it is refused rather than run with the restored state's own flags,
// damages and rotations left alone.
func (h *RealHost) ReplayFacts(ctx context.Context, st State) (Heads, error) {
	var heads Heads
	f := (*facts.Facts)(nil)
	if st.FactsFile != "" {
		var err error
		if f, err = facts.Load(st.FactsFile, st.FactsSHA256); err != nil {
			return heads, err
		}
	} else if st.To != "" {
		return heads, errors.New("a restore to a time on this server needs facts from a newer database, and none was taken")
	}
	opts := optionsOf(st.Flags)
	var rep facts.Report
	if f != nil {
		var err error
		if opts.ClosingOnly && h.Ask != nil {
			// Differences are printed and answered with one word; the dry run is the same script that ends in a rollback.
			dry, err := facts.Replay(ctx, h.psql(), f, withDry(opts))
			if err != nil {
				return heads, err
			}
			if len(dry.Diffs) > 0 {
				if opts.MachinesAnswer, opts.DomainAnswer, err = h.Ask(dry.Diffs); err != nil {
					return heads, err
				}
			}
		}
		if rep, err = facts.Replay(ctx, h.psql(), f, opts); err != nil {
			return heads, err
		}
		for _, c := range rep.Counts {
			h.say("replay: %s %d %s", c.Rule, c.N, c.Why)
		}
		for _, p := range rep.Phones {
			h.say("restore_phones: %s (an admin settles it with `ctrlz restore phone`)", p)
		}
		for _, d := range rep.Diffs {
			h.say("difference: %s", d)
		}
		for _, e := range rep.Rotate {
			heads.Rotate = append(heads.Rotate, e.Tenant+" "+e.ID)
		}
	} else {
		// No replay: the head is whatever the restored chain ends with.
		// The archive may end before the server was lost, and it then holds sessions that were revoked and claims that were released since:
		// they are ended here (T407-backup-C2). The rest of a flag has nothing to be held to, and an operator who typed it believes it was
		// applied (C1-r1-4), so the run says what was not.
		var err error
		if rep, err = facts.End(ctx, h.psql(), opts); err != nil {
			return heads, err
		}
		for _, c := range rep.Counts {
			h.say("no facts: %s %d", c.Rule, c.N)
		}
		h.sayUnreplayed(opts)
	}
	heads.HeadID = rep.HeadID
	// A catalog head above the chain the replay left is a cut: the lines name it, so audit-verify may accept it (9.7 Audit). The sequence then
	// continues above every id any catalog line names, so no id is used twice.
	maxID, cutID, cutHash := catalogAuditIDs(h.Lines)
	if cutID > rep.HeadID {
		heads.CutHeadID, heads.CutHeadHash = cutID, cutHash
	}
	if err := facts.SetAuditSequence(ctx, h.psql(), maxID); err != nil {
		return heads, err
	}
	if h.AuditVerify != nil {
		ok, err := h.AuditVerify(ctx)
		if err != nil {
			return heads, err
		}
		if !ok {
			return heads, errors.New("audit-verify does not accept the chain the replay left")
		}
	}
	// The log restart (9.8): the restored log is older than what the nodes hold (the newest database's own head, taken in step 2), so it is emptied and the compiler starts a new one above the floor. The
	// catalog's newest head line is a head of the log too, so the floor is above it.
	floor, err := facts.RestartLog(ctx, h.psql(), f, catalogConfigSeq(h.Lines), st.To)
	if err != nil {
		return heads, err
	}
	if n, _ := facts.NodesAhead(f, floor); n > 0 {
		h.say("log restart: %d nodes report an applied sequence above every head the restore knows; the floor ignores it", n)
	}
	h.say("log restart: the new log starts above %d", floor)
	n, err := h.restoreKeyLines(ctx, st.RunID)
	if err != nil {
		return heads, err
	}
	heads.KeyLines = n
	return heads, nil
}

// sayUnreplayed tells the operator of a restore with no facts what only a person can put back: the database is the archive's last state, and
// whatever was ended or narrowed after that is open again.
func (h *RealHost) sayUnreplayed(o facts.Options) {
	h.say("no facts were taken (a new server, or a database that could not be asked, restoring to the end of the WAL): nothing is replayed. Every session and one-time code was ended.")
	switch {
	case o.ClosingOnly || o.Stale:
		h.say("every active IP claim was released. The flags have nothing else to hold the restore to.")
	case o.Undelete:
		h.say("--undelete has nothing to apply and changed nothing.")
	}
	// Nodes first: a revoked one is active again with its certificate, and whoever holds its key is served every account's records.
	h.say("What changed after the last archived WAL is not in this database. First revoke again every node you revoked since then: until " +
		"you do, whoever holds its key can still connect to the hub.")
	h.say("Every waiting change of a phone number was ended as cancelled. Ask again for one that is still wanted.")
	h.say("Then repeat by hand what else ended or closed something since then: " +
		"changed passwords, removed passkeys and TOTP changes, disabled admins and users, suspensions and holds, locked profiles, " +
		"revoked invitations, API tokens and share links, removed addresses and DDNS hosts, deleted Endpoints and accounts, " +
		"cleared logs, shorter retention and stricter log levels.")
}

// catalogConfigSeq is the highest config_log.seq any head line of the catalog names.
func catalogConfigSeq(lines []catalog.Line) int64 {
	var top int64
	for _, l := range lines {
		if l.Kind == catalog.KindHead && l.Head != nil && l.Head.ConfigSeq > top {
			top = l.Head.ConfigSeq
		}
	}
	return top
}

func withDry(o facts.Options) facts.Options { o.DryRun = true; return o }

// optionsOf reads the flags that the command wrote into restore.json (`closing-only:mistake`, `undelete:mistake`, `stale-facts:mistake`).
func optionsOf(flags []string) facts.Options {
	var o facts.Options
	for _, f := range flags {
		switch name, _, _ := strings.Cut(f, ":"); name {
		case "closing-only":
			o.ClosingOnly = true
		case "undelete":
			o.Undelete = true
		case "stale-facts":
			o.Stale = true
		}
	}
	return o
}

func hasFlag(flags []string, want string) bool {
	for _, f := range flags {
		if name, _, _ := strings.Cut(f, ":"); name == want {
			return true
		}
	}
	return false
}

// catalogAuditIDs is the highest audit id any line names (head lines and the values of restore lines) and the newest head line's id and hash.
func catalogAuditIDs(lines []catalog.Line) (maxID, headID int64, headHash string) {
	for _, l := range lines {
		switch {
		case l.Kind == catalog.KindHead && l.Head != nil:
			if l.Head.AuditID > maxID {
				maxID = l.Head.AuditID
			}
			if l.Head.AuditID > headID {
				headID, headHash = l.Head.AuditID, l.Head.AuditHash
			}
		case l.Kind == catalog.KindRestore && l.Restore != nil:
			for _, id := range []int64{l.Restore.HeadID, l.Restore.CutHeadID} {
				if id > maxID {
					maxID = id
				}
			}
		}
	}
	return
}

// CHChooser is implemented by a Host that restores ClickHouse. Step 9 asks for the line before anything is truncated and saves its number in
// restore.json, so a resume restores the same set even when a newer one was written meanwhile, and the purge cutoff names the same time.
type CHChooser interface {
	ChooseCH(st State) (int64, error)
}

// ChooseCH implements CHChooser: the newest ClickHouse set at or before the target (the newest of all without one).
func (h *RealHost) ChooseCH(st State) (int64, error) {
	var to time.Time
	if st.To != "" {
		t, err := time.Parse(catalog.TimeLayout, st.To)
		if err != nil {
			return 0, errors.New("restore.json holds a target that does not read")
		}
		to = t
	}
	l, err := ChooseCHSet(h.Lines, to)
	return l.N, err
}

// RestoreOthers is step 9: ClickHouse is kept as it is, or with `--clickhouse` restored; then the purges that the restored database may have
// lost are opened again (9.6 step 9). The cutoff is one hour before the earlier of the base start and the time of the restored ClickHouse set:
// a purge that was masked between an older set and the base is not in the restored counts. The hours between the set and the stop are marked as gaps
// (chgap.go). The secrets set is placed in step 4, not here.
func (h *RealHost) RestoreOthers(ctx context.Context, st State) error {
	start, err := time.Parse(catalog.TimeLayout, baseStart(h.Lines, st.BaseLine))
	if err != nil {
		return errors.New("the base line has no start time, so the purges cannot be judged")
	}
	var chLine *catalog.Line
	if hasFlag(st.Flags, "clickhouse") {
		if h.ClickHouse == nil {
			return errors.New("--clickhouse was asked for and no ClickHouse restore is wired")
		}
		n := st.CHLine
		if n == 0 {
			var err error
			if n, err = h.ChooseCH(st); err != nil {
				return err
			}
		}
		l, ok := lineByN(h.Lines, n)
		if !ok || l.Kind != catalog.KindClickHouse {
			return errors.New("the ClickHouse line that restore.json names is not in the catalog")
		}
		until := start
		if st.Until != "" {
			if u, uerr := time.Parse(catalog.TimeLayout, st.Until); uerr == nil {
				until = u
			}
		}
		if err := CHSetFreshEnough(until, l); err != nil {
			return err
		}
		chLine = &l
		if _, err := h.verb(ctx, "ch-up"); err != nil {
			return err
		}
		// On a new server the ClickHouse volume is empty: no ctrlz table exists to compare the staged ones with, and the set restores no ctrlz_meta,
		// so the release's own analytics migrations make the tables first. Where the tables exist they change nothing (goose finds the ledger complete).
		if err := h.migrateAnalytics(ctx, st); err != nil {
			return err
		}
		if err := h.ClickHouse(ctx, l); err != nil {
			return err
		}
	} else if st.CHSwapBegun && st.CHLine != 0 {
		// The ClickHouse step was skipped after its swap had begun: some tables came from the set. The set's time still bounds the purge cutoff, so a
		// purge masked between the set and the base is reopened for the tables that attached (C1R-SEC-r3-2).
		l, ok := lineByN(h.Lines, st.CHLine)
		if !ok || l.Kind != catalog.KindClickHouse {
			return errors.New("the ClickHouse line that restore.json names is not in the catalog, so the purges cannot be judged")
		}
		chLine = &l
	}
	cut, err := PurgeCutoff(start, chLine)
	if err != nil {
		return err
	}
	script := reopenPurgesSQL(cut)
	if chLine != nil {
		gaps, err := analyticsGapSQL(*chLine, st.StoppedAt)
		if err != nil {
			return err
		}
		script += gaps
	}
	if _, err := h.psql().RunScript(ctx, script); err != nil {
		return err
	}
	if chLine != nil {
		h.say("analytics: the hours from about %s to %s are marked as not reported: the restored set does not hold them", chLine.Time, st.StoppedAt)
	}
	return nil
}

func baseStart(lines []catalog.Line, n int64) string {
	for _, l := range lines {
		if l.N == n && l.Kind == catalog.KindBase {
			return l.StartTime
		}
	}
	return ""
}

// reopenPurgesSQL builds the statement of 9.6 step 9 for the cutoff t (a time the host formatted itself; only digits and punctuation of one
// layout reach the text). Every analytics_purges row whose masked_at or done_at is NULL or later than t loses masked_at, done_at and
// applied_ts, unless another row of the same key is open or is reopened first (the unique index admits one open row a key), and each erased
// tenant without keep_analytics whose masking is NULL or later than t gets a new `account` purge. Floors are not touched.
//
// Every row that is not done loses applied_ts too, whatever its time. On an open retention purge it tells the janitor which DELETEs it has
// made, and a restored ClickHouse set may not hold their effect: the purge stays open for months and a stored floor does not move, so the
// janitor would find nothing to do and record as removed the rows that the set brought back. On a masked Clear or account purge that stays
// masked (an open row holds its key) it is the night that left nothing unrewritten (7.3), which says nothing about the restored set.
// Removing once more costs a mutation a table, and waiting once more 31 days.
func reopenPurgesSQL(t time.Time) string {
	ts := "'" + t.UTC().Format("2006-01-02 15:04:05+00") + "'::timestamptz"
	return `BEGIN;
UPDATE ctrlz.analytics_purges p SET masked_at = NULL, done_at = NULL, applied_ts = NULL
 WHERE p.masked_at IS NOT NULL AND (p.done_at IS NULL OR p.masked_at > ` + ts + ` OR p.done_at > ` + ts + `)
   AND NOT EXISTS (SELECT 1 FROM ctrlz.analytics_purges q
                    WHERE q.tenant_id = p.tenant_id AND q.endpoint_id IS NOT DISTINCT FROM p.endpoint_id AND q.scope = p.scope AND q.reason = p.reason AND q.id <> p.id
                      AND (q.masked_at IS NULL OR (q.id < p.id AND q.masked_at IS NOT NULL AND (q.done_at IS NULL OR q.masked_at > ` + ts + ` OR q.done_at > ` + ts + `))));
UPDATE ctrlz.analytics_purges SET applied_ts = NULL WHERE done_at IS NULL AND applied_ts IS NOT NULL;
INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason)
  SELECT e.tenant_id, NULL, 'all', now(), 'account' FROM ctrlz.account_erasures e
   WHERE e.undone_at IS NULL AND NOT e.keep_analytics AND (e.analytics_masked_at IS NULL OR e.analytics_masked_at > ` + ts + `)
  ON CONFLICT DO NOTHING;
COMMIT;
`
}

// StartServices is step 10's last half: the real stack starts, the pinned facts and the feed are removed. A restore that is aborted comes
// here too. Nothing is removed before the services are up, so a failed start leaves the facts for the run that goes on.
func (h *RealHost) StartServices(ctx context.Context) error {
	if _, err := h.Run.Run(ctx, "sh", h.hostCompose(), "up", "600"); err != nil {
		return fmt.Errorf("the services did not start (%d)", hostops.ExitCode(err))
	}
	_, ferr := h.verb(ctx, "feed-remove")
	return errors.Join(h.removeFacts(""), ferr)
}

func (h *RealHost) hostCompose() string {
	return filepath.Join(filepath.Dir(h.script()), "host-compose.sh")
}

// ReopenPurgesSQL is reopenPurgesSQL for the database test that runs the statement against the real schema of analytics_purges (13.4 item 3), whose partial
// unique index and grants are what the statement meets. The host tool itself calls only the unexported form.
func ReopenPurgesSQL(cut time.Time) string { return reopenPurgesSQL(cut) }

// DatabaseOwner is implemented by a Host that can say whether the live database is this system's own. The preflight of `restore full` judges the facts by
// the live database only then; on a new server, or when the database does not answer, the newest recoverable state is the end of the archived WAL.
type DatabaseOwner interface {
	OwnDatabase(ctx context.Context) bool
}

// migrateAnalytics runs the ClickHouse migrations of step 9. Under `--release N` the link names N, and a release built before the verb `migrate-analytics`
// existed has a host-backup.sh without it, so the call goes through the script the host tool embeds (the way the upgrade's verbs do), which takes only the
// release directory and runs the service that every release's Compose file has (J3). Without --release it is the verb of the release in use.
func (h *RealHost) migrateAnalytics(ctx context.Context, st State) error {
	if st.Release != "" && h.Releases.MigrateAnalytics != nil {
		if err := h.Releases.MigrateAnalytics(ctx); err != nil {
			return fmt.Errorf("migrate-analytics failed: %w", err)
		}
		return nil
	}
	_, err := h.verb(ctx, "migrate-analytics")
	return err
}
