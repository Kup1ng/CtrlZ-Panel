package restore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// Host is everything a restore does outside this package: the services, the recovery container and the parts that belong to other
// packages. Each method is idempotent, since a restore killed in a step runs the step again.
type Host interface {
	// StopServices stops every service that writes to the database, and the database (steps 2 and 3).
	StopServices(ctx context.Context) error
	// DrainWAL runs the `wal` run until its queue is empty, with the database stopped, so the repository holds every segment and
	// history file of the old timeline (step 3). A point in time later on that timeline has no hole because of what was still queued.
	DrainWAL(ctx context.Context) error
	// PlanMoveAside names the place the data directory of the stopped system will be moved to, and "" when there is no data directory.
	// It moves nothing. The name is saved in restore.json before MoveAsideData runs, so a run killed between the move and the save of
	// the step still knows where the old data went, and `restore cleanup` can find it (P7A5-r4-2).
	PlanMoveAside(ctx context.Context) (string, error)
	// MoveAsideData moves the data directory of the stopped system to name, which PlanMoveAside gave. A directory that is gone while
	// name exists is a move that already happened, and answers nil. Nothing is deleted (step 3). The move is a rename and nothing
	// else (never copy then delete), so an error means the data directory was not touched, except that a rename which went through
	// and then failed in a later sync leaves the directory gone, which PlanMoveAside reports as "". Step 3 drops the saved name on
	// that promise, and only for a name it planned itself (P7A5-r1-1).
	// A resume calls it again with the saved name, and the data directory may be present again (a service restart ran initdb) while
	// name already exists. The real Host must then refuse with a clear error, and must never merge or move the fresh cluster into
	// name (a shell-style `mv data name` would put it inside the old data). It may instead move the fresh empty cluster aside under
	// a second name that it records; the owner then decides by hand (P7A5-r2-1).
	MoveAsideData(ctx context.Context, name string) error
	// DataDir is the host path of the new data directory, where the base is extracted (step 4).
	DataDir() string
	// WorkDir is the root-only directory of the host's own plain copies (restore.WorkDir): the tar an extraction reads is made there.
	WorkDir() string
	// FeedDir is the host path of the tmpfs the recovery container reads (step 5).
	FeedDir() string
	// InstallConfig replaces postgresql.auto.conf, postgresql.conf, pg_hba.conf and pg_ident.conf of the extracted data directory by the
	// release's own (step 5). A base taken under an older release comes with that release's archive_command and rules otherwise.
	InstallConfig(ctx context.Context, dataDir string) error
	// Recover starts the recovery container with the settings of rec, waits until PostgreSQL has promoted and returns the new
	// timeline and where it left its parent. It stops the container when ctx ends (step 6). The host calls pump now and then while it
	// waits: pump answers the requests of restore_command, since the identity is in this process and the container has no key (no
	// goroutine is needed, the waiting loop is the host's).
	Recover(ctx context.Context, rec Recovery, pump func(context.Context) error) (Promotion, error)
	// Verify checks the recovered database: the migration level the base line recorded, the table counts, and that recovery ended
	// at the timeline asked for (step 7).
	Verify(ctx context.Context, base catalog.Line) error
	// ReplayFacts is package C1's: it brings back what a restore may not undo (9.7) and runs the key lines of step 8. It answers the
	// values the restore line carries from the audit chain.
	ReplayFacts(ctx context.Context, st State) (Heads, error)
	// RestoreOthers restores ClickHouse and the secrets set to the point in time, when the catalog has them (step 9).
	RestoreOthers(ctx context.Context, st State) error
	// StartServices starts the services again (step 10) and runs the checks of 9.6.
	StartServices(ctx context.Context) error
}

// Promotion is what step 6 learned from the promoted server. Timeline is the NEW timeline (its history file names it) and ForkLSN is
// where it left the timeline that was restored: the restore line of 9.7 names the new timeline and its parent, and the next restore
// finds its path through them (choose.go pathOf). The first version of this seam returned no timeline, so the line named the timeline
// that was restored from, and a path through it would have been that timeline's own.
type Promotion struct {
	At       time.Time
	Timeline int
	ForkLSN  string
	// LastCommit is the newest commit the recovery to a time replayed; zero when the recovery had no time or PostgreSQL did not say.
	LastCommit time.Time
}

// FactsPinner is implemented by a Host that takes the facts of 9.7 in step 2. Run asks for the pinned file after the step so that
// restore.json carries its hash; the replay of step 8 reads the file back and refuses one whose hash differs.
type FactsPinner interface {
	PinnedFacts() (path, sha256hex string)
}

// FactsResumer is implemented by a Host that takes facts in step 2. Run calls it before a repeated step 2 with what the first one decided, so the
// repeat does not delete the pinned file or ask a stopped database for new facts (C1-r1-1).
type FactsResumer interface {
	ResumeFacts(path, sha256hex string, none, dbStopped bool)
}

// HistoryKeeper is implemented by a Host that puts the history file of the new timeline into the repository. Step 7 calls it before the real
// server starts, because that server may drop the file when archive_command hands it over: a new server has no `walarchive/.on` yet.
type HistoryKeeper interface {
	KeepHistory(ctx context.Context, timeline int) error
}

// ErrHistoryNotKept is the archive of a history file that no repeat can cure: the restore says so and goes on, since the data is restored
// and the panel is down until it ends.
var ErrHistoryNotKept = errors.New("restore: the history file of the new timeline cannot be kept")

// RestoreNoter is implemented by a Host that writes the `system.restore` row of the audit chain (9.7 Audit). Step 10 calls it after the signed
// `restore` line and before the services start; the state carries every value the row holds.
type RestoreNoter interface {
	NoteRestore(ctx context.Context, st State) error
}

// EndpointRotator is implemented by a Host that gives the Endpoints that the replay brought back a working identity (`ctrlz rotate-endpoint`
// in the api container, 9.9). It answers the entries it could not rotate, which Step 10 keeps in restore.json.
type EndpointRotator interface {
	RotateEndpoints(ctx context.Context, items []string, save func(left []string) error) (left []string, err error)
}

// PanelUnitEnabler is implemented by a Host that enables ctrlz-panel.service where `install --restore` left it written and disabled (9.6 step 10). It is called after
// the services are up and again on every run of step 10, so a repeat finds the unit enabled and does nothing.
type PanelUnitEnabler interface {
	EnablePanelUnit(ctx context.Context) error
}

// Heads are the audit values of the restore line (9.7): the head the replay left, and the catalog head above it when there is one.
type Heads struct {
	HeadID      int64
	CutHeadID   int64
	CutHeadHash string
	// Rotate names the Endpoints ("TENANT ID") that the replay gave a random identity: the owner rotates them in step 10 (9.9).
	Rotate []string
	// KeyLines is the number of kek_<domain> lines that step 8 put back (9.13 item 17).
	KeyLines int
}

// Config is one `restore full`.
type Config struct {
	Repo       string
	Ops        string
	Host       Host
	Identities seal.Identities
	Writer     *catalog.Writer
	// OpenWriter opens the catalog writer when step 10 first needs it (p7-admin-ops 9.6 step 4: on a new server sign.key arrives in step 4, so the
	// writer cannot be opened when the command starts). Writer, when set, wins; a test sets it.
	OpenWriter func() (*catalog.Writer, error)
	// ServerRepo is the repository of this server when --repo reads the catalog from elsewhere; step 4 copies the verified catalog files into it when
	// it has no line (9.4). Empty means Repo is the server's own.
	ServerRepo string
	// Release is `--release N`: the kept release the restore runs under. Start writes it into restore.json (State.Release) and a resume reads it
	// from there, so the switch of step 4 names the same release after a kill whatever the command line of the resume says.
	Release string
	// Last is the anchor `LINE:HASH` of --last. Start writes it into restore.json so that a resume reads the same chain (State.Last).
	Last string
	// From is the `--repo DIR` when that is not the server's own repository. Start writes it into restore.json (State.Repo).
	From string
	// Out is where step 4 tells what it left out of the catalog copy; nil is silent.
	Out io.Writer
	// NewRunID makes the id of the ops_runs row of this restore (9.13 item 17); nil leaves it empty and no row is written.
	NewRunID func() string
	Now      func() time.Time
	// Poll is the pause of the feeder between looks at req/ (0 means its default).
	Poll time.Duration
	// Reread answers the verified catalog as it is after the drain of step 3, which is what the feeder must read: the lines Run is given
	// were read before it, a segment that the drain archived has no line among them, the feeder would answer it `.none`, and a recovery to
	// the end of the WAL would end before it without an error. With `--repo DIR` or `--last` the recovery still reads DIR only, or up to the
	// anchor only: what the drain archived stays in the server's repository, which the command says before it is confirmed. nil keeps the
	// lines of Run (a scratch recovery drains nothing).
	Reread func(ctx context.Context) ([]catalog.Line, error)
	// PGUID is the user id the postgres process of the recovery container runs as. The data directory and the feed are given to it,
	// since the host extracts as root and the container drops every capability (P7A5-r1-12, r1-22). 0 means the image's 999; -1 leaves
	// ownership alone (a test that is not root).
	PGUID int
	// Chown replaces the Lchown of the data directory's files, for a test that is not root.
	Chown func(path string, uid, gid int) error
	// ScratchSpace refuses a scratch recovery whose base does not fit on the disk of the work directory; nil judges nothing. The host tool sets it.
	ScratchSpace func(work string, base catalog.Line) error
}

// DefaultPGUID is the postgres user of the official image.
const DefaultPGUID = 999

func (c Config) pguid() int {
	if c.PGUID == 0 {
		return DefaultPGUID
	}
	return c.PGUID
}

// Start does step 1 and records the open restore. It returns the plan, which the caller shows. The services are not touched yet, so a
// refusal here (no base, a hole in the WAL, a target in the gap) leaves the system running.
func (c Config) Start(ctx context.Context, in Inputs, flags []string) (Plan, error) {
	if prev, err := Load(Path(c.Ops)); err == nil {
		if prev.FinishedAt == "" {
			return Plan{}, errors.New("restore: a restore is recorded already; run `restore full --resume` or `restore abort`")
		}
		// A finished restore is history, and a second one may follow it (a point that was chosen wrongly is restored again). Its record
		// moves aside and keeps the name of its old data volume, which the cleanup and the nightly run still have to find. It moves only
		// after step 1 has chosen and checked everything, below, so a refusal leaves the record where it was.
	} else if !errors.Is(err, ErrNoRestore) {
		return Plan{}, err
	}
	p, err := Choose(in)
	if err != nil {
		return p, err
	}
	// Every hash is checked before anything stops (9.6 step 1): Choose read lines, and this reads the objects.
	if err := VerifyObjects(c.Repo, in.Lines, p); err != nil {
		return p, err
	}
	if prev, err := Load(Path(c.Ops)); err == nil {
		if err := archiveFinished(c.Ops, prev); err != nil {
			return p, err
		}
	}
	st := State{StartedAt: stamp(c.Now()), Step: 1, Timeline: p.Timeline, BaseName: p.Base.Name, BaseLine: p.Base.N, Point: p.Point, Flags: flags, Last: c.Last, Repo: c.From, Release: c.Release}
	if len(p.Needed) > 0 {
		st.WALEnd = p.Needed[len(p.Needed)-1]
	}
	if c.NewRunID != nil {
		st.RunID = c.NewRunID()
	}
	if !p.Target.IsZero() {
		st.To = stamp(p.Target)
	}
	st.Until = stamp(p.To)
	if !p.Target.IsZero() {
		st.Until = st.To
	}
	if len(p.Path) > 1 {
		st.Parent = p.Path[len(p.Path)-2].Timeline
	}
	return p, Save(Path(c.Ops), st)
}

// Run does the steps from the recorded one on. A step that fails leaves restore.json at the step before it, and the error says which.
func (c Config) Run(ctx context.Context, p Plan, lines []catalog.Line) error {
	st, err := Load(Path(c.Ops))
	if err != nil {
		return err
	}
	if st.FinishedAt != "" {
		return errors.New("restore: this restore is finished already")
	}
	if st.PutBack != "" {
		return errors.New("restore: this restore is being undone; finish that with `restore abort --put-data-back`")
	}
	// Every start removes the plain tar that a killed run left beside the data directory, whichever step it died in (13.2 X6).
	if _, err := SweepBaseTars(c.Host.WorkDir()); err != nil {
		return err
	}
	steps := []struct {
		n    int
		name string
		fn   func(context.Context, *State) error
	}{
		{2, "stop services", func(ctx context.Context, s *State) error {
			s.StoppedAt = stamp(c.Now())
			if r, ok := c.Host.(FactsResumer); ok {
				r.ResumeFacts(s.FactsFile, s.FactsSHA256, s.FactsNone, s.DBStopped)
			}
			if err := c.Host.StopServices(ctx); err != nil {
				return err
			}
			if fp, ok := c.Host.(FactsPinner); ok {
				s.FactsFile, s.FactsSHA256 = fp.PinnedFacts()
				s.FactsNone = s.FactsFile == ""
			}
			return nil
		}},
		{3, "drain the WAL and move the data aside", func(ctx context.Context, s *State) error {
			// Before postgres stops and before the drain writes its first line: the repository of this server must hold the verified catalog by then.
			if err := c.seedServerCatalog(lines); err != nil {
				return err
			}
			// Saved before postgres is told to stop: a repeated step 2 then knows that it cannot ask the database for facts.
			if !s.DBStopped {
				s.DBStopped = true
				if err := Save(Path(c.Ops), *s); err != nil {
					return err
				}
			}
			if err := c.Host.DrainWAL(ctx); err != nil {
				return err
			}
			planned := false        // true only for a name this run chose; a name from an earlier run may already have moved data
			if s.PreRestore == "" { // a second run keeps the name the first one saved
				d, err := c.Host.PlanMoveAside(ctx)
				if err != nil {
					return err
				}
				if d == "" { // nothing to move, so step 3 is done; like any finished step 3 it ends the right to abort
					return nil
				}
				// Saved before the move, not after: a kill between the two would leave the old data under a name nobody recorded. A
				// recorded name also means the move may have begun, which is what ends the right to `restore abort`.
				s.PreRestore = d
				planned = true
				if err := Save(Path(c.Ops), *s); err != nil {
					return err
				}
			}
			err := c.Host.MoveAsideData(ctx, s.PreRestore)
			if err == nil {
				return nil
			}
			// Only a name planned by this run is dropped, and only because a failed MoveAsideData moved nothing (the Host contract):
			// a name saved by an earlier run may belong to a move that went through, and a data directory that is present again (a
			// fresh initdb after a service restart) proves nothing about where the old data is (P7A5-r1-2). A dropped name leaves
			// step 3 undone, so 9.6 step 2 still allows `restore abort`. If the probe fails, or the data is gone, the name stays and
			// abort stays refused, which is the safe side (P7A5-r5-1).
			if planned {
				if d, perr := c.Host.PlanMoveAside(ctx); perr == nil && d != "" {
					s.PreRestore = ""
					if serr := Save(Path(c.Ops), *s); serr != nil {
						return errors.Join(err, serr)
					}
				}
			}
			return err
		}},
		{4, "place the secrets and extract the base", func(ctx context.Context, s *State) error {
			// The version switch comes first: the placing reads the Compose file of the release the restore runs under. It is judged before it
			// changes anything, the open upgrade run is closed, and then the link moves (prepareRelease).
			if err := c.prepareRelease(ctx, s, p); err != nil {
				return err
			}
			if err := c.placeSecrets(ctx, s, lines); err != nil {
				return err
			}
			return c.extract(p)
		}},
		{5, "recovery settings", func(ctx context.Context, s *State) error {
			if err := c.Host.InstallConfig(ctx, c.Host.DataDir()); err != nil {
				return err
			}
			if err := c.writeRecovery(p); err != nil {
				return err
			}
			// The host is root, and InstallConfig and writeRecovery made files that only root can read; the container runs as the postgres
			// user and would skip an unreadable postgresql.auto.conf, so restore_command and the targets would never load (P7A5-r2-7).
			return c.chownTree(c.Host.DataDir())
		}},
		{6, "recovery", func(ctx context.Context, s *State) error {
			return c.recover(ctx, p, lines, s, "run `restore full --resume`")
		}},
		{7, "verify the database", func(ctx context.Context, s *State) error {
			// Before Verify starts the real server (HistoryKeeper).
			if k, ok := c.Host.(HistoryKeeper); ok {
				if err := k.KeepHistory(ctx, s.NewTimeline); err != nil {
					return fmt.Errorf("the history file of timeline %d was not put into the repository: %w", s.NewTimeline, err)
				}
			}
			return c.Host.Verify(ctx, p.Base)
		}},
		{8, "facts and key lines", func(ctx context.Context, s *State) error {
			h, err := c.Host.ReplayFacts(ctx, *s)
			if err == nil {
				s.HeadID, s.CutHeadID, s.CutHeadHash = h.HeadID, h.CutHeadID, h.CutHeadHash
				s.Rotate = h.Rotate
				s.KeyLines = max(s.KeyLines, h.KeyLines)
			}
			return err
		}},
		{9, "ClickHouse and the purges", func(ctx context.Context, s *State) error {
			// The set is chosen and saved before anything is truncated, so a resume restores the same one and the purge cutoff names the same time.
			if ch, ok := c.Host.(CHChooser); ok && hasFlag(s.Flags, "clickhouse") && s.CHLine == 0 {
				n, err := ch.ChooseCH(*s)
				if err != nil {
					return err
				}
				s.CHLine = n
				if err := Save(Path(c.Ops), *s); err != nil {
					return err
				}
			}
			// The swap writes its own mark before the first TRUNCATE; the state saved here is the one a skip reads (R3-7).
			mark := WithSwapMark(ctx, func() error {
				s.CHSwapBegun = true
				return Save(Path(c.Ops), *s)
			})
			return c.Host.RestoreOthers(mark, *s)
		}},
		{10, "the restore line and the services", func(ctx context.Context, s *State) error { return c.finish(ctx, s) }},
	}
	for _, s := range steps {
		// Step 2 is done again until step 3 has finished: a service that was started after the first stop (the owner, a reboot hook)
		// would otherwise be running, with writes nobody replays, when the data is moved aside (P7A5-r2-3).
		done := st.Step >= s.n
		if s.n == 2 {
			done = st.Step >= 3
		}
		if done {
			continue
		}
		if err := s.fn(ctx, &st); err != nil {
			return fmt.Errorf("restore: step %d (%s): %w", s.n, s.name, err)
		}
		st.Step = s.n
		if s.n == 10 {
			st.FinishedAt = stamp(c.Now())
		}
		if err := Save(Path(c.Ops), st); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) extract(p Plan) error {
	f, err := os.Open(filepath.Join(c.Repo, filepath.FromSlash(BaseObjectPath(p))))
	if err != nil {
		return err
	}
	defer f.Close()
	// The base object is age, then zstd, then tar. seal.Open yields the plain (zstd) bytes; the line signed the ciphertext hash, so a
	// changed object is refused before a byte is trusted.
	dir, work := c.Host.DataDir(), c.Host.WorkDir()
	// A tar that a killed run left is a whole database in plain text; the next start removes it before it makes another (13.2 X6).
	if _, err := SweepBaseTars(work); err != nil {
		return err
	}
	if err := makeWork(work); err != nil {
		return err
	}
	// On a new server Compose never ran (install --restore skips the stack), so the directory the data goes into, and the volume above it, do not exist
	// yet; ExtractBase makes the data directory itself, but only after this file (C1R-R2-2). Root-owned 0755 is what the image makes for the level
	// above its PGDATA, and the postgres user has to pass through it.
	if err := makeParent(filepath.Dir(dir)); err != nil {
		return err
	}
	// For the live database that level is inside the volume of the postgres container, which is stopped: a link it left is not followed.
	if err := requireDir(filepath.Dir(dir)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(work, ".base-*.tar")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close() // runs before the Remove above: a file still open cannot be removed on every system
	// The plain tar is kept in a file of the work directory, since seal pushes into a writer and a pipe would need a goroutine; for a moment the
	// base is on the disk twice, as this tar and as the tree extracted from it.
	res, err := seal.Open(tmp, f, c.Identities, 1<<42)
	if err == nil && res.CipherSHA256 != p.Base.SHA256 {
		err = errors.New("the base object does not match its line")
	}
	if err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Seek(0, 0); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := ExtractBase(tmp, dir); err != nil {
		return err
	}
	return c.chownTree(dir)
}

// makeParent makes the directory that holds the data directory when it is missing, with mode 0755 whatever the umask is. A directory that exists is left
// exactly as it is.
func makeParent(dir string) error {
	// MkdirAll applies the umask to every directory it makes, and on a new server it makes several (`ctrlz_pgdata`, `_data` and the version directory). `_data` is the
	// root of the volume the postgres container (uid 999) mounts, so a 0700 one under root's umask 077 locks the database out after the data was extracted
	// (C1R-R3-2). The missing ones are listed first and each is set to 0755; one that already exists is left as it is.
	var made []string
	for p := filepath.Clean(dir); ; {
		if _, err := os.Lstat(p); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		made = append(made, p)
		up := filepath.Dir(p)
		if up == p {
			break
		}
		p = up
	}
	if len(made) == 0 {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, p := range made {
		if err := os.Chmod(p, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// chownTree gives the extracted data directory to the postgres user of the container. The host runs as root and extracts as root, and
// the container has no capability to chown it itself, so the files would be unreadable to PostgreSQL. A negative id leaves them. The walk and
// every change stay below an os.Root on the directory and no link is followed, so a link in the tree cannot give a file of the host away.
func (c Config) chownTree(dir string) error {
	uid := c.pguid()
	if uid < 0 {
		return nil
	}
	if err := requireDir(dir); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if c.Chown != nil {
			return c.Chown(filepath.Join(dir, filepath.FromSlash(p)), uid, uid)
		}
		return root.Lchown(p, uid, uid)
	})
}

const confMarker = "# ctrlz restore: recovery settings\n"

// writeRecovery appends the settings to postgresql.auto.conf and makes recovery.signal. The file is replaced whole through a temporary
// name, and a block of an earlier try of this step is cut first, so the step can run again.
func (c Config) writeRecovery(p Plan) error {
	rec := Recovery{Target: p.Target, Timeline: p.Timeline, Immediate: p.Point}
	dir := c.Host.DataDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	old, err := readDataFile(root, "postgresql.auto.conf")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if i := strings.Index(string(old), confMarker); i >= 0 {
		old = old[:i]
	}
	if err := writeRooted(root, "postgresql.auto.conf", []byte(string(old)+confMarker+rec.AutoConf()), 0o600); err != nil {
		return err
	}
	return touchIn(root, "recovery.signal")
}

// again is what the operator does once a file that recovery lacked is back. A full restore and a scratch recovery go on in different ways,
// and the command of one must not be offered to the other: `restore full` replaces the whole database.
func (c Config) recover(ctx context.Context, p Plan, lines []catalog.Line, s *State, again string) error {
	feed := c.Host.FeedDir()
	if err := c.prepareFeed(feed); err != nil {
		return err
	}
	if c.Reread != nil {
		now, err := c.Reread(ctx)
		if err != nil {
			return fmt.Errorf("the catalog cannot be read again after the drain: %w", err)
		}
		lines = now
	}
	// Step 1 proved the WAL whole on the lines read before the drain. A recovery to the end of the WAL takes the first position without a line
	// for its end, so a hole in what was added is told. It does not stop the run: the data has moved, and nothing past a hole can be replayed.
	if c.Out != nil && p.Target.IsZero() && !p.Point {
		if missing, later := holeAfter(lines, p); missing != "" {
			fmt.Fprintf(c.Out, "restore: no line of the catalog names WAL segment %s, so recovery ends before it; %d later segment(s) that the catalog names are not replayed\n", missing, later)
		}
	}
	fd := &Feeder{Repo: c.Repo, Dir: feed, Lines: lines, Identities: c.Identities, Poll: c.Poll, Owner: c.pguid(), Plan: p}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pump := func(ctx context.Context) error { _, err := fd.Step(ctx); return err }
	pr, err := c.Host.Recover(rctx, Recovery{Target: p.Target, Timeline: p.Timeline, Immediate: p.Point, FetchPath: DefaultFetchPath}, pump)
	if err != nil {
		if len(fd.lost) > 0 {
			return fmt.Errorf("%w (the catalog names %s and the repository does not hold it: where recovery needed it, copy it back from the off-site copy and %s)", err, strings.Join(fd.lost, ", "), again)
		}
		return err
	}
	if pr.Timeline <= p.Timeline {
		return fmt.Errorf("the promoted server is on timeline %d, which is not above %d", pr.Timeline, p.Timeline)
	}
	s.PromotedAt, s.ForkLSN, s.NewTimeline = stamp(pr.At), pr.ForkLSN, pr.Timeline
	if !pr.LastCommit.IsZero() {
		s.LastCommit = stamp(pr.LastCommit)
	}
	return nil
}

// finish appends the restore line (carrying the earlier ones forward, which catalog.Writer does at a month's rotation) and starts the
// services. A run that is repeated (the services failed to start, or the process was killed before step 10 was saved) finds its own
// line by the timeline and the two times and appends no second one: one promotion is one restore (9.7).
func (c Config) finish(ctx context.Context, s *State) error {
	w, err := c.writer()
	if err != nil {
		return err
	}
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		last, _, ok := tx.Last()
		if !ok {
			return errors.New("the catalog is empty")
		}
		all, err := tx.Lines()
		if err != nil {
			return err
		}
		for _, l := range all {
			if l.Kind == catalog.KindRestore && l.Restore.Of == 0 && l.Restore.Timeline == s.NewTimeline &&
				l.Restore.PromotedAt == s.PromotedAt && l.Restore.StoppedAt == s.StoppedAt {
				return nil
			}
		}
		_, err = tx.Append(catalog.Line{
			Kind: catalog.KindRestore, SysID: last.SysID,
			Restore: &catalog.RestoreInfo{
				To: s.To, Flags: catalogFlags(s.Flags), Timeline: s.NewTimeline, Parent: s.Timeline, ForkLSN: s.ForkLSN,
				StoppedAt: s.StoppedAt, PromotedAt: s.PromotedAt,
				HeadID: s.HeadID, CutHeadID: s.CutHeadID, CutHeadHash: s.CutHeadHash,
			},
		})
		return err
	})
	if err != nil {
		return err
	}
	// The row of the audit chain comes after the signed line and before the services start (9.7 Audit): once the services run they write
	// rows of their own, and a restore row among them would be a row without its place. A kill between the note and the save below writes the
	// row a second time on the run that goes on; a repeated row is a record of the same restore, never a missing one.
	if n, ok := c.Host.(RestoreNoter); ok && !s.AuditNoted {
		if err := n.NoteRestore(ctx, *s); err != nil {
			return fmt.Errorf("the system.restore row of the audit chain was not written: %w", err)
		}
		s.AuditNoted = true
		if err := Save(Path(c.Ops), *s); err != nil {
			return err
		}
	}
	if err := c.Host.StartServices(ctx); err != nil {
		return err
	}
	// The Endpoints that came back with a random identity get a working one now that the api container runs (9.9). What was not rotated stays in
	// restore.json and the next run goes on with it.
	if r, ok := c.Host.(EndpointRotator); ok && len(s.Rotate) > 0 {
		// Every chunk is written to restore.json as it is done, so a kill in the middle repeats only what was not rotated (C1-r1-3).
		left, err := r.RotateEndpoints(ctx, s.Rotate, func(rest []string) error {
			s.Rotate = rest
			return Save(Path(c.Ops), *s)
		})
		s.Rotate = left
		if serr := Save(Path(c.Ops), *s); serr != nil {
			return errors.Join(err, serr)
		}
		if err != nil {
			return fmt.Errorf("the Endpoints that came back were not all rotated (%d left): %w", len(left), err)
		}
	}
	// install --restore left ctrlz-panel.service disabled, because a server that reboots into a half-restored stack must not start the panel on its own. It is
	// enabled only here, after the services are up and the Endpoints are rotated, and never by an abort.
	if u, ok := c.Host.(PanelUnitEnabler); ok {
		if err := u.EnablePanelUnit(ctx); err != nil {
			return fmt.Errorf("ctrlz-panel.service was not enabled: %w", err)
		}
	}
	// The end test of 10.4 step 6 (9.6 step 10), the one test the upgrade and the rollback use. A stack that does not pass leaves the restore open at
	// this step: the resume starts what is not running, rotates what is left and asks again, and no base is taken and no record written over a
	// stack that is down.
	if sc, ok := c.Host.(ServiceChecker); ok {
		if err := sc.CheckServices(ctx); err != nil {
			// The checks that failed are kept in restore.json: `--resume --skip-end-test REASON` is judged by them (JOIN-R2-2), and the ops_runs row says the test was skipped.
			var hf *hostops.HealthFailure
			s.EndTestFailed = nil
			if errors.As(err, &hf) {
				s.EndTestFailed = hf.Checks
			}
			if serr := Save(Path(c.Ops), *s); serr != nil {
				return errors.Join(err, serr)
			}
			// A Ctrl-C during the test makes CheckServices return a HealthFailure too; a run that is being stopped is not an end test that failed on https, so
			// the skip needs a live context (JR3-SEC-2).
			if !hasFlag(s.Flags, "skip-end-test") || !skippableEndTest(s.EndTestFailed) || ctx.Err() != nil {
				return fmt.Errorf("the services did not pass the end test: %w", err)
			}
			if c.Out != nil {
				fmt.Fprintf(c.Out, "restore: the end test is skipped, as --skip-end-test asked; these checks did not pass: %s\n", strings.Join(s.EndTestFailed, ", "))
			}
		} else if len(s.EndTestFailed) > 0 {
			s.EndTestFailed = nil // it passes now: the row must not say it was skipped
		}
	}
	// The class row of the release in use, for a restore whose switch wrote none (J2). A row that is not sent is told and never stops the restore: it
	// waits in pending/ like the restore's other records, and the end test above has passed.
	if r, ok := c.Host.(InUseRecorder); ok && !s.SwitchRow {
		if err := r.RecordInUse(ctx, s.RunID); err != nil && c.Out != nil {
			fmt.Fprintf(c.Out, "restore: the record of the release in use was not written (%v)\n", err)
		}
	}
	return nil
}

// Abort drops the record of a restore that has not moved the data aside and starts the services again (9.6 step 2: allowed until step 3
// is done). A recorded PreRestore means the move began or finished, and after it the old data is not where the services expect it, so
// only `restore full --resume` can close the restore. A step 3 that failed in the WAL drain, before the name was saved, leaves the data
// where it was, and abort works.
func (c Config) Abort(ctx context.Context) error {
	st, err := Load(Path(c.Ops))
	if err != nil {
		return err
	}
	if st.PutBack != "" {
		return errors.New("restore: this restore is being undone; finish that with `restore abort --put-data-back`")
	}
	if st.Step >= 3 || st.PreRestore != "" {
		msg := "restore: the data was moved aside; finish the restore with `restore full --resume`"
		// The undo is named only where it would not refuse (PutBackRefusal), and where there is moved data for it to put back.
		if st.PreRestore != "" && PutBackRefusal(st) == "" {
			msg += ", or undo it with `restore abort --put-data-back`"
		}
		return errors.New(msg)
	}
	if err := os.Remove(Path(c.Ops)); err != nil {
		return err
	}
	// Step 1 stopped nothing and step 2 may have stopped some services; starting is idempotent either way. It comes after the record is
	// removed, since hostlock.RestoreOpen refuses a start while a restore is open.
	if err := c.Host.StartServices(ctx); err != nil {
		return fmt.Errorf("restore: the record is removed but the services did not start: %w", err)
	}
	return nil
}

// prepareFeed makes req/ and out/ in the feed and gives req/ to the container's postgres user, which writes its requests there. out/
// stays root's: the container only reads it, and a directory it could write would let it plant a link for the root feeder to follow
// (P7A5-r2-6). Everything goes through os.Root and Lchown after an Lstat, so a link in the feed is refused, never followed. The feed
// root itself is root-owned (host-backup.sh feed-create), which keeps the container from replacing either directory.
func (c Config) prepareFeed(feed string) error {
	root, err := os.OpenRoot(feed)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, d := range []struct {
		name  string
		mode  os.FileMode
		owned bool
	}{{"req", 0o700, true}, {"out", 0o755, false}} {
		if err := root.Mkdir(d.name, d.mode); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		fi, err := root.Lstat(d.name)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("restore: %s in the feed is not a directory", d.name)
		}
		// Mkdir is masked by the umask of the owner's shell, and a directory of an earlier try keeps whatever mode it had. The container
		// reads out/ as "other", so a 0750 out/ (umask 027) makes every published file invisible and recovery waits out its 600 s and
		// stops (P7A5-r3-2). The mode is set here, after the Lstat has shown a directory and not a link.
		if err := root.Chmod(d.name, d.mode); err != nil {
			return err
		}
		// The feed outlives a recovery that failed, and a rehearsal uses the same one. fetch.sh believes a `.none` or a file it finds before
		// the feeder has answered, so a stale `.none` would end a recovery to the end of the WAL there, without an error.
		if err := emptyFeedDir(root, d.name); err != nil {
			return err
		}
		if u := c.pguid(); d.owned && u >= 0 {
			lchown := func() error { return root.Lchown(d.name, u, u) }
			if c.Chown != nil { // a test that is not root records the call instead
				lchown = func() error { return c.Chown(filepath.Join(feed, d.name), u, u) }
			}
			if err := lchown(); err != nil {
				return err
			}
		}
	}
	return nil
}

// emptyFeedDir removes what an earlier recovery left in req/ or out/. Everything goes through a root on the directory, so a link the
// container planted is removed as a link.
func emptyFeedDir(feed *os.Root, name string) error {
	dir, err := feed.OpenRoot(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	ents, err := readNames(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := dir.RemoveAll(e.Name()); err != nil {
			return err
		}
	}
	return nil
}
