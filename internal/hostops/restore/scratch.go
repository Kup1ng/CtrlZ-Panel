package restore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// The scratch recovery of `restore tenant` (p7-admin-ops 9.9). It is steps 4 to 6 of a restore of everything, run on a data directory of its
// own outside the live one's volume, with nothing stopped and nothing written to restore.json, the catalog or the live database. The recovered
// server is then started as a plain server with no network, and the host reads one tenant's rows out of it.

// WorkDir is where the host keeps every plain copy of the database that is not the live data directory: the data directories of the scratch and of
// the rehearsal, and the tar that an extraction reads. It is below the ops directory, which is root's with mode 0700 and which no container mounts.
// They were beside the live data directory, inside the volume pgdata that the postgres container (uid 999) writes: code running there could put a
// link where root was about to extract, and root would write the files of the base into a directory of the host (HOST-1).
func WorkDir(ops string) string { return filepath.Join(ops, "pg-work") }

// makeWork makes the work directory, or closes one that is there.
func makeWork(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := requireDir(dir); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// requireDir refuses anything but a directory at the path: a link there would send what root writes below it elsewhere.
func requireDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("restore: %s is not a directory", dir)
	}
	return nil
}

// ScratchSuffix ends the name of the scratch's data directory in the work directory, which is how the code tells that a host is a scratch one.
const ScratchSuffix = ".tenant-scratch"

// RehearsalSuffix is the same for the database of a rehearsal (9.10), and RehearsalContainer is the name its verbs give the container. They are
// not the scratch of a tenant restore, so a rehearsal and a tenant restore started by hand cannot take each other's directory or container (the
// host lock keeps them one at a time as well).
const (
	RehearsalSuffix    = ".rehearsal"
	RehearsalContainer = "ctrlz-rehearsal"
)

// RecoverScratch extracts the base of p into the Host's data directory (which the caller made a scratch one), writes the recovery settings
// and recovers to the target. Unlike Run it leaves the server stopped on its new timeline; ScratchStart starts it.
func (c Config) RecoverScratch(ctx context.Context, p Plan, lines []catalog.Line) error {
	// The ops disk, which holds the work directory, is not always the one of the database: a scratch must not fill the disk of the host's root.
	if c.ScratchSpace != nil {
		if err := c.ScratchSpace(c.Host.WorkDir(), p.Base); err != nil {
			return err
		}
	}
	if err := c.extract(p); err != nil {
		return err
	}
	if err := c.Host.InstallConfig(ctx, c.Host.DataDir()); err != nil {
		return err
	}
	if err := c.writeRecovery(p); err != nil {
		return err
	}
	if err := c.chownTree(c.Host.DataDir()); err != nil {
		return err
	}
	var s State // the promotion is read and dropped: a scratch has no restore.json
	return c.recover(ctx, p, lines, &s)
}

// ForScratch is this host with the data directory of the scratch. Everything else is shared, the facts and the pinned files included, which
// a scratch recovery never uses.
func (h *RealHost) ForScratch() *RealHost {
	c := *h
	c.PGData = filepath.Join(h.WorkDir(), "data"+ScratchSuffix)
	return &c
}

// ForRehearsal is this host with the data directory and the container of a rehearsal.
func (h *RealHost) ForRehearsal() *RealHost {
	c := *h
	c.PGData = filepath.Join(h.WorkDir(), "data"+RehearsalSuffix)
	c.Container = RehearsalContainer
	return &c
}

func (h *RealHost) isScratch() bool {
	for _, suf := range []string{ScratchSuffix, RehearsalSuffix} {
		if strings.HasSuffix(h.PGData, suf) && len(h.PGData) > len(suf) {
			return true
		}
	}
	return false
}

// withName adds the container name to the arguments of a scratch verb when this host has one of its own.
func (h *RealHost) withName(args ...string) []string {
	if h.Container != "" {
		return append(args, h.Container)
	}
	return args
}

// ScratchRemoveData removes the scratch data directory, and only a path that ends in ScratchSuffix: a call on the live host removes nothing.
func (h *RealHost) ScratchRemoveData() error {
	if !h.isScratch() {
		return errors.New("restore: not a scratch host")
	}
	return os.RemoveAll(h.PGData)
}

// ScratchStart starts the recovered scratch data directory as a plain server and waits until it accepts a connection.
func (h *RealHost) ScratchStart(ctx context.Context) error {
	if !h.isScratch() {
		return errors.New("restore: not a scratch host")
	}
	image, err := h.postgresImage(ctx)
	if err != nil {
		return err
	}
	_, err = h.verb(ctx, "scratch-start", h.withName(image, h.PGData)...)
	return err
}

// ScratchRun runs a script in the scratch database as its superuser.
func (h *RealHost) ScratchRun(ctx context.Context, script string) (string, error) {
	out, err := hostops.RunStdinFacts(ctx, h.Run, strings.NewReader(script), "sh", append([]string{h.script(), "scratch-psql"}, h.withName()...)...)
	if err != nil {
		return "", fmt.Errorf("the scratch script failed (%d)", hostops.ExitCode(err))
	}
	return string(out), nil
}

// stageFile names the dump: random, in the ops directory, never a name an outside party can pick.
func (h *RealHost) stageFile() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return filepath.Join(h.Ops, "tenant-stage-"+hex.EncodeToString(b[:])+".sql"), nil
}

// ScratchDump writes the staging schema of the scratch database to a root-only file and returns its path.
func (h *RealHost) ScratchDump(ctx context.Context) (string, error) {
	p, err := h.stageFile()
	if err != nil {
		return "", err
	}
	if _, err := h.verb(ctx, "scratch-dump", h.withName(p)...); err != nil {
		_ = os.Remove(p)
		return "", err
	}
	return p, nil
}

// ScratchStop removes the scratch container and the recovery container, the scratch data directory and the feed. It does all of them
// whatever fails, and answers the first failure.
func (h *RealHost) ScratchStop(ctx context.Context) error {
	var errs []error
	for _, v := range []string{"scratch-stop", "recover-stop", "feed-remove"} {
		var args []string
		if v == "scratch-stop" {
			args = h.withName()
		}
		if _, err := h.verb(ctx, v, args...); err != nil {
			errs = append(errs, err)
		}
	}
	if err := h.ScratchRemoveData(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// LoadFile runs the file as a script in the live database and removes it: the dump holds a tenant's rows, so it never outlives its use.
func (h *RealHost) LoadFile(ctx context.Context, path string) error {
	if filepath.Dir(path) != filepath.Clean(h.Ops) || !strings.HasPrefix(filepath.Base(path), "tenant-stage-") {
		return errors.New("restore: not a stage file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { f.Close(); _ = os.Remove(path) }()
	var in io.Reader = f
	if _, err := h.Run.RunStdin(ctx, in, "sh", h.script(), "psql"); err != nil {
		return fmt.Errorf("loading the stage failed (%d)", hostops.ExitCode(err))
	}
	return nil
}

// Live runs a script in the live database as the superuser and returns what it printed. The error carries the exit code only: psql's own
// text can quote a row.
func (h *RealHost) Live(ctx context.Context, script string) (string, error) {
	return h.psql().RunScript(ctx, script)
}

// ScratchAmcheck runs pg_amcheck over the database of the scratch container (the rehearsal's check 4). A finding is a non-zero exit; the
// text of the error holds the exit code only, since what the tool prints names tables and pages.
func (h *RealHost) ScratchAmcheck(ctx context.Context) error {
	if !h.isScratch() {
		return errors.New("restore: not a scratch host")
	}
	if _, err := h.verb(ctx, "scratch-amcheck", h.withName()...); err != nil {
		return fmt.Errorf("pg_amcheck found a problem or did not run: %w", err)
	}
	return nil
}

// ExtractSchema is the staging schema of `restore tenant` (package tenant names it too): a tenant's rows, password hashes and sealed seeds among them.
const ExtractSchema = "tenant_extract"

// SweepScratch removes what a killed `restore tenant` or rehearsal left (C1-r1-8): the plain data directory of each scratch, with its container
// and the feed, and the staging schema in the live database, which every base backup would otherwise copy for the whole retention. Nothing else
// removes them when the process dies before its defers run. The caller holds the host lock and has found no open restore, since the recovery
// container and the feed belong to an open one. Every part is tried, and the first failures are returned together.
func (h *RealHost) SweepScratch(ctx context.Context) error {
	var errs []error
	if err := h.ForScratch().ScratchStop(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := h.SweepRehearsal(ctx); err != nil {
		errs = append(errs, err)
	}
	if _, err := h.psql().RunScript(ctx, "DROP SCHEMA IF EXISTS "+ExtractSchema+" CASCADE;\n"); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
