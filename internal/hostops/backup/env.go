// Package backup is the repository half of the host tool's backup (p7-admin-ops 9.1 to 9.5): the layout of the repository, the
// archive script PostgreSQL runs, the `wal` and `base` runs, the retention, the recovery window and `verify`. Everything that touches
// PostgreSQL goes through the PG seam, which the real host tool fills with verbs of scripts/host-backup.sh (the repository lets no
// Go file name a container runtime), and every write of the catalog goes through catalog.Writer, which holds the catalog lock.
//
// What it does not do, so the next package can pick it up: the `secrets` and `clickhouse` sets, the `head` lines, `ops-record` and
// `audit-verify` are package B6's; they append through the same Env.
package backup

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// Paths are the places of 9.1 and 9.4. A test gives a temporary directory for each.
type Paths struct {
	Repo       string // /var/backups/ctrlz/repo (CTRLZ_BACKUP_DIR)
	Ops        string // /var/lib/ctrlz-ops
	Conf       string // /etc/ctrlz/backup: recipients.txt, sign.key
	WALArchive string // the host path of the volume `walarchive`
	Staging    string // the host path of the volume `backup_staging`
}

// DefaultPaths are the real places. The two volume paths are Docker's own for the Compose project `ctrlz`; package B0 may bind
// them elsewhere, and says so by changing these two values.
func DefaultPaths() Paths {
	return Paths{
		Repo: "/var/backups/ctrlz/repo", Ops: "/var/lib/ctrlz-ops", Conf: "/etc/ctrlz/backup",
		WALArchive: "/var/lib/docker/volumes/ctrlz_walarchive/_data",
		Staging:    "/var/lib/docker/volumes/ctrlz_backup_staging/_data",
	}
}

func (p Paths) recipients() string  { return filepath.Join(p.Conf, "recipients.txt") }
func (p Paths) signKey() string     { return filepath.Join(p.Conf, "sign.key") }
func (p Paths) catalogLock() string { return filepath.Join(p.Ops, "catalog.lock") }

// RecipientsFile and SignKeyFile are the two files of /etc/ctrlz/backup, for the commands that write them.
func (p Paths) RecipientsFile() string { return p.recipients() }
func (p Paths) SignKeyFile() string    { return p.signKey() }

// PG is the superuser's access to the postgres container: the local socket, no password, no port (R47, PS 2). Output holds names
// and numbers only. The real one runs verbs of scripts/host-backup.sh; a test gives a fake, and the GitHub test of the restore
// gives one over a container.
type PG interface {
	// Query runs one statement in the database ctrlz with psql -At and returns its rows as fields.
	Query(ctx context.Context, sql string) ([][]string, error)
	// BaseBackup runs `pg_basebackup -F t -X stream --manifest-checksums=SHA256` into the staging directory `name` below the
	// volume backup_staging, then `pg_verifybackup -F tar -n` on it (9.2).
	BaseBackup(ctx context.Context, name string) error
}

// Env is what a run needs from outside.
type Env struct {
	Paths   Paths
	Now     func() time.Time
	PG      PG
	Lock    catalog.Locker
	Release func() string // the name of the release in use (/opt/ctrlz/current)
	// Note records an audit note through ctrlz-admin (`audit-note backup.recipients`); it is package B6's seam. A nil Note drops it.
	Note func(ctx context.Context, event string, fields map[string]string)
}

// MaxQueue is the number of waiting segments past which archive.sh writes `.gap` and drops (9.2, D31).
const MaxQueue = 1024

// ErrNoRecipient says nothing is written: with no valid recipient a run only records its state (9.3).
var ErrNoRecipient = seal.ErrNoRecipient

// ErrNotInitialised is returned where the repository or the key does not exist: before `backup init` a run only records ops_status.
var ErrNotInitialised = errors.New("backup: the repository is not initialised (ctrlz backup init)")
