package compiler

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

const (
	kindProfile   = "profile"
	kindBlockPage = "block_page"
)

type artifactRow = store.ArtifactRow

// ErrHeadMoved is what Commit returns when the log's head is not the entry before the one written: another writer
// (a compiler that held the lease before this one) added to the log. The compiler drops its view and loads again.
var ErrHeadMoved = errors.New("compiler: the log head moved")

// ErrLeaseLost is what a write returns when the lease of the compiler is no longer this holder's: another worker took it
// while a long pass was working. Like ErrHeadMoved it makes the compiler drop its view and load again.
var ErrLeaseLost = errors.New("compiler: the lease is not held")

// ErrBlobGone is what the commit of an entry returns when a blob file the entry names is no longer in the store: the
// collector took it between the put and the lock. The pass ends, the marks stay, and the next one puts the file again.
var ErrBlobGone = errors.New("compiler: a blob file is gone")

// ErrRestartDone is what RestartLog returns when restore_state no longer asks for the restart: another compiler wrote it first. The caller drops
// its view and loads the log as it is.
var ErrRestartDone = errors.New("compiler: the log restart is already done")

// ErrLogNotEmpty is what RestartLog returns when the log or the snapshots are not empty. A restore empties them in the transaction that sets the flag, so
// this is a database someone wrote to by hand; the restart refuses to put a second chain beside the first.
var ErrLogNotEmpty = errors.New("compiler: the log is not empty at its restart")

// Fence says who writes and what the writer believes the log to be, for a write that is not an entry (the delete of marks
// no entry stands for, the row of a snapshot): the database takes the log lock and refuses it when the lease is not the
// holder's, or when the head is not Seq and Head.
type Fence struct {
	Holder string
	Seq    uint64
	Head   []byte
}

// Commit is everything one entry writes, in one transaction under the log lock.
type Commit struct {
	Seq       uint64
	Class     string // policy or catalog
	PrevHash  []byte
	EntryHash []byte
	Payload   []byte
	// Put are the blobs the entry names for the first time, or again (the row of a hash that waited for its
	// collection is cleared, and one the collector deleted is written again).
	Put []artifactRow
	// GC are the hashes the entry names in del_blobs: they get gc_after_seq = Seq.
	GC [][]byte
	// Outbox are the rows the entry stands for, deleted in the same transaction. Only the last entry of a pass has any.
	Outbox []uuid.UUID
	// Holder is the lease holder that writes; the commit is refused with ErrLeaseLost when the lease is not its.
	Holder string
	// Files looks, with the log lock held, at the files the entry names (they were put as the tenant compiled) and returns
	// ErrBlobGone for one that is not there. It runs after the head is checked and
	// before the entry is appended, so a collection of blobs (which deletes under the same lock) never interleaves with it.
	Files func() error
}

// Restart is everything the log restart of p7-admin-ops 9.8 writes, in one transaction under the log lock: the entries (the first with a previous hash of 32
// zero bytes, as a first entry has, at the sequence First), the snapshot of the last one, and the clearing of the flag. A restart with no entry (a system with no
// tenant, no node and no pair) has none of the first two and only clears the flag.
type Restart struct {
	Holder string
	// First is the sequence of the first entry: the greater of the head floor plus 1 and the clock in Unix milliseconds. The transaction refuses a First that is
	// not above the head floor it reads under the lock.
	First   uint64
	Commits []*Commit
	// Snapshot is the row of the snapshot of the last entry; the file is in the artifact store before the call.
	Snapshot *store.SnapshotRow
}

// Backend is the compiler's door to the database. internal/compiler/db.go implements it over the store; a test
// implements it in memory.
type Backend interface {
	// Lease takes or renews the compiler lease for holder, secs seconds.
	Lease(ctx context.Context, holder string, secs int) (bool, error)
	// Marks reads up to limit outbox rows, oldest first.
	Marks(ctx context.Context, limit int) ([]store.OutboxMark, error)
	// Check says whether a write under fence f would be allowed now, with no lock and no write: ErrLeaseLost or ErrHeadMoved. The
	// compiler asks before it puts the files of an entry in the store, so a compiler that is no longer the writer leaves none.
	Check(ctx context.Context, f Fence) error
	// DeleteMarks deletes outbox rows that no entry is written for, fenced: ErrLeaseLost or ErrHeadMoved when the writer is
	// not the one the lease names or the log is not where it thinks.
	DeleteMarks(ctx context.Context, ids []uuid.UUID, f Fence) error
	// Tenants lists every tenant id.
	Tenants(ctx context.Context) ([]uuid.UUID, error)
	// Tenant reads one tenant in one REPEATABLE READ READ ONLY snapshot and runs compile on it inside that snapshot;
	// found is false for a tenant that is gone. The rules are not in the input: in.RulesOf reads one profile's while compile
	// runs, so the rules of a tenant are never all in memory at once (a Free plan allows 200,000).
	Tenant(ctx context.Context, id uuid.UUID, compile func(in *TenantInput) *Output) (out *Output, found bool, err error)
	// SetProfileProblems stores which profiles of one tenant did not compile and why, and drops the rows of the ones that do
	// now: what the tenant's profile page reads. It is called once the entry of the tenant's compile is committed.
	SetProfileProblems(ctx context.Context, tenant uuid.UUID, put []ProfileFault, drop []uuid.UUID) error
	// Membership reads the nodes, the pairs and the global pair.
	Membership(ctx context.Context) (*Membership, error)
	// FreeDNS reads the free DNS switch, its budget and its version.
	FreeDNS(ctx context.Context) (enabled bool, qps int, version uint64, err error)
	// Catalog reads the current catalog version, found false when there is none.
	Catalog(ctx context.Context) (store.CatalogVersionRow, bool, error)
	// FailedCatalogVersions lists up to limit versions, current or previous, one of whose tables two active nodes reported as quarantined
	// for the same reason; a previous version comes before the current one.
	FailedCatalogVersions(ctx context.Context, limit int) ([]uint64, error)
	// CatalogCompensate fails the catalog version bad and returns to the previous one, under the release lock and by the states it reads
	// after taking it (p6-catalog 6.5).
	CatalogCompensate(ctx context.Context, bad int64) (store.CatalogCompensation, error)
	// RestoreState reads restore_state (p7-admin-ops 9.8): the compiler looks at it at the start of each pass, before it reads an outbox row.
	RestoreState(ctx context.Context) (store.RestoreState, error)
	// RestartLog writes the new log after a restore, in one transaction. ErrRestartDone when the flag is already clear, ErrLogNotEmpty when the log is not
	// empty, ErrLeaseLost when the lease is not the holder's; nothing is written then.
	RestartLog(ctx context.Context, r *Restart) error
	// Snapshots lists the newest snapshots, newest first.
	Snapshots(ctx context.Context, limit int) ([]store.SnapshotRow, error)
	// LogAfter hands up to limit entries after seq, in order, to each one at a time: an entry may be 15 MiB, and a load
	// that read a run of them into one slice would hold them all. An error of each ends the read and is returned.
	LogAfter(ctx context.Context, seq uint64, limit int, each func(store.LogRow) error) error
	// Artifacts reads every policy_artifacts row.
	Artifacts(ctx context.Context) ([]artifactRow, error)
	// Commit writes one entry. ErrHeadMoved when the head is not the entry before it.
	Commit(ctx context.Context, c *Commit) error
	// PutSnapshot records a snapshot and drops the rows of the snapshots in drop, fenced like DeleteMarks (the head must be
	// the snapshot's own seq and hash).
	PutSnapshot(ctx context.Context, s store.SnapshotRow, drop []uint64, holder string) error
	// Alert raises an alert once while one with the same key is open.
	Alert(ctx context.Context, a Alert) error
}
