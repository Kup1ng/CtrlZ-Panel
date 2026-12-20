package importer

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/sweepbatch"
)

// Tx is what the importer needs of one global transaction. store.GlobalTx has exactly these methods, so the real database passes its own
// transaction in (PG below) and a test passes an in-memory one, as the update engine does (internal/updates.Tx); every statement is the store's and
// the grants of migration 0121 are the boundary.
type Tx interface {
	CatalogNow() (time.Time, error)

	// Sources and revisions.
	CatalogSourceEnsure(id, class string) error
	CatalogSourcesOff(registry []string) (int, error)
	CatalogSources() ([]store.CatalogSource, error)
	CatalogSourceGet(id string) (store.CatalogSource, bool, error)
	CatalogSourceChecked(id, state string, failures int32, lastError, etag *string, success bool, contentAt *time.Time) error
	CatalogSourceStateMove(id, from, to string) (bool, error)
	CatalogSourceParsing(id string, sha256 []byte) (int16, error)
	CatalogSourceParsingClear(id string) error
	CatalogSourceEtagClear(id string) error
	CatalogRevisionInsert(r store.CatalogRevisionNew) (uuid.UUID, error)
	CatalogRevisionGet(id uuid.UUID) (store.CatalogRevision, bool, error)
	CatalogRevisionsOf(source string, limit int) ([]store.CatalogRevision, error)
	CatalogRevisionInState(source, state string) (store.CatalogRevision, bool, error)
	CatalogRevisionsByState(state string, limit int) ([]store.CatalogRevision, error)
	CatalogRevisionBody(id uuid.UUID) ([]byte, bool, error)
	CatalogRevisionSetState(id uuid.UUID, state string, reasons []string, by uuid.UUID) (bool, error)
	CatalogRevisionCountsSet(id uuid.UUID, counts []byte) error
	CatalogRevisionSampleSet(id uuid.UUID, sample []byte) error
	CatalogSourceEtagSet(id, etag string) error
	CatalogRevisionDelete(id uuid.UUID) (bool, error)

	// Requests, overrides, checks.
	CatalogRequestTake() (store.CatalogRequest, bool, error)
	CatalogRequestsInterrupted(age time.Duration) (int, error)
	CatalogRequestFinish(id uuid.UUID, state string, errCode *string) (bool, error)
	CatalogRequestsDeleteOldBatch(before time.Time, limit int) (int, error)
	CatalogOverrides() ([]store.CatalogOverride, error)
	CatalogDomainCheckSet(pattern, state string) error
	CatalogDomainChecksSeed(patterns []string) error
	CatalogDomainReregistered(pattern string) (bool, error)
	CatalogDomainChecksDue(limit int) ([]string, error)
	CatalogDomainChecksDueRows(limit int) ([]store.CatalogDomainCheck, error)

	// Versions and their files.
	CatalogVersionStage(key []byte, sysnames *int64, trigger string, inputs []byte) (int64, error)
	CatalogVersionBuilt(version int64, report []byte, buildMs int32) error
	CatalogVersionMove(version int64, from, to string) (bool, error)
	CatalogVersionGet(version int64) (store.CatalogVersion, bool, error)
	CatalogVersionList(limit int) ([]store.CatalogVersion, error)
	CatalogVersionsLive() ([]store.CatalogVersion, error)
	CatalogVersionStampFailed(version int64) error
	CatalogVersionsDue(limit int) ([]store.CatalogDue, error)
	CatalogVersionPurge(version int64) error
	CatalogVersionDrop(version int64) error
	CatalogStagedDrop(version int64) error
	CatalogRelease(staged int64, locationsChanged bool) (store.CatalogReleased, error)
	CatalogFilterTableAdd(version int64, filter, mode string, hash []byte, size, entries int64) error
	CatalogFileAdd(version int64, kind string, hash []byte, size, entries int64) error
	CatalogRewriteAdd(version int64, kind, name, target string) error
	CatalogCommonDomainAdd(version int64, pattern string) error
	CatalogTablesOf(version int64) ([]store.CatalogFilterTable, error)
	CatalogFilesOf(version int64) ([]store.CatalogFile, error)

	// The content a release writes by difference.
	CatalogServicesAll() ([]store.CatalogSvc, error)
	CatalogServicesUpsert(version int64, rows []store.CatalogSvc) error
	CatalogServicesDeprecate(version int64, slugs []string) error
	CatalogServiceDomainsAll() ([]store.CatalogServiceDomain, error)
	CatalogServiceDomainsUpsert(rows []store.CatalogServiceDomain) error
	CatalogServiceDomainsRemove(slugs, patterns []string) error
	CatalogAliasesAll() ([]store.CatalogAlias, error)
	CatalogAliasesUpsert(rows []store.CatalogAlias) error
	CatalogAliasesRemove(aliases []string) error
	CatalogProtectedAll() ([]store.CatalogListRow, error)
	CatalogProtectedUpsert(rows []store.CatalogListRow) error
	CatalogProtectedRemove(patterns []string) error
	CatalogDenylistAll() ([]store.CatalogListRow, error)
	CatalogDenylistUpsert(rows []store.CatalogListRow) error
	CatalogDenylistRemove(patterns []string) error
	CatalogNoRedirectAll() ([]store.CatalogNoRedirect, error)
	CatalogNoRedirectUpsert(rows []store.CatalogNoRedirect) error
	CatalogNoRedirectRemove(patterns []string) error
	CatalogFiltersAll() ([]store.CatalogFilterInfo, error)
	CatalogFilterModesAll() ([]store.CatalogModeRow, error)
	CatalogFilterModeSet(filter, mode string, version int64, sources []byte) error
	CatalogFilterStateSet(id, state string) error
	CatalogPublicSourceSet(id, version string) error
	CatalogPublicSourcesKeep(keep []string) error

	// Alerts and the lease.
	AlertOnce(severity, kind string, key closed.Key, params closed.Params) (bool, error)
	WorkerAlertClose(kind string, key closed.Key) (int, error)
	LeaseTake(name, holder string, secs int) (bool, error)
}

// DB runs a function in one transaction. Sweep runs the bounded sweep of the finished requests in the transactions the sweep rule wants
// (sweepbatch.Drain around WithGlobal), so a test can give a fake.
type DB interface {
	Do(ctx context.Context, fn func(Tx) error) error
	SweepRequests(ctx context.Context, before time.Time) error
}

// PG is the DB over the worker's store.
type PG struct{ S *store.Store }

var _ DB = PG{}

// Do runs fn in one global transaction.
func (p PG) Do(ctx context.Context, fn func(Tx) error) error {
	return p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return fn(g) })
}

const (
	sweepSize    = 500
	sweepBatches = 20
)

// SweepRequests deletes the finished requests that ended before the cutoff (6.3: 90 days), in batches of one transaction each.
func (p PG) SweepRequests(ctx context.Context, before time.Time) error {
	plan := sweepbatch.Plan{Size: sweepSize, Max: sweepBatches}
	_, err := sweepbatch.Drain(ctx, plan, func(ctx context.Context, size int) (int, bool, error) {
		var n int
		err := p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			var err error
			n, err = g.CatalogRequestsDeleteOldBatch(before, size)
			return err
		})
		return n, n == size, err
	})
	return err
}

var _ Tx = store.GlobalTx{}
