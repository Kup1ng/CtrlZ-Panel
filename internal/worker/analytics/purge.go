package analytics

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	reader "github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The bounds of one night (7.3, D31).
const (
	// perTenantNight is how many purges of one tenant a night works on, so a tenant that opens a purge for each of its Endpoints cannot
	// take the night from the others.
	perTenantNight = 100
	// conditionsPerStatement is how many (tenant, time) conditions one DELETE carries.
	conditionsPerStatement = 100
	// openPurgesRead is how many open purges one night reads: well above what the caps let it work on.
	openPurgesRead = 5000
	// clearSettle is how long a Clear or an account purge waits after its raise for the hub to judge its last piece (5.4).
	clearSettle = 5 * time.Minute
	// doneAfter is how long after the removal the aggregate partitions that were skipped for their TTL have dropped (7.3).
	doneAfter = 31 * 24 * time.Hour
	// backlogAfter is when a purge that is not done raises purge_backlog (7.3).
	backlogAfter = 35 * 24 * time.Hour
	// keepDone is how long a done row stays.
	keepDone = 30 * 24 * time.Hour
	// mutationWait is how long one wait for a table's mutations lasts before the night gives the table up. A mutation that neither
	// ends nor fails (merges stopped, a disk with no room for the rewrite) would otherwise hold the whole window: the tables after
	// it, every tenant's purges on them and the mask and done passes would not run, on this night or any later one. Thirty minutes is
	// far past a lightweight delete or the rewrite of one partition, and the seven tables still fit in the four hours of the window.
	// A wait given up on costs nothing: the purge stays open and the next night issues its DELETE again.
	mutationWait = 30 * time.Minute
	// backlogRead is how long the backlog of 7.3 is given after the night, whatever ended the night.
	backlogRead = 30 * time.Second
)

// givenUp is the tables one try of a night waits for no more. A night that is tried again waits for them once more.
type givenUp map[reader.Table]bool

// logTable is a table of the reader as a member of a closed set, for the log.
type logTable string

// Valid reports membership.
func (t logTable) Valid() bool {
	// A switch and not a search of reader.Tables: what a log may hold is read from this list alone.
	switch string(t) {
	case string(reader.TableRaw), string(reader.TableCounts5m), string(reader.TableCounts), string(reader.TableCategory),
		string(reader.TableReason), string(reader.TableGeo), string(reader.TableDomain):
		return true
	}
	return false
}

// giveUp marks a table whose wait ran out, so that nothing later in the night waits for it again.
func (j *Janitor) giveUp(stuck givenUp, t reader.Table, err error) {
	if !errors.Is(err, errMutationStuck) || stuck[t] {
		return
	}
	stuck[t] = true
	j.log.Warn("analytics mutation does not end", logattr.Enum("table", logTable(t)))
}

// work is one table's share of a purge: the conditions of the DELETE and the tenant and time they name.
type cond struct {
	purge    uuid.UUID
	tenant   uuid.UUID
	endpoint uuid.UUID
	bound    time.Time
}

type plan struct {
	p store.PurgeRow
	// floor is, for a retention purge, the reader's floor of this moment that before_ts becomes.
	floor time.Time
	// conds are the tables this purge has work on tonight.
	tables []reader.Table
	bounds map[reader.Table]time.Time
	// gone is a retention purge of a tenant that no longer exists: nothing can write a row of the old TTL class again, so one pass ends it.
	gone bool
}

// Night is one pass of the nightly removal (7.3): the open purges are worked on in order, one DELETE per table for up to 100 of them,
// the masks of the aggregates are applied, the purges whose time has come are marked done, and the rest is bookkeeping. The caller
// decides when to run it (the window, the lease); a purge whose mutation fails is left open for the next night and the others go on.
func (j *Janitor) Night(ctx context.Context) error {
	now := j.now()
	open, err := j.st.OpenPurges(ctx, openPurgesRead)
	if err != nil {
		return fmt.Errorf("read open purges: %w", err)
	}
	judged, err := j.st.JudgedFrom(ctx)
	if err != nil {
		return fmt.Errorf("read ingest state: %w", err)
	}
	var errs []error
	plans, err := j.plan(ctx, now, open, judged)
	errs = append(errs, err)

	stuck := givenUp{}
	failed := j.run(ctx, plans, stuck, &errs)

	// Close what was removed. A purge that a Clear raised while it ran keeps its row (Mask compares before_ts). masked_at is the instant
	// the DELETE mutations had ended and not the night's start: the parts they rewrote are newer than that start, and donePass would
	// take this purge's own rows for rows of a later one (T407-admin-C1).
	ended := j.now()
	for _, pl := range plans {
		if failed[pl.p.ID] || ctx.Err() != nil {
			continue
		}
		if err := j.close(ctx, now, ended, pl); err != nil {
			errs = append(errs, err)
		}
	}

	masked, err := j.st.MaskedPurges(ctx, openPurgesRead)
	if err != nil {
		errs = append(errs, fmt.Errorf("read masked purges: %w", err))
	}
	// Taken before the pass reads the parts: a purge masked after that read is not covered by what the pass finds.
	read := j.now()
	clean, err := j.maskPass(ctx, now, open, masked, stuck)
	if err != nil {
		errs = append(errs, err)
	}
	if clean {
		// The rows are off the disk, or in partitions that their TTL drops within 31 days: the 31 days of these purges begin (7.3).
		if err := j.st.Settle(ctx, read, j.now()); err != nil {
			errs = append(errs, fmt.Errorf("record settled purges: %w", err))
		}
	}
	at := j.now()
	due, err := j.st.DuePurges(ctx, at.Add(-doneAfter), openPurgesRead)
	if err != nil {
		errs = append(errs, fmt.Errorf("read due purges: %w", err))
	}
	if err := j.donePass(ctx, at, due); err != nil {
		errs = append(errs, err)
	}
	if _, err := j.st.DeleteDone(ctx, now.Add(-keepDone)); err != nil {
		errs = append(errs, fmt.Errorf("delete done purges: %w", err))
	}
	// Under a context of its own: the window can end inside one of the waits above, and the night that did not finish is the one that
	// has to say a purge is late.
	bctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backlogRead)
	defer cancel()
	j.backlog(bctx, now)
	return errors.Join(errs...)
}

// ready says a purge may run tonight. A Clear or an account purge waits until both ingest streams have judged from a time 5 minutes
// past its raise: until then a piece judged without its floor may still wait for its insert, and a row of it would arrive after the
// removal. A stream the hub has never written (no row) holds nothing, so it is not waited for. A retention purge needs no wait: the
// rows it removes are past a floor the hub has judged against for a month.
func ready(p store.PurgeRow, judged []store.IngestJudged) bool {
	if p.Reason == store.PurgeReasonRetention {
		return true
	}
	for _, s := range judged {
		if s.JudgedFrom.IsZero() || s.JudgedFrom.Before(p.RaisedAt.Add(clearSettle)) {
			return false
		}
	}
	return true
}

// plan chooses tonight's purges (clear and account before retention, then oldest raise first, at most 100 of one tenant) and, for each,
// the tables and bounds of its conditions.
func (j *Janitor) plan(ctx context.Context, now time.Time, open []store.PurgeRow, judged []store.IngestJudged) ([]plan, error) {
	sort.SliceStable(open, func(a, b int) bool {
		ra, rb := open[a].Reason == store.PurgeReasonRetention, open[b].Reason == store.PurgeReasonRetention
		if ra != rb {
			return !ra
		}
		if !open[a].RaisedAt.Equal(open[b].RaisedAt) {
			return open[a].RaisedAt.Before(open[b].RaisedAt)
		}
		return open[a].ID.String() < open[b].ID.String()
	})
	perTenant := map[uuid.UUID]int{}
	access := map[uuid.UUID]*accessMemo{}
	var out []plan
	var errs []error
	for _, p := range open {
		if perTenant[p.Tenant] >= perTenantNight || !ready(p, judged) {
			continue
		}
		perTenant[p.Tenant]++
		pl := plan{p: p, bounds: map[reader.Table]time.Time{}}
		if p.Reason == store.PurgeReasonRetention {
			m, ok := access[p.Tenant]
			if !ok {
				a, found, err := j.st.Access(ctx, p.Tenant)
				if err != nil {
					errs = append(errs, fmt.Errorf("read tenant access: %w", err))
					continue
				}
				m = &accessMemo{a: a, found: found}
				access[p.Tenant] = m
			}
			j.planRetention(&pl, m, now)
		} else {
			for _, t := range reader.Tables(p.Scope) {
				pl.tables = append(pl.tables, t)
				pl.bounds[t] = reader.Floor(t, p.BeforeTS)
			}
		}
		out = append(out, pl)
	}
	return out, errors.Join(errs...)
}

type accessMemo struct {
	a     store.PurgeAccess
	found bool
}

// readerAccess is the reader's Access for the tenant at an instant, from the retention and the account's floors.
func (m *accessMemo) at(now time.Time) reader.Access {
	a := reader.Access{RawDays: m.a.Retention.RawDays, AggMonths: m.a.Retention.AggMonths, Now: now}
	for _, f := range m.a.Floors {
		if f.EndpointID != uuid.Nil {
			continue
		}
		switch f.Scope {
		case store.FloorScopeRaw:
			a.Tenant.Raw = f.ClearedAt
		case store.FloorScopeAll:
			a.Tenant.All = f.ClearedAt
		}
	}
	return a
}

// floorWritten says whether a floor of the account that the table honours was written at or after since. A change of the retention
// writes one, so a false answer means that what the reader hid of the table then follows from what is read now.
func (m *accessMemo) floorWritten(t reader.Table, since time.Time) bool {
	for _, f := range m.a.Floors {
		if f.EndpointID == uuid.Nil && (f.Scope == store.FloorScopeAll || t == reader.TableRaw) && !f.SetAt.Before(since) {
			return true
		}
	}
	return false
}

// planRetention fills the tables of a retention purge: for each table the bound of reader.Access.RemovalBound, and only when it moved
// since the last pass, so a tenant's rows leave a partition once (7.3) and a stored floor is removed up to once. A tenant that is gone
// has no retention to read: its purge runs once at the floor it stored, which no longer moves.
func (j *Janitor) planRetention(pl *plan, m *accessMemo, now time.Time) {
	if !m.found {
		pl.gone = true
		for _, t := range reader.Tables(pl.p.Scope) {
			pl.tables = append(pl.tables, t)
			pl.bounds[t] = reader.Floor(t, pl.p.BeforeTS)
		}
		pl.floor = pl.p.BeforeTS
		return
	}
	cur := m.at(now)
	for _, t := range reader.Tables(pl.p.Scope) {
		b, _ := cur.RemovalBound(t)
		// What the last pass removed is worked out from the floors of tonight, which is right only when none was written since: a floor
		// written after the pass (an increase of retention keeps the decrease's time) was never removed up to. The margin is the settle
		// time of a Clear, for a row the hub judged just before the write, and for the clocks of the database, which stamps set_at, and
		// of the application, which stamps applied_ts.
		if !pl.p.AppliedTS.IsZero() && !m.floorWritten(t, pl.p.AppliedTS.Add(-clearSettle)) {
			if prev, _ := m.at(pl.p.AppliedTS).RemovalBound(t); !b.After(prev) {
				continue
			}
		}
		pl.tables = append(pl.tables, t)
		pl.bounds[t] = b
	}
	if pl.p.Scope == store.FloorScopeRaw {
		pl.floor = cur.AccountFloor(reader.TableRaw)
	} else {
		pl.floor = cur.AccountFloor(reader.TableCategory)
	}
}

// run issues the DELETEs, a table at a time, and returns the purges that had a table fail.
func (j *Janitor) run(ctx context.Context, plans []plan, stuck givenUp, errs *[]error) map[uuid.UUID]bool {
	failed := map[uuid.UUID]bool{}
	for _, t := range reader.Tables(store.FloorScopeAll) {
		var conds []cond
		for _, pl := range plans {
			if b, ok := pl.bounds[t]; ok {
				conds = append(conds, cond{purge: pl.p.ID, tenant: pl.p.Tenant, endpoint: pl.p.Endpoint, bound: b})
			}
		}
		for len(conds) > 0 && ctx.Err() == nil {
			n := min(len(conds), conditionsPerStatement)
			batch := conds[:n]
			conds = conds[n:]
			if err := j.deleteBatch(ctx, t, batch); err != nil {
				*errs = append(*errs, fmt.Errorf("delete from %s: %w", t, err))
				for _, c := range batch {
					failed[c.purge] = true
				}
				j.giveUp(stuck, t, err)
				if stuck[t] {
					// The rest of the table's purges wait for the next night: each batch would wait as long again.
					for _, c := range conds {
						failed[c.purge] = true
					}
					conds = nil
				}
			}
		}
		if ctx.Err() != nil {
			// The window ended: what was not issued is not removed, so it is not closed.
			for _, pl := range plans {
				if _, ok := pl.bounds[t]; ok {
					failed[pl.p.ID] = true
				}
			}
		}
	}
	return failed
}

// errMutationFailing is a mutation of the table that the server keeps failing; waiting for it would be waiting for ever.
var errMutationFailing = errors.New("a mutation of the table is failing")

// errMutationStuck is a mutation of the table that is not done after stuckAfter and gives no reason.
var errMutationStuck = errors.New("a mutation of the table does not end")

// deleteBatch issues one lightweight DELETE for up to 100 conditions and waits for its mutation. One mutation runs on a table at a
// time: it waits for the table to be free first, and a mutation that is failing there is an error and not a wait (7.3).
func (j *Janitor) deleteBatch(ctx context.Context, t reader.Table, conds []cond) error {
	if err := j.waitFree(ctx, t); err != nil {
		return err
	}
	q, args := deleteStatement(t, conds)
	if err := j.ch.Exec(ctx, q, args...); err != nil {
		return err
	}
	return j.waitFree(ctx, t)
}

// waitFree polls system.mutations until the table has none running, for at most stuckAfter.
func (j *Janitor) waitFree(ctx context.Context, t reader.Table) error {
	limit := time.NewTimer(j.stuckAfter)
	defer limit.Stop()
	for {
		pending, failing, err := j.ch.Mutations(ctx, string(t))
		if err != nil {
			return err
		}
		if pending == 0 {
			return nil
		}
		if failing {
			return errMutationFailing
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-limit.C:
			return errMutationStuck
		case <-time.After(j.poll):
		}
	}
}

// deleteStatement writes the DELETE of the conditions. The tenant, the Endpoint and the bound are server-side parameters; the table
// and the column are constants of the reader package.
func deleteStatement(t reader.Table, conds []cond) (string, []any) {
	var sb strings.Builder
	args := make([]any, 0, 3*len(conds))
	sb.WriteString("DELETE FROM ctrlz." + string(t) + " WHERE ")
	col := reader.TimeColumn(t)
	for i, c := range conds {
		if i > 0 {
			sb.WriteString(" OR ")
		}
		tn, en, bn := fmt.Sprintf("t%d", i), fmt.Sprintf("e%d", i), fmt.Sprintf("b%d", i)
		sb.WriteString("(tenant_id = {" + tn + ":UUID}")
		args = append(args, clickhouse.Named(tn, c.tenant.String()))
		if c.endpoint != uuid.Nil {
			sb.WriteString(" AND endpoint_id = {" + en + ":UUID}")
			args = append(args, clickhouse.Named(en, c.endpoint.String()))
		}
		sb.WriteString(" AND " + col + " < " + reader.TimeBound(t, "{"+bn+":UInt32}") + ")")
		args = append(args, clickhouse.Named(bn, uint32(c.bound.Unix())))
	}
	return sb.String(), args
}

// close records the end of a purge's work for the night that started at now and whose removal ended at ended.
func (j *Janitor) close(ctx context.Context, now, ended time.Time, pl plan) error {
	p := pl.p
	if p.Reason != store.PurgeReasonRetention {
		// Masked at the before_ts the pass used: if a Clear raised it meanwhile, the row stays open and the next night removes the rest.
		_, err := j.st.Mask(ctx, p.Tenant, p.ID, ended, p.BeforeTS)
		return err
	}
	// The night's start, not its end: the next pass works out from the floors of that instant what this one removed up to.
	if err := j.st.Applied(ctx, p.Tenant, p.ID, now, pl.floor); err != nil {
		return err
	}
	if !pl.gone && !p.RedoUntil.IsZero() && now.Before(p.RedoUntil) {
		return nil
	}
	_, err := j.st.Mask(ctx, p.Tenant, p.ID, ended, maxTime(p.BeforeTS, pl.floor))
	return err
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// backlog raises purge_backlog for a purge that has not caught up in 35 days (7.3): a Clear or an account purge not done 35 days
// after its raise, and a retention purge whose last complete pass, or its raise when it has had none, is 35 days old. The store says
// which (StalePurges): the night's own read is capped and starts with the purges that matter most, so it cannot be the list of the
// ones that are late.
func (j *Janitor) backlog(ctx context.Context, now time.Time) {
	stale, err := j.st.StalePurges(ctx, now.Add(-backlogAfter), openPurgesRead)
	if err != nil {
		if ctx.Err() == nil {
			j.log.Warn("purge backlog read failed", logattr.Enum("error_class", errClass(err)))
		}
		return
	}
	for _, p := range stale {
		if err := j.st.Alert(ctx, AlertPurgeBacklog, p.ID); err != nil && ctx.Err() == nil {
			j.log.Warn("purge alert failed", logattr.Enum("error_class", errClass(err)))
		}
	}
}
