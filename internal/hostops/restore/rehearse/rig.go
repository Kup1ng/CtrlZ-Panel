package rehearse

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// RealRig is the rig of a rehearsal on a machine that holds the repository and has Docker. It uses the recovery of 9.9 in a scratch container
// of its own (ctrlz-rehearsal, a data directory beside the live one under another suffix), so the live stack is not touched and a tenant
// restore started by hand cannot meet it. All ten checks are built for the installed release (p7-admin-ops 9.13 item 17): 3 and 9 run the release's own
// one-off containers against the rehearsal database over a socket (host-rehearsal.sh), 5's second half replays the live facts into it, 6 opens the newest
// sealed values with the newest secrets object, 7 is the ClickHouse staging (the host tool's Checks seam) and 8 is a tenant restore into the rehearsal.
// A rig with no live reader answers ErrPartial for 5, and a check that is not in the switch answers ErrNotBuilt, so a number that has no code can never
// make a record good.
type RealRig struct {
	Cfg   restore.Config // Host is Host
	Host  *restore.RealHost
	Plan  restore.Plan
	Lines []catalog.Line
	// Target is the second that was restored; zero means the end of the window and every head line counts.
	Target time.Time
	// Checks are the checks that need the live server's own parts (the ClickHouse of check 7, the secrets of check 6): the host tool fills them, and a
	// check that is in the map runs instead of the built-in answer. Each returns numbers only.
	Checks map[int]func(ctx context.Context) (map[string]int, error)
	// Live reads the live database for the facts of check 5's second half (the reader of 9.7); nil leaves that half unbuilt on this rig.
	Live facts.Scripter
	// ArtifactsDir is where the one-off compiler of check 9 wrote ("" is the rig's own directory).
	ArtifactsDir string
	facts        *facts.Facts // what check 5 read from the live database, which check 9 restarts the log from
	floor        uint64       // the head floor that check 9 wrote, which the first entry of the new log must be above
}

// maxHeads bounds check 5: the newest head lines are the ones that matter, and a scratch query lists their ids in one statement.
const maxHeads = 200

func (r *RealRig) Check(ctx context.Context, n int) (map[string]int, error) {
	if fn, ok := r.Checks[n]; ok && fn != nil {
		return fn(ctx)
	}
	switch n {
	case 1:
		return nil, restore.VerifyObjects(r.Cfg.Repo, r.Lines, r.Plan)
	case 2:
		return nil, r.recover(ctx)
	case 4:
		return r.amcheckAndCounts(ctx)
	case 3:
		return r.migrateAndReach(ctx)
	case 5:
		return r.auditHeads(ctx)
	case 6:
		return r.secretsOpen(ctx)
	case 8:
		return r.tenantRestore(ctx)
	case 9:
		return r.restartAndRead(ctx)
	}
	return nil, ErrNotBuilt
}

// recover is check 2: the base of the plan is opened and extracted, the WAL is fed through the same feeder as a real restore, and the server
// reaches the target and is promoted. A leftover of an earlier run is removed first.
func (r *RealRig) recover(ctx context.Context) error {
	if err := r.Host.ScratchStop(ctx); err != nil {
		return err
	}
	if err := r.Cfg.RecoverScratch(ctx, r.Plan, r.Lines); err != nil {
		return err
	}
	return r.Host.ScratchStart(ctx)
}

// Cleanup removes everything the rehearsal made, passwords and the tmpfs included, on every way out.
func (r *RealRig) Cleanup(ctx context.Context) error { return r.Host.SweepRehearsal(ctx) }

// baseTables are the tables that a base line counts (9.4), by the name of its Counts field. The statement is built from this list and from
// nothing a record or a line holds.
type baseTable struct {
	table string
	count func(c *catalog.Counts) int64
}

func baseTables() []baseTable {
	return []baseTable{
		{"admin_users", func(c *catalog.Counts) int64 { return int64(c.AdminUsers) }},
		{"plans", func(c *catalog.Counts) int64 { return int64(c.Plans) }},
		{"tenants", func(c *catalog.Counts) int64 { return int64(c.Tenants) }},
		{"users", func(c *catalog.Counts) int64 { return int64(c.Users) }},
		{"audit_log", func(c *catalog.Counts) int64 { return int64(c.AuditLog) }},
	}
}

// amcheckAndCounts is check 4: pg_amcheck finds nothing, and each table that the base line counts has rows where the line has. No other count
// is judged: unlogged tables come back empty and swept ones shrink.
func (r *RealRig) amcheckAndCounts(ctx context.Context) (map[string]int, error) {
	if err := r.Host.ScratchAmcheck(ctx); err != nil {
		return nil, err
	}
	c := r.Plan.Base.Counts
	if c == nil {
		return nil, errors.New("the base line carries no counts")
	}
	out, err := r.Host.ScratchRun(ctx, sqlBaseCounts())
	if err != nil {
		return nil, err
	}
	got := map[string]int64{}
	for _, ln := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(ln), "|"); ok {
			n, perr := strconv.ParseInt(v, 10, 64)
			if perr == nil {
				got[k] = n
			}
		}
	}
	facts := map[string]int{}
	var empty []string
	for _, t := range baseTables() {
		n, ok := got[t.table]
		if !ok {
			return nil, fmt.Errorf("the scratch database did not answer for %s", t.table)
		}
		facts[t.table] = int(n)
		if t.count(c) > 0 && n == 0 {
			empty = append(empty, t.table)
		}
	}
	if len(empty) > 0 {
		sort.Strings(empty)
		return facts, fmt.Errorf("tables that the base line counted come back empty: %s", strings.Join(empty, ", "))
	}
	return facts, nil
}

// auditHeads is the first half of check 5: every head line of the catalog that is not later than the second has its entry in the recovered
// audit log with the same hash, outside a named cut (a restore line whose cut head is before it). The second half, the replay of the facts of
// a recovery to the end of the WAL, is replayFacts (9.13 item 17): the facts of the live database replayed into the rehearsal. A rig with no live
// reader (Live nil) answers ErrPartial there, so a record is never good on the first half alone; check 9 still runs after such a partial 5 (needs/satisfied).
func (r *RealRig) auditHeads(ctx context.Context) (map[string]int, error) {
	var heads []catalog.Line
	for _, l := range r.Lines {
		if l.Kind != catalog.KindHead || l.Head == nil || l.Head.AuditID < 1 {
			continue
		}
		if !r.Target.IsZero() {
			t, err := time.Parse(catalog.TimeLayout, l.Time)
			if err != nil || t.After(r.Target) {
				continue
			}
		}
		if r.cut(l) {
			continue
		}
		heads = append(heads, l)
	}
	if len(heads) > maxHeads {
		heads = heads[len(heads)-maxHeads:]
	}
	facts := map[string]int{"heads": len(heads)}
	ids := make([]string, len(heads))
	for i, h := range heads {
		ids[i] = strconv.FormatInt(h.Head.AuditID, 10)
	}
	have := map[int64]string{}
	var out string
	if len(ids) > 0 { // a catalog with no head line has nothing for the first half to compare; the replay below still judges the second
		var err error
		if out, err = r.Host.ScratchRun(ctx, sqlAuditIDs(ids)); err != nil {
			return facts, err
		}
	}
	for _, ln := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(ln), "|"); ok {
			if id, perr := strconv.ParseInt(k, 10, 64); perr == nil {
				have[id] = v
			}
		}
	}
	wrong := 0
	for _, h := range heads {
		if have[h.Head.AuditID] != h.Head.AuditHash {
			wrong++
		}
	}
	facts["mismatched"] = wrong
	if wrong > 0 {
		return facts, fmt.Errorf("%d head lines are not held by the recovered audit chain", wrong)
	}
	if err := r.replayFacts(ctx, facts); err != nil {
		return facts, err
	}
	return facts, nil
}

// cut reports whether a head line lies in a part of the chain that a later restore cut away: a restore line written after it whose cut head
// is an earlier id. Such a head names an entry that the restored chain never had again, by design.
func (r *RealRig) cut(h catalog.Line) bool {
	for _, l := range r.Lines {
		if l.Kind == catalog.KindRestore && l.Restore != nil && l.N > h.N && l.Restore.CutHeadID > 0 && h.Head.AuditID > l.Restore.CutHeadID {
			return true
		}
	}
	return false
}
