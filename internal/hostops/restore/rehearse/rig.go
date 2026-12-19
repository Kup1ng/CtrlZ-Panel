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
)

// RealRig is the rig of a rehearsal on a machine that holds the repository and has Docker. It uses the recovery of 9.9 in a scratch container
// of its own (ctrlz-rehearsal, a data directory beside the live one under another suffix), so the live stack is not touched and a tenant
// restore started by hand cannot meet it. Checks 1, 2, 4 and the first half of 5 are built; 3 and 6 to 9 need the whole release in a
// Compose project of its own (3, 9), the secrets of a key domain (6), ClickHouse (7) and a tenant restore into the scratch (8), which are
// the server runs of the real rehearsal, and they answer ErrNotBuilt.
type RealRig struct {
	Cfg   restore.Config // Host is Host
	Host  *restore.RealHost
	Plan  restore.Plan
	Lines []catalog.Line
	// Target is the second that was restored; zero means the end of the window and every head line counts.
	Target time.Time
}

// maxHeads bounds check 5: the newest head lines are the ones that matter, and a scratch query lists their ids in one statement.
const maxHeads = 200

func (r *RealRig) Check(ctx context.Context, n int) (map[string]int, error) {
	switch n {
	case 1:
		return nil, restore.VerifyObjects(r.Cfg.Repo, r.Lines, r.Plan)
	case 2:
		return nil, r.recover(ctx)
	case 4:
		return r.amcheckAndCounts(ctx)
	case 5:
		return r.auditHeads(ctx)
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

func (r *RealRig) Cleanup(ctx context.Context) error { return r.Host.ScratchStop(ctx) }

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
	var sb strings.Builder
	for _, t := range baseTables() {
		fmt.Fprintf(&sb, "SELECT '%[1]s|' || count(*) FROM ctrlz.%[1]s;\n", t.table)
	}
	out, err := r.Host.ScratchRun(ctx, sb.String())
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
// a recovery to the end of the WAL, needs the live head and the replay on a scratch; it is ErrPartial, so the record is never good on this
// half alone.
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
	if len(heads) == 0 {
		return facts, ErrPartial
	}
	ids := make([]string, len(heads))
	for i, h := range heads {
		ids[i] = strconv.FormatInt(h.Head.AuditID, 10)
	}
	out, err := r.Host.ScratchRun(ctx, "SELECT id || '|' || encode(entry_hash, 'hex') FROM ctrlz.audit_log WHERE id IN ("+strings.Join(ids, ",")+");\n")
	if err != nil {
		return facts, err
	}
	have := map[int64]string{}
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
	return facts, ErrPartial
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
