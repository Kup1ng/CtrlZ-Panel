package rehearse

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// RealRig is the rig of a rehearsal on a machine that holds the repository and has Docker. It uses the recovery of 9.9 in a scratch container
// of its own (ctrlz-rehearsal, a data directory beside the live one under another suffix), so the live stack is not touched and a tenant
// restore started by hand cannot meet it. All ten checks are built for the installed release (p7-admin-ops 9.13 item 17): 3 and 9 run the release's own
// one-off containers against the rehearsal database over a socket (host-rehearsal.sh), 5's second half replays the live facts into it, 6 opens the newest
// sealed values with the newest secrets object, 7 is the ClickHouse staging (the host tool's Checks seam) and 8 is a tenant restore into the rehearsal.
// A rig with no source of facts (no live reader and no Tail) answers ErrPartial for 5, and a check that is not in the switch answers ErrNotBuilt, so a number that has no code can never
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
	// Tail is the plan of a recovery to the end of the WAL (restore.Choose with no target), which a machine with no panel recovers first, in check 2, to read the facts
	// of check 5 from (J4, p7-admin-ops 9.13 item 20). It has no live database to read them from. TailErr is why that plan could not be made: check 5 then fails and
	// check 2 does not, because a copy that cannot reach its own end says nothing against the target. Live and Tail are two sources of the same facts, and a rig has one.
	Tail    *restore.Plan
	TailErr error
	// Now is the clock of the tail's timing; nil is the real one.
	Now func() time.Time
	// ArtifactsDir is where the one-off compiler of check 9 wrote ("" is the rig's own directory).
	ArtifactsDir string
	facts        *facts.Facts // what check 5 read from the live database, which check 9 restarts the log from
	floor        uint64       // the head floor that check 9 wrote, which the first entry of the new log must be above
	tailFacts    *facts.Facts // what the recovery to the end of the WAL read, kept in this process only and never pinned to a file
	tailErr      error        // why it could not be read
	tailSeconds  int
	recoverFn    func(ctx context.Context, p restore.Plan) error // a test's stand-in for Cfg.RecoverScratch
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
// reaches the target and is promoted. A leftover of an earlier run is removed first. A rig with a Tail first recovers to the end of the WAL in the same
// directory and container, reads the facts and removes it all (tailFirst), so the peak on disk stays two times the base.
func (r *RealRig) recover(ctx context.Context) error {
	if r.Tail != nil {
		if err := r.tailFirst(ctx); err != nil {
			return err
		}
	}
	if err := r.Host.ScratchStop(ctx); err != nil {
		return err
	}
	if err := r.recoverScratch(ctx, r.Plan); err != nil {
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
// audit log with the same hash, outside a named cut (above the head and at most the cut head of a later restore line, for a target on that restore's timeline). The second half, the replay of the facts of
// a recovery to the end of the WAL, is replayFacts (9.13 items 17 and 20): the facts of the live database, or of the recovery that check 2 made to the end of the copy's WAL, replayed into the
// rehearsal. A rig with no source of facts, and facts that cannot judge the target, answer ErrPartial there, so a record is never good on the first half alone; check 9
// still runs after such a partial 5 (needs/satisfied).
func (r *RealRig) auditHeads(ctx context.Context) (map[string]int, error) {
	upTo := r.headsUpTo()
	var heads []catalog.Line
	for _, l := range r.Lines {
		if l.Kind != catalog.KindHead || l.Head == nil || l.Head.AuditID < 1 {
			continue
		}
		if !upTo.IsZero() {
			t, err := time.Parse(catalog.TimeLayout, l.Time)
			if err != nil || t.After(upTo) {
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

// headsUpTo is the newest time of a head line that the recovered database must hold: the target; for a point restore the start of the
// base, because recovery stops where the base becomes consistent, a little before the end the operator names, and a head written while
// the backup ran may or may not be in it.
func (r *RealRig) headsUpTo() time.Time {
	if r.Plan.Point {
		if t, err := time.Parse(catalog.TimeLayout, r.Plan.Base.StartTime); err == nil {
			return t
		}
	}
	return r.Target
}

// cut reports whether a head line lies in a part of the chain that a LATER restore cut away, so that the recovered audit log of this target has no such row. It is the
// rule of internal/auth/auditcheck (above the restore's head_id, at most its cut_head_id), and it applies only to a target on the timeline that restore made: the
// target is at or after its promotion, or there is no target (the end of the window). The ids of the range (HeadID, CutHeadID] are never reused (SetAuditSequence continues above the cut
// head), so such a log has a gap there, not a row with another hash. A target before the promotion recovers the old timeline, which holds these heads, and judges
// them like any other. CutHeadID is the newest head id the catalog held when the restore ran, so no head LINE written before the restore lies above it: the range, not
// the cut head alone, is what names the heads that were cut (JN2-1). Audit rows (not head lines) above CutHeadID are reused by the new timeline: that is cutAt's concern.
func (r *RealRig) cut(h catalog.Line) bool {
	for _, l := range r.Lines {
		if l.Kind != catalog.KindRestore || l.Restore == nil || l.N <= h.N || l.Restore.CutHeadID <= 0 ||
			h.Head.AuditID <= l.Restore.HeadID || h.Head.AuditID > l.Restore.CutHeadID {
			continue
		}
		if r.Target.IsZero() {
			return true
		}
		// A promotion that cannot be read (the catalog validates it, so this is a guard) does not skip the head: the check then says failed, never a false good.
		if at, err := time.Parse(catalog.TimeLayout, l.Restore.PromotedAt); err == nil && !at.After(r.Target) {
			return true
		}
	}
	return false
}

// tailFirst recovers the end-of-WAL plan into the rehearsal's own directory and container, reads the facts of 9.7 from it with facts.Take (one read-only
// transaction, the reader of the live form) and removes it again, before the target's recovery starts. The facts stay in this process. A fault here is kept for
// check 5, which is where it is a finding: only a cancelled context ends check 2.
func (r *RealRig) tailFirst(ctx context.Context) error {
	t0 := appclock.Or(r.Now)()
	var f *facts.Facts
	err := r.Host.ScratchStop(ctx)
	if err == nil {
		err = r.recoverScratch(ctx, *r.Tail)
	}
	if err == nil {
		err = r.Host.ScratchStart(ctx)
	}
	if err == nil {
		f, err = facts.Take(ctx, r.Host.ScratchScripter())
	}
	// Whatever happened, the tail's server, recovery container, feed and data directory go before the target's recovery needs the names.
	if serr := r.Host.ScratchStop(context.WithoutCancel(ctx)); serr != nil {
		err = errors.Join(err, serr)
	}
	r.tailFacts, r.tailErr = f, err
	if err != nil {
		r.tailFacts = nil
	}
	r.tailSeconds = int(appclock.Or(r.Now)().Sub(t0) / time.Second)
	return ctx.Err()
}

// cutAt reports whether an audit id may lie on a branch that a LATER restore line cut away: above the head the restore kept (HeadID). It is asked for the rehearsal's own
// restored head, which is not a catalog head, so unlike cut() it has no upper bound at CutHeadID: CutHeadID is the newest head LINE of the old timeline, and the old timeline
// wrote audit rows after that line and before the crash. The new timeline continues above the highest id any catalog line names (SetAuditSequence), so it reuses those ids
// with other hashes, and a target before the restore that lands there is on a branch the newest chain does not have, whatever the cut head was, also when no head was cut
// (CutHeadID 0). That is `partial`, not a fault of a healthy copy (JN3-1, JN3-3). "Later" is the time of the restore (its promotion, else its line) after the target: a
// restore that happened before the target made its ids again on the new timeline, and a target on that timeline is judged like any other. With no target (the end of the
// window) no restore is later, so nothing is cut.
func (r *RealRig) cutAt(id int64) bool {
	if r.Target.IsZero() {
		return false
	}
	for _, l := range r.Lines {
		if l.Kind != catalog.KindRestore || l.Restore == nil || id <= l.Restore.HeadID {
			continue
		}
		at, err := time.Parse(catalog.TimeLayout, l.Restore.PromotedAt)
		if err != nil {
			at, err = time.Parse(catalog.TimeLayout, l.Time)
		}
		// A time that cannot be read counts as later: the safe answer is partial, never a failure of the copy.
		if err != nil || at.After(r.Target) {
			return true
		}
	}
	return false
}

func (r *RealRig) recoverScratch(ctx context.Context, p restore.Plan) error {
	if r.recoverFn != nil {
		return r.recoverFn(ctx, p)
	}
	return r.Cfg.RecoverScratch(ctx, p, r.Lines)
}
