package rehearse

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
)

// The steps of check 8 that a Failure names, in the order they run.
const (
	stepChecksum         = "checksum_before"
	stepDraw             = "draw_tenant"
	stepExtract          = "extract"
	stepDump             = "dump"
	stepErase            = "erase"
	stepRestore          = "restore" // tenant.Run stopped on its own judgment, with every script of it run
	stepRestorePreflight = "restore_preflight"
	stepRestoreStage     = "restore_drop_stage"
	stepRestoreLoad      = "restore_load"
	stepRestoreDry       = "restore_dry_run"
	stepRestoreCopy      = "restore_copy"
	stepChecksumAfter    = "checksum_after"
	stepCompare          = "compare"
)

// Check 8 (p7-admin-ops 9.10 as built in 9.13 item 17): a checksum of every tenant's rows over the tables of tables.yaml, one random tenant staged by
// ExtractScript and dumped, the tenant erased as the janitor erases it (an account_erasures row with purged_at, then its rows), and brought back by
// tenant.Run with --undo-erasure on a host whose live side is the rehearsal. Every other tenant's checksum must be unchanged, and the tenant's rows per table
// must be what was staged less the refused ones.

// rehearsalTenantHost is the tenant.Host of the check. The rehearsal is the live side and the recovery is the dump taken before the erasure, so the recovery
// and the extract do nothing, the note and the rotation do nothing, and the load reads the dump that this check took.
type rehearsalTenantHost struct {
	r    *RealRig
	dump string
	// step and failed are the first call of tenant.Run that failed. The first, not the last: Run drops the staging schema on its way out of a
	// failure.
	step   string
	failed error
}

func (h *rehearsalTenantHost) keep(step string, err error) error {
	if err != nil && h.failed == nil {
		h.step, h.failed = step, err
	}
	return err
}

// liveStep names a script that tenant.Run sends to the live side, told apart by the way each ends.
func liveStep(script string) string {
	switch {
	case script == tenant.DropScript:
		return stepRestoreStage
	case strings.HasSuffix(script, "ROLLBACK;\n"):
		return stepRestoreDry
	case strings.HasSuffix(script, "COMMIT;\n"):
		return stepRestoreCopy
	}
	return stepRestorePreflight
}

func (h *rehearsalTenantHost) Live(ctx context.Context, script string) (string, error) {
	out, err := h.r.Host.ScratchRun(ctx, script)
	return out, h.keep(liveStep(script), err)
}
func (h *rehearsalTenantHost) RecoverScratch(context.Context) error { return nil }

// ScratchRun is the extract of stageRows. It was done before the erasure, when the tenant's rows still existed, so it does nothing now.
func (h *rehearsalTenantHost) ScratchRun(context.Context, string) (string, error) { return "", nil }
func (h *rehearsalTenantHost) ScratchDump(context.Context) (string, error) {
	return h.dump, nil
}
func (h *rehearsalTenantHost) ScratchStop(context.Context) error { return nil }
func (h *rehearsalTenantHost) LoadStage(ctx context.Context, path string) error {
	defer os.Remove(path)
	f, err := os.Open(path)
	if err != nil {
		return h.keep(stepRestoreLoad, err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return h.keep(stepRestoreLoad, err)
	}
	_, err = h.r.Host.ScratchRun(ctx, string(b))
	clear(b)
	return h.keep(stepRestoreLoad, err)
}
func (h *rehearsalTenantHost) Note(context.Context, map[string]string) error { return nil }
func (h *rehearsalTenantHost) Rotate(_ context.Context, _ []string, _ func([]string) error) ([]string, error) {
	return nil, nil
}

var _ tenant.Host = (*rehearsalTenantHost)(nil)

// checksumSQL lists, for every tenant, the number and the md5 of the rows of each copied table, and of the tenants row itself.
func checksumSQL(tables []string) string {
	var b strings.Builder
	b.WriteString(restore.Mark("tenants"))
	fmt.Fprintf(&b, "SELECT 'ck|tenants|' || id || '|' || 1 || '|' || md5(t::text) FROM ctrlz.tenants t;\n")
	for _, t := range tables {
		b.WriteString(restore.Mark(t))
		fmt.Fprintf(&b, "SELECT 'ck|%[1]s|' || tenant_id || '|' || count(*) || '|' || md5(string_agg(t::text, ',' ORDER BY t::text)) FROM ctrlz.%[1]s t WHERE tenant_id IS NOT NULL GROUP BY tenant_id;\n", t)
	}
	return b.String()
}

// sums are table -> tenant -> (rows, md5).
type sum struct {
	rows int
	md5  string
}
type sums map[string]map[string]sum

func parseSums(out string) sums {
	s := sums{}
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(ln), "|")
		if len(f) != 5 || f[0] != "ck" {
			continue
		}
		n, _ := strconv.Atoi(f[3])
		if s[f[1]] == nil {
			s[f[1]] = map[string]sum{}
		}
		s[f[1]][f[2]] = sum{n, f[4]}
	}
	return s
}

// eraseSQL is what the janitor's erasure leaves: the erasure row with purged_at, then the tenant's rows, children before parents (the tables of tables.yaml
// come parents first, so they are deleted in reverse, and the tables that a tenant restore never copies go before them), and the tenants row last.
//
// The drawn tenant may be one that is being deleted, for any of its seven days and longer under a hold. It then has its open erasure row
// already, and account_erasures_open_uq allows no second one: the janitor stamps the row that is there, so the check does too.
//
// An IP claim that an administrator suspended is released first, as a deletion does: the trigger suspended_claim_stays refuses to delete one
// while its tenant exists, and worker_purge_tenant refuses such a tenant. Without it the check would fail on a healthy backup whenever it drew
// that tenant.
func eraseSQL(id uuid.UUID, tables, never []string) string {
	var b strings.Builder
	b.WriteString("BEGIN;\n")
	b.WriteString(restore.Mark("ip_claims"))
	fmt.Fprintf(&b, "UPDATE ctrlz.ip_claims SET state = 'released' WHERE tenant_id = '%s' AND state = 'suspended';\n", id)
	open := fmt.Sprintf("tenant_id = '%s' AND undone_at IS NULL AND done_at IS NULL", id)
	b.WriteString(restore.Mark("account_erasures"))
	fmt.Fprintf(&b, "UPDATE ctrlz.account_erasures SET purged_at = now() WHERE %s;\n", open)
	fmt.Fprintf(&b, "INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, purged_at) "+
		"SELECT '%s', 'admin', false, now() WHERE NOT EXISTS (SELECT 1 FROM ctrlz.account_erasures WHERE %s);\n", id, open)
	for _, t := range never {
		b.WriteString(restore.Mark(t))
		fmt.Fprintf(&b, "DELETE FROM ctrlz.%s WHERE tenant_id = '%s';\n", t, id)
	}
	for i := len(tables) - 1; i >= 0; i-- {
		b.WriteString(restore.Mark(tables[i]))
		fmt.Fprintf(&b, "DELETE FROM ctrlz.%s WHERE tenant_id = '%s';\n", tables[i], id)
	}
	b.WriteString(restore.Mark("tenants"))
	fmt.Fprintf(&b, "DELETE FROM ctrlz.tenants WHERE id = '%s';\n", id)
	b.WriteString(restore.Mark("commit") + "COMMIT;\n")
	return b.String()
}

// ChecksumSQL, EraseSQL and ParseSums are the statements and the reader of check 8, for the database test that runs them against the real schema.
func ChecksumSQL(tables []string) string { return checksumSQL(tables) }

// EraseSQL is eraseSQL with the tables that a tenant restore never copies taken from tenant.Never.
func EraseSQL(id uuid.UUID, tables []string) string { return eraseSQL(id, tables, neverTables()) }

func neverTables() []string {
	var out []string
	for n := range tenant.Never() {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (r *RealRig) tenantRestore(ctx context.Context) (map[string]int, error) {
	tables, err := tenant.Tables()
	if err != nil {
		return nil, err
	}
	out, err := r.Host.ScratchRun(ctx, checksumSQL(tables))
	if err != nil {
		return nil, failedAt(stepChecksum, err)
	}
	before := parseSums(out)
	var ids []string
	for id := range before["tenants"] {
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: the rehearsal database has no tenant, so nothing was restored or compared", ErrPartial)
	}
	sort.Strings(ids)
	pick, err := randomIndex(len(ids))
	if err != nil {
		return nil, err
	}
	id, err := uuid.Parse(ids[pick])
	if err != nil {
		return nil, failedAt(stepDraw, errors.New("a tenant id did not read"))
	}
	facts := map[string]int{"tenants": len(ids)}

	ex, err := tenant.ExtractScript(id)
	if err != nil {
		return facts, err
	}
	// The stage and the dump are taken while the tenant's rows exist, and the schema is dropped before the erasure so that the restore loads it again.
	if _, err := r.Host.ScratchRun(ctx, ex); err != nil {
		return facts, failedAt(stepExtract, err)
	}
	dump, err := r.Host.ScratchDump(ctx)
	if err != nil {
		return facts, failedAt(stepDump, err)
	}
	defer func() { _ = os.Remove(dump) }()
	if _, err := r.Host.ScratchRun(ctx, tenant.DropScript+eraseSQL(id, tables, neverTables())); err != nil {
		return facts, failedAt(stepErase, fmt.Errorf("the tenant could not be erased in the rehearsal: %w", err))
	}
	opsDir, err := os.MkdirTemp(r.Cfg.Ops, "rehearsal-tenant-")
	if err != nil {
		return facts, err
	}
	defer os.RemoveAll(opsDir)
	var counts tenant.Counts
	h := &rehearsalTenantHost{r: r, dump: dump}
	// Nobody signs in to the rehearsal, so a panel with no SMS gateway must not fail this check.
	opts := tenant.Options{Tenant: id, UndoErasure: true, Reason: "test", AcceptNoSignIn: true, Ops: opsDir, Out: io.Discard, Counts: &counts}
	if err := tenant.Run(ctx, h, opts); err != nil {
		step := stepRestore
		if h.failed != nil && errors.Is(err, h.failed) {
			step = h.step
		}
		return facts, failedAt(step, fmt.Errorf("the tenant restore on the rehearsal failed: %w", err))
	}
	facts["inserted"], facts["refused"] = counts.Inserted, counts.Refused
	facts["others_judged"] = len(ids) - 1

	out, err = r.Host.ScratchRun(ctx, checksumSQL(tables))
	if err != nil {
		return facts, failedAt(stepChecksumAfter, err)
	}
	if err := judgeTenant(before, parseSums(out), id.String(), counts, facts); err != nil {
		return facts, err
	}
	if len(ids) < 2 {
		// With one tenant the restore ran and brought its rows back, but "every other tenant is unchanged" judged nothing. The record is never good on that.
		return facts, fmt.Errorf("%w: the rehearsal database has one tenant, so no other tenant was judged", ErrPartial)
	}
	return facts, nil
}

// judgeTenant says whether every other tenant is unchanged and the restored one has its rows: per table at most what was staged, and in all what was staged
// less the refused ones. A Failure of it names the tables that do not agree.
func judgeTenant(before, after sums, id string, counts tenant.Counts, facts map[string]int) error {
	changed := 0
	var moved, over, short []string
	for table, per := range before {
		was := changed
		for t, b := range per {
			if t == id {
				continue
			}
			if after[table][t] != b {
				changed++
			}
		}
		for t := range after[table] {
			if _, had := per[t]; !had && t != id {
				changed++
			}
		}
		if changed > was {
			moved = append(moved, table)
		}
	}
	facts["others_changed"] = changed
	staged, got := 0, 0
	for table, per := range before {
		b, a := per[id], after[table][id]
		staged += b.rows
		got += a.rows
		switch {
		case a.rows > b.rows:
			over = append(over, table)
		case a.rows < b.rows:
			short = append(short, table)
		}
	}
	facts["rows_staged"], facts["rows_back"] = staged, got
	differ := func(tables []string, err error) error {
		sort.Strings(tables)
		return &Failure{Step: stepCompare, At: tables, Err: err}
	}
	switch {
	case changed > 0:
		return differ(moved, fmt.Errorf("%d rows of other tenants changed by the restore of one", changed))
	case len(over) > 0:
		return differ(over, errors.New("the restore brought back more rows than were staged"))
	case got != staged-counts.Refused:
		return differ(short, fmt.Errorf("the tenant has %d rows back and %d were staged with %d refused", got, staged, counts.Refused))
	}
	return nil
}

func randomIndex(n int) (int, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, errors.New("no randomness")
	}
	v := 0
	for _, x := range hex.EncodeToString(b[:])[:7] {
		v = v*16 + int(strings.IndexRune("0123456789abcdef", x))
	}
	return v % n, nil
}
