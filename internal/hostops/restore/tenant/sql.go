package tenant

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// Schema is the staging schema: in the scratch database it holds this tenant's rows cut out of the recovered point, and the dump of it is
// loaded under the same name into the live database, where the copy reads it and the transaction of the copy drops it.
const Schema = restore.ExtractSchema

// Mode says what a restore of this tenant does, from what the live database holds (the host decides it before anything is copied).
type Mode string

const (
	// ModeNew: the tenant is gone from the live database (deleted, or purged by an erasure) and every row that 9.9 does not list comes back.
	ModeNew Mode = "new"
	// ModeOnly: the tenant exists, and only the parts named by --only come back.
	ModeOnly Mode = "only"
	// ModeUndoWindow: the tenant is still `deleting` inside its seven days and an erasure waits; it is put back as it was before the
	// deletion (status and holds, from the erasure's row) and nothing is copied.
	// Either mode that undoes an erasure keeps the sanctions that the deletion ended (undoErasureSQL).
	ModeUndoWindow Mode = "undo-window"
)

// Only is one `--only` part: profile:ID, rules:PROFILE or endpoint:ID.
type Only struct {
	Kind string // profile, rules, endpoint
	ID   uuid.UUID
}

// ParseOnly reads `kind:UUID`.
func ParseOnly(s string) (Only, error) {
	k, id, ok := strings.Cut(s, ":")
	if !ok || (k != "profile" && k != "rules" && k != "endpoint") {
		return Only{}, errors.New("--only is profile:ID, rules:PROFILE or endpoint:ID")
	}
	u, err := uuid.Parse(id)
	if err != nil || u == uuid.Nil || u.String() != id {
		return Only{}, errors.New("--only takes the id in its lower-case form")
	}
	return Only{Kind: k, ID: u}, nil
}

// Spec is one copy.
type Spec struct {
	Tenant uuid.UUID
	Mode   Mode
	Only   []Only
	// UndoErasure marks the erasure row as undone (9.9). Valid with ModeNew (purged) and with ModeUndoWindow. In both the account comes
	// back with the suspension and the holds that the erasure's row says the deletion ended (undoErasureSQL).
	UndoErasure bool
	// Expect, when set, makes the transaction end in an error unless the copy inserts and refuses exactly these numbers: the audit row was
	// written with the numbers of the dry run, and a copy that differs from them must not commit (9.9).
	Expect *Counts
	// DryRun ends the transaction in a rollback; the report is read and nothing is kept.
	DryRun bool
}

// Counts are the totals the audit row carries.
type Counts struct{ Inserted, Refused int }

func (s Spec) validate() error {
	if s.Tenant == uuid.Nil {
		return errors.New("tenant restore: no tenant")
	}
	switch s.Mode {
	case ModeNew:
		if len(s.Only) != 0 {
			return errors.New("tenant restore: --only is for a tenant that exists")
		}
	case ModeOnly:
		if len(s.Only) == 0 {
			return errors.New("tenant restore: a tenant that exists needs --only")
		}
		if s.UndoErasure {
			return errors.New("tenant restore: --undo-erasure and --only are not combined")
		}
	case ModeUndoWindow:
		if !s.UndoErasure || len(s.Only) != 0 {
			return errors.New("tenant restore: a tenant inside its seven days is put back with --undo-erasure alone")
		}
	default:
		return errors.New("tenant restore: no mode")
	}
	return nil
}

// ExtractScript runs in the scratch database, as the superuser: it cuts this tenant's rows of every table that is copied (and the tenant's
// own row) into the schema Schema. A table the recovered schema does not have (a base older than the table) is skipped, and the report of
// the copy says it was absent. Every statement names the tenant id.
func ExtractScript(tenant uuid.UUID) (string, error) {
	tables, err := Tables()
	if err != nil {
		return "", err
	}
	if tenant == uuid.Nil {
		return "", errors.New("tenant restore: no tenant")
	}
	var b strings.Builder
	b.WriteString("SET statement_timeout = 0;\nDROP SCHEMA IF EXISTS " + Schema + " CASCADE;\nCREATE SCHEMA " + Schema + ";\n")
	b.WriteString("DO $x$ BEGIN\n")
	emit := func(table, col string) {
		fmt.Fprintf(&b, "IF to_regclass('ctrlz.%s') IS NOT NULL THEN CREATE TABLE %s.%s AS SELECT * FROM ctrlz.%s WHERE %s = '%s'; END IF;\n",
			table, Schema, table, table, col, tenant)
	}
	emit("tenants", "id")
	for _, t := range tables {
		emit(t, "tenant_id")
	}
	b.WriteString("END $x$;\n")
	return b.String(), nil
}

// DropScript removes the staging schema from a database. It names no tenant: it holds none of the live rows.
const DropScript = "DROP SCHEMA IF EXISTS " + Schema + " CASCADE;\n"

// overrides are the columns that a restored row does not take from the point in time. Each value is SQL over the staging row `s`.
func overrides(table string) map[string]string {
	switch table {
	case "users":
		// A person that comes back signs in by OTP and enrols again (9.9): nothing that proves a person survives.
		// The end of a one-time password goes with the password: the CHECK users_one_time_password holds a password for every expiry, so
		// an expiry that stayed would refuse the whole copy of a tenant with a user that an administrator made or gave a new password.
		// must_reset stays, so such a user still has to choose a password of their own.
		return map[string]string{"password_hash": "NULL", "password_expires_at": "NULL", "totp_secret_ct": "NULL", "totp_enabled_at": "NULL", "totp_last_step": "NULL", "enforce_passkey": "false"}
	case "endpoints":
		// An Endpoint that returns has neither its old resolver id nor its old token (X7): `hard_disabled` with random ones, then rotated.
		return map[string]string{"admin_state": "'hard_disabled'", "resolver_id": "pg_temp.rand_resolver()",
			"doh_token_hash": "CASE WHEN s.doh_token_hash IS NULL THEN NULL ELSE pg_temp.rand_hash() END",
			// The claim link is the Endpoint's third secret (D82): a returned Endpoint has no link until its owner presses New link.
			"claim_link_hash": "NULL", "claim_link_ct": "NULL", "claim_link_key": "NULL", "claim_link_at": "NULL"}
	case "ip_claims":
		// The address may be another network's now (9.9): a claim comes back released, never as proof. D148: claims end only in
		// active, suspended or released.
		return map[string]string{"state": "'released'", "proof_method": "NULL", "proven_at": "NULL", "grace_until": "NULL", "first_grace_at": "NULL"}
	}
	return nil
}

// guard keeps a text that is spliced into a dollar-quoted literal from ending it. Every text here is a constant or a canonical uuid, so this
// holds by construction; the check is for the next edit.
func guard(s string) string {
	if strings.Contains(s, "$w$") || strings.Contains(s, "$o$") {
		panic("tenant restore: a generated text holds a quote tag")
	}
	return s
}

func lit(id uuid.UUID) string { return "'" + id.String() + "'" }

// parentExists is `EXISTS (SELECT 1 FROM ctrlz.PARENT p WHERE p.pc = s.cc AND ...)` for a key of the row s.
func (k fk) parentExists() string {
	conds := make([]string, len(k.ChildCols))
	for i := range k.ChildCols {
		conds[i] = "p." + k.ParentCols[i] + " = s." + k.ChildCols[i]
	}
	return "EXISTS (SELECT 1 FROM ctrlz." + k.Parent + " p WHERE " + strings.Join(conds, " AND ") + ")"
}

// present is "the key may be skipped": a NULL in any column but tenant_id switches a composite key off, as the server does.
func (k fk) present() string {
	var nulls []string
	for _, c := range k.ChildCols {
		if c != "tenant_id" {
			nulls = append(nulls, "s."+c+" IS NULL")
		}
	}
	if len(nulls) == 0 {
		return k.parentExists()
	}
	return "(" + strings.Join(nulls, " OR ") + " OR " + k.parentExists() + ")"
}

// closure is the set of tables a root table brings along: the tables that have a `cascade` key to one in the set (the rows the parent
// owns). A key of another kind (restrict, no_action, set_null) names a row that owns nothing here: an Endpoint points at a profile, and
// restoring the profile does not bring the Endpoint back.
func closure(c *fixtures, roots []string) map[string]bool {
	in := map[string]bool{}
	for _, t := range c.tenant {
		in[t] = true
	}
	set := map[string]bool{}
	var work []string
	for _, r := range roots {
		set[r] = true
		work = append(work, r)
	}
	for len(work) > 0 {
		p := work[0]
		work = work[1:]
		for _, t := range c.tenant {
			if set[t] {
				continue
			}
			for _, k := range c.fks[t] {
				if k.Parent == p && k.OnDelete == "cascade" && in[t] {
					set[t] = true
					work = append(work, t)
					break
				}
			}
		}
	}
	return set
}

type rootCond struct {
	table string
	cond  string // over the alias given
}

func rootsOf(only []Only) []rootCond {
	var out []rootCond
	for _, o := range only {
		switch o.Kind {
		case "profile":
			out = append(out, rootCond{"profiles", "%s.id = " + lit(o.ID)})
		case "endpoint":
			out = append(out, rootCond{"endpoints", "%s.id = " + lit(o.ID)})
		case "rules":
			out = append(out, rootCond{"rule_folders", "%s.profile_id = " + lit(o.ID)}, rootCond{"rules", "%s.profile_id = " + lit(o.ID)})
		}
	}
	return out
}

// selected is the condition that the staging row `alias` of table is one of the rows --only asked for: it is a root row, or it hangs by a
// cascade key from a selected row.
func selected(c *fixtures, roots []rootCond, set map[string]bool, table, alias string, depth int) string {
	var parts []string
	for _, r := range roots {
		if r.table == table {
			parts = append(parts, "("+fmt.Sprintf(r.cond, alias)+")")
		}
	}
	if depth < 8 {
		for _, k := range c.fks[table] {
			if k.OnDelete != "cascade" || !set[k.Parent] || k.Parent == "tenants" {
				continue
			}
			pa := "q" + strconv.Itoa(depth+1)
			conds := make([]string, len(k.ChildCols))
			for i := range k.ChildCols {
				conds[i] = pa + "." + k.ParentCols[i] + " = " + alias + "." + k.ChildCols[i]
			}
			sub := selected(c, roots, set, k.Parent, pa, depth+1)
			if sub == "false" {
				continue
			}
			parts = append(parts, "EXISTS (SELECT 1 FROM "+Schema+"."+k.Parent+" "+pa+" WHERE "+strings.Join(conds, " AND ")+" AND "+sub+")")
		}
	}
	if len(parts) == 0 {
		return "false"
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// put is one call of pg_temp.put: the scope (what the table brings), the full condition (the scope and the keys that must hold), and the
// columns that take another value.
type put struct {
	Table, Scope, Where string
	Over                map[string]string
}

func (p put) sql() string {
	keys := make([]string, 0, len(p.Over))
	for k := range p.Over {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var o strings.Builder
	o.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			o.WriteString(",")
		}
		// JSON: the values hold single quotes and no double quote or backslash.
		o.WriteString(`"` + k + `":"` + p.Over[k] + `"`)
	}
	o.WriteString("}")
	// The mark names the table if the put fails.
	return restore.Mark(p.Table) + "SELECT pg_temp.put('" + p.Table + "', $w$" + guard(p.Scope) + "$w$, $w$" + guard(p.Where) + "$w$, $o$" + guard(o.String()) + "$o$::jsonb);\n"
}

// plan lists the puts of a copy in order.
func (s Spec) plan() ([]put, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	if s.Mode == ModeUndoWindow {
		return nil, nil
	}
	c, err := load()
	if err != nil {
		return nil, err
	}
	var puts []put
	tid := lit(s.Tenant)
	if s.Mode == ModeNew {
		puts = append(puts, put{Table: "tenants", Scope: "s.id = " + tid, Where: "s.id = " + tid, Over: map[string]string{
			// A plan that is gone becomes the default plan (9.9); the report counts it.
			"plan_id": "CASE WHEN EXISTS (SELECT 1 FROM ctrlz.plans p WHERE p.id = s.plan_id) THEN s.plan_id ELSE (SELECT id FROM ctrlz.plans WHERE is_default) END",
			// A tenant that was `deleting` at the point comes back active: the point is where the person wanted it (9.9).
			"status":     "CASE WHEN s.status = 'deleting' THEN 'active' ELSE s.status END",
			"deleted_at": "NULL",
		}})
	}
	var roots []rootCond
	var set map[string]bool
	if s.Mode == ModeOnly {
		roots = rootsOf(s.Only)
		var names []string
		for _, r := range roots {
			names = append(names, r.table)
		}
		set = closure(c, names)
	}
	for _, t := range c.order {
		if s.Mode == ModeOnly && !set[t] {
			continue
		}
		scope := "s.tenant_id = " + tid
		if s.Mode == ModeOnly {
			scope += " AND " + selected(c, roots, set, t, "s", 0)
		}
		// authorized_ips and DDNS hosts come only with an Endpoint that the live database does not have (9.9): what an existing one has
		// was set by its tenant, and a restore adds no address to an Endpoint that is in use.
		if t == "authorized_ips" || t == "endpoint_ddns_hosts" {
			scope += " AND s.endpoint_id IN (SELECT id FROM ep_new)"
		}
		where := scope
		over := map[string]string{}
		for k, v := range overrides(t) {
			over[k] = v
		}
		for _, k := range c.fks[t] {
			if k.Parent == "tenants" {
				continue
			}
			if len(k.NullCols) > 0 {
				// A parent that is gone sets the column to NULL, as the foreign key itself would have done when the parent was deleted.
				for _, col := range k.NullCols {
					over[col] = "CASE WHEN " + k.present() + " THEN s." + col + " ELSE NULL END"
				}
				continue
			}
			where += " AND " + k.present()
		}
		puts = append(puts, put{Table: t, Scope: scope, Where: where, Over: over})
	}
	return puts, nil
}

// CopyScript is the script of the live database: one superuser transaction that adds the rows and prints a report.
func CopyScript(s Spec) (string, error) {
	puts, err := s.plan()
	if err != nil {
		return "", err
	}
	tid := lit(s.Tenant)
	var b strings.Builder
	b.WriteString("BEGIN;\n")
	// The role's own limits do not apply to a restore, which is one long superuser transaction.
	b.WriteString("SET LOCAL lock_timeout = '60s';\nSET LOCAL statement_timeout = 0;\nSET LOCAL transaction_timeout = 0;\nSET LOCAL idle_in_transaction_session_timeout = 0;\n")
	b.WriteString(helpersSQL)
	if s.Mode != ModeUndoWindow {
		// The Endpoints that the live database lacks: the only ones whose addresses and DDNS hosts come back, and the ones to rotate.
		b.WriteString(restore.Mark("endpoints"))
		b.WriteString("DO $x$ BEGIN IF to_regclass('" + Schema + ".endpoints') IS NOT NULL THEN INSERT INTO ep_new SELECT s.id FROM " + Schema +
			".endpoints s WHERE s.tenant_id = " + tid + " AND NOT EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = s.tenant_id AND e.id = s.id); END IF; END $x$;\n")
	}
	if s.Mode == ModeNew {
		// A phone that another account has stops the run before the first insert (9.9).
		b.WriteString(restore.Mark("users"))
		b.WriteString("DO $x$ BEGIN IF to_regclass('" + Schema + ".users') IS NOT NULL AND EXISTS (SELECT 1 FROM " + Schema + ".users s JOIN ctrlz.users l ON l.phone_e164 = s.phone_e164 " +
			"WHERE s.tenant_id = " + tid + " AND NOT (l.tenant_id = s.tenant_id AND l.id = s.id)) THEN RAISE EXCEPTION 'tenant restore: a phone number of the tenant belongs to another account'; END IF; END $x$;\n")
	}
	for _, p := range puts {
		b.WriteString(p.sql())
	}
	if s.Mode == ModeUndoWindow || s.UndoErasure {
		b.WriteString(undoErasureSQL(tid, s.Mode))
	}
	// What the copy changed is marked for the compiler: every profile of the tenant (the list is small, and a recompile that finds nothing
	// new is cheap) and the Endpoint set, as MarkDirty does in the application.
	b.WriteString(restore.Mark("policy_outbox"))
	b.WriteString("INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) SELECT " + tid + ", 'profile', p.id, (SELECT b FROM batch) FROM ctrlz.profiles p WHERE p.tenant_id = " + tid + " ON CONFLICT DO NOTHING;\n")
	b.WriteString("INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES (" + tid + ", 'endpoint_set', " + tid + ", (SELECT b FROM batch)) ON CONFLICT DO NOTHING;\n")
	b.WriteString(restore.Mark("notifications"))
	b.WriteString("INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params) VALUES (" + tid + ", 'tenant_restored', 'warning', '{}');\n")
	b.WriteString("INSERT INTO rotate SELECT e.id FROM ep_new e WHERE EXISTS (SELECT 1 FROM ctrlz.endpoints l WHERE l.tenant_id = " + tid + " AND l.id = e.id);\n")
	if s.Expect != nil && !s.DryRun {
		b.WriteString(restore.Mark("compare_counts"))
		fmt.Fprintf(&b, "DO $x$ BEGIN IF (SELECT coalesce(sum(inserted), 0) FROM rep) <> %d OR (SELECT coalesce(sum(selected - present - inserted), 0) FROM rep) <> %d "+
			"THEN RAISE EXCEPTION 'tenant restore: the copy differs from the dry run'; END IF; END $x$;\n", s.Expect.Inserted, s.Expect.Refused)
	}
	b.WriteString(reportSQL)
	if s.Mode == ModeNew {
		b.WriteString("SELECT 'plan_default|1' FROM ctrlz.tenants t JOIN " + Schema + ".tenants s ON s.id = t.id WHERE t.id = " + tid + " AND t.plan_id IS DISTINCT FROM s.plan_id;\n")
	}
	b.WriteString("DROP SCHEMA IF EXISTS " + Schema + " CASCADE;\n")
	if s.DryRun {
		b.WriteString("ROLLBACK;\n")
	} else {
		// A deferred constraint fails here and not at the row that broke it.
		b.WriteString(restore.Mark("commit") + "COMMIT;\n")
	}
	return b.String(), nil
}

// undoErasureSQL ends the open erasure and keeps what the deletion ended, as ctrlz_fn.admin_undo_delete does (p7-admin-ops 5.11): a
// suspended account comes back suspended, and the account hold and the Endpoint holds that the deletion released come back. Without that
// the host door would lift a sanction that the panel's door keeps. It is not a call of that function, which refuses after the seven days and
// once the erasure began and writes its own notice, while an operator on the host is allowed past both and this run writes
// `tenant_restored`.
//
// The two modes differ in which tenant row the facts go on. Inside the window it is the one that is still `deleting`, which becomes
// `active` unless the facts say suspended, and nothing else is touched. For a purged account it is the row that this run has just re-made
// from the point in time, whatever status it was copied with: the point is often one inside the window, where the holds were already
// released, so its own columns say nothing of them. The facts only add: a status or a hold that the point has is never cleared, and an
// account with no recorded facts stays as it was copied.
//
// The days of auto_delete start again, as at the panel's undo (0216): while the account was ending nobody could use its addresses, and
// the sweep would release those that were quiet only for that.
//
// The facts are those of the newest erasure that is not undone. The statements that read the row come before the one that ends it, and the
// Endpoints before the tenant's status is moved, which their condition asks about. The line `kept` tells the operator that the account does
// not come back free.
//
// An account with a row in restore_phones comes back suspended whatever its erasure says: a restore found two numbers and neither is known to
// be the owner's (9.7). The status trigger that refuses `active` for such an account (0139) does not ask a superuser session, which this is,
// so the statement asks itself. The line `unsettled` makes the run name the command that settles it.
//
// The live schema may be older than this tool: after `restore full --release` it is that release's, and a release before migration 0211
// records nothing that a deletion ended (9.7). So the facts are read into a temporary table, by dynamic SQL behind a test for the column,
// since a plain statement that names it would fail there whatever its condition. Without the column the table stays empty, the account
// comes back as that release's own undo would give it, and the line `nofacts` has the run tell the operator to check its sanctions.
func undoErasureSQL(tid string, mode Mode) string {
	recorded := "EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'ctrlz.account_erasures'::regclass AND attname = 'was_suspended' AND NOT attisdropped)"
	read := "CREATE TEMP TABLE kept (suspended boolean NOT NULL, held boolean NOT NULL, endpoint_ids uuid[] NOT NULL) ON COMMIT DROP;\n" +
		"DO $x$ BEGIN IF " + recorded + " THEN EXECUTE $e$INSERT INTO pg_temp.kept " +
		"SELECT was_suspended, was_held, held_endpoint_ids FROM ctrlz.account_erasures WHERE tenant_id = " + tid +
		" AND undone_at IS NULL ORDER BY requested_at DESC LIMIT 1$e$; END IF; END $x$;\n" +
		"SELECT 'nofacts|1' WHERE NOT " + recorded + ";\n"
	fact := func(col string) string { return "(SELECT a." + col + " FROM pg_temp.kept a)" }
	endpointsIf, tenantIf, otherwise := "", "", "status"
	if mode == ModeUndoWindow {
		endpointsIf = " AND EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = " + tid + " AND t.status = 'deleting')"
		tenantIf = " AND status = 'deleting'"
		otherwise = "'active'"
	}
	unsettled := "EXISTS (SELECT 1 FROM ctrlz.restore_phones r WHERE r.tenant_id = " + tid + ")"
	return restore.Mark("account_erasures") + read +
		"SELECT 'kept|1' FROM pg_temp.kept a WHERE a.suspended OR a.held OR cardinality(a.endpoint_ids) > 0;\n" +
		"SELECT 'unsettled|1' WHERE " + unsettled + ";\n" +
		restore.Mark("endpoints") +
		"UPDATE ctrlz.endpoints SET admin_hold = true WHERE tenant_id = " + tid +
		" AND id = ANY (coalesce(" + fact("endpoint_ids") + ", '{}'::uuid[]))" + endpointsIf + ";\n" +
		restore.Mark("ip_claims") +
		"UPDATE ctrlz.ip_claims SET updated_at = pg_catalog.now() WHERE tenant_id = " + tid + " AND state = 'active' AND auto_delete" + endpointsIf + ";\n" +
		restore.Mark("tenants") +
		"UPDATE ctrlz.tenants SET status = CASE WHEN coalesce(" + fact("suspended") + ", false) OR " + unsettled + " THEN 'suspended' ELSE " + otherwise + " END, " +
		"admin_hold = admin_hold OR coalesce(" + fact("held") + ", false), deleted_at = NULL, purge_seq = NULL " +
		"WHERE id = " + tid + tenantIf + ";\n" +
		restore.Mark("account_erasures") +
		"UPDATE ctrlz.account_erasures SET undone_at = pg_catalog.now() WHERE tenant_id = " + tid + " AND undone_at IS NULL;\n"
}

// helpersSQL is the temporary state of one copy and the function that does a table.
const helpersSQL = `CREATE TEMP TABLE rep (tbl text NOT NULL, selected bigint NOT NULL, present bigint NOT NULL, inserted bigint NOT NULL, absent boolean NOT NULL) ON COMMIT DROP;
CREATE TEMP TABLE rotate (id uuid NOT NULL) ON COMMIT DROP;
CREATE TEMP TABLE ep_new (id uuid NOT NULL) ON COMMIT DROP;
CREATE TEMP TABLE batch (b uuid NOT NULL) ON COMMIT DROP;
INSERT INTO batch VALUES (gen_random_uuid());
CREATE OR REPLACE FUNCTION pg_temp.rand_resolver() RETURNS text LANGUAGE sql AS $$
  SELECT (SELECT string_agg(substr('abcdefghijklmnopqrstuvwxyz234567', 1 + (get_byte(u, i) & 31), 1), '') FROM (SELECT uuid_send(gen_random_uuid()) u) s, generate_series(0, 12) i)
      || (SELECT string_agg(substr('abcdefghijklmnopqrstuvwxyz234567', 1 + (get_byte(u, i) & 31), 1), '') FROM (SELECT uuid_send(gen_random_uuid()) u) s, generate_series(0, 12) i)
$$;
CREATE OR REPLACE FUNCTION pg_temp.rand_hash() RETURNS bytea LANGUAGE sql AS $$ SELECT sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())) $$;
-- put(): the rows of the staging table that pass WHERE go into ctrlz.TBL, for the columns that both have (a column that the live schema added
-- keeps its default; one that it dropped is ignored). A column named in OVER takes that expression instead. A row whose key exists is left, and
-- so is a row that a unique value refuses; the report tells the three apart. SCOPE is the rows the part asked for, WHERE adds the parents that
-- the row needs in the live database.
CREATE OR REPLACE FUNCTION pg_temp.put(tbl text, scope text, cond text, ov jsonb) RETURNS void LANGUAGE plpgsql AS $f$
DECLARE cols text; sel text; pk text; n_scope bigint; n_present bigint := 0; n_ins bigint;
BEGIN
  IF to_regclass(format('` + Schema + `.%I', tbl)) IS NULL THEN
    INSERT INTO rep VALUES (tbl, 0, 0, 0, true);
    RETURN;
  END IF;
  SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum),
         string_agg(coalesce(ov->>a.attname, 's.' || quote_ident(a.attname)), ', ' ORDER BY a.attnum)
    INTO cols, sel
    FROM pg_attribute a
   WHERE a.attrelid = format('ctrlz.%I', tbl)::regclass AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
     AND EXISTS (SELECT 1 FROM pg_attribute b WHERE b.attrelid = format('` + Schema + `.%I', tbl)::regclass AND b.attname = a.attname AND NOT b.attisdropped);
  IF cols IS NULL THEN
    INSERT INTO rep VALUES (tbl, 0, 0, 0, true);
    RETURN;
  END IF;
  EXECUTE format('SELECT count(*) FROM ` + Schema + `.%I s WHERE %s', tbl, scope) INTO n_scope;
  SELECT string_agg(format('l.%1$I = s.%1$I', a.attname), ' AND ') INTO pk
    FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
   WHERE i.indrelid = format('ctrlz.%I', tbl)::regclass AND i.indisprimary;
  EXECUTE format('SELECT count(*) FROM ` + Schema + `.%I s WHERE %s AND EXISTS (SELECT 1 FROM ctrlz.%I l WHERE %s)', tbl, scope, tbl, pk) INTO n_present;
  EXECUTE format('INSERT INTO ctrlz.%I (%s) SELECT %s FROM ` + Schema + `.%I s WHERE %s ON CONFLICT DO NOTHING', tbl, cols, sel, tbl, cond);
  GET DIAGNOSTICS n_ins = ROW_COUNT;
  INSERT INTO rep VALUES (tbl, n_scope, n_present, n_ins, false);
END $f$;
`

// reportSQL is what the copy prints before it ends, one line a row. A plan that was replaced by the default is counted by the tenants row
// alone, and is told apart by the plan id the row now has.
const reportSQL = `SELECT 'rep|' || tbl || '|' || selected || '|' || present || '|' || inserted || '|' || (selected - present - inserted) || '|' || CASE WHEN absent THEN 'absent' ELSE 'ok' END FROM rep ORDER BY tbl;
SELECT 'rotate|' || id FROM rotate ORDER BY id;
`

// Report is what the copy printed.
type Report struct {
	Tables []TableCount
	Rotate []uuid.UUID
	// PlanDefault is true when the tenant's plan was gone and the default plan took its place.
	PlanDefault bool
	// Kept is true when the erasure that is undone had ended a suspension or a hold, which the account comes back with.
	Kept bool
	// Unsettled is true when a restore left a number of the account to settle, so it comes back suspended (9.7).
	Unsettled bool
	// NoFacts is true when the live schema records nothing that the deletion ended, so the account comes back with no sanction of it.
	NoFacts bool
}

// TableCount is one table. Refused is what a unique value or a missing parent kept out.
type TableCount struct {
	Table                                string
	Selected, Present, Inserted, Refused int
	Absent                               bool // the recovered schema had no such table (or no column in common)
}

// Totals are the numbers of the audit row.
func (r Report) Totals() Counts {
	var c Counts
	for _, t := range r.Tables {
		c.Inserted += t.Inserted
		c.Refused += t.Refused
	}
	return c
}

// ParseReport reads the lines of a copy; command tags and anything else are ignored.
func ParseReport(out string) (Report, error) {
	var r Report
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		f := strings.Split(line, "|")
		switch f[0] {
		case "rep":
			if len(f) != 7 {
				return r, errors.New("tenant restore: a report line is malformed")
			}
			var n [4]int
			for i := range n {
				v, err := strconv.Atoi(f[2+i])
				if err != nil || v < 0 {
					return r, errors.New("tenant restore: a report count is not a number")
				}
				n[i] = v
			}
			r.Tables = append(r.Tables, TableCount{Table: f[1], Selected: n[0], Present: n[1], Inserted: n[2], Refused: n[3], Absent: f[6] == "absent"})
		case "plan_default":
			r.PlanDefault = true
		case "kept":
			r.Kept = true
		case "unsettled":
			r.Unsettled = true
		case "nofacts":
			r.NoFacts = true
		case "rotate":
			if len(f) != 2 {
				return r, errors.New("tenant restore: a rotate line is malformed")
			}
			id, err := uuid.Parse(f[1])
			if err != nil {
				return r, errors.New("tenant restore: a rotate line holds no id")
			}
			r.Rotate = append(r.Rotate, id)
		}
	}
	return r, nil
}
