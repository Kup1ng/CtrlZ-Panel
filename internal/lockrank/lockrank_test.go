package lockrank_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/lockrank"
)

func tables(ts []lockrank.Touch) string {
	var out []string
	for _, t := range ts {
		s := t.Table
		switch t.Mode {
		case lockrank.KeyShare:
			s += ":ks"
		case lockrank.Insert:
			s += ":ins"
		}
		if t.NoWait {
			s += ":skip"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func TestAnalyze(t *testing.T) {
	for _, c := range []struct {
		name, sql, want string
	}{
		{"a plain read takes nothing", `SELECT id FROM ctrlz.sessions WHERE id = $1`, ""},
		{"an update", `UPDATE ctrlz.sessions SET revoked_at = now() WHERE id = $1`, "sessions"},
		{"an insert takes key shares on its parents first", `INSERT INTO ctrlz.refresh_tokens (tenant_id, session_id, user_id) VALUES ($1, $2, $3)`, "users:ks sessions:ks refresh_tokens:ins"},
		// The hub inserts an auto client with no profile: the omitted ON DELETE SET NULL columns are NULL and take no key
		// share, so the insert can follow the Endpoint's lock (p4-nodes 5.4). Naming the column brings the parent back.
		{"an insert that omits a nullable key takes no key share on its parent", `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, source) VALUES ($1, $2, $3, 'auto')`, "endpoints:ks clients:ins"},
		{"an insert that names the nullable key takes the key share", `INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, profile_id) VALUES ($1, $2, $3, $4)`, "profiles:ks endpoints:ks clients:ins"},
		{"an insert with no column list keeps every parent", `INSERT INTO ctrlz.clients VALUES ($1, $2, $3)`, "profiles:ks endpoints:ks clients:ins"},
		{"FOR NO KEY UPDATE", `SELECT 1 FROM ctrlz.users WHERE id = $1 FOR NO KEY UPDATE`, "users"},
		{"FOR KEY SHARE", `SELECT 1 FROM ctrlz.users WHERE id = $1 FOR KEY SHARE`, "users:ks"},
		{"OF names the table that is locked", `SELECT 1 FROM ctrlz.users u JOIN ctrlz.tenants t ON t.id = u.tenant_id WHERE u.id = $1 FOR NO KEY UPDATE OF u`, "users"},
		{"without OF every table of the query is locked", `SELECT 1 FROM ctrlz.sessions s JOIN ctrlz.refresh_tokens r ON r.session_id = s.id FOR UPDATE`, "sessions refresh_tokens"},
		{"SKIP LOCKED never waits", `UPDATE ctrlz.otp_challenges o SET delivery_attempts = 1 WHERE o.id IN (SELECT c.id FROM ctrlz.otp_challenges c ORDER BY c.created_at LIMIT 5 FOR UPDATE SKIP LOCKED)`, "otp_challenges:skip otp_challenges:skip"},
		{"a lock in a subquery does not reach the outer tables", `SELECT 1 FROM ctrlz.sessions s WHERE s.id IN (SELECT r.session_id FROM ctrlz.refresh_tokens r FOR UPDATE)`, "refresh_tokens"},
		{"an upsert is a write on the conflicting row", `INSERT INTO ctrlz.sms_counters AS c (day, scope, key, count) VALUES ($1, $2, $3, 1) ON CONFLICT (day, scope, key) DO UPDATE SET count = c.count + 1`, "sms_counters"},
		{"DO NOTHING is an insert", `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, "alerts:ins"},
		{"the audit advisory lock", `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.audit_log', 0))`, "audit_log"},
		{"the config log advisory lock", `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.config_log', 0))`, "config_log"},
		{"a comment hides nothing and shows nothing", "-- FOR UPDATE ctrlz.users\nSELECT 1 /* UPDATE ctrlz.sessions */", ""},
		{"a string hides its words", `SELECT 'FOR UPDATE' FROM ctrlz.sessions`, ""},
		{"a function call applies the declared ranks", `SELECT ctrlz_fn.admin_revoke_user_sessions($1)`, "sessions refresh_tokens"},
		{"a plpgsql loop is not a lock", `FOR r IN SELECT 1 FROM ctrlz.sessions LOOP END LOOP`, ""},
		{"delete reaches the cascade", `DELETE FROM ctrlz.sessions WHERE id = $1`, "sessions refresh_tokens"},
		// db-r5-2: the same table written in the other ways Postgres accepts.
		{"a quoted schema and table", `UPDATE "ctrlz"."sessions" SET revoked_at = now() WHERE id = $1`, "sessions"},
		{"spaces around the dot", `UPDATE ctrlz . sessions SET revoked_at = now() WHERE id = $1`, "sessions"},
		{"a CTE name is a from-list item", `WITH s AS (SELECT id FROM ctrlz.sessions) UPDATE ctrlz.refresh_tokens SET revoked_at = now() WHERE session_id IN (SELECT id FROM s)`, "refresh_tokens"},
		{"functions and catalogs are from-list items", `SELECT x FROM unnest($1::uuid[]) AS x, pg_catalog.pg_class c`, ""},
		{"FROM inside EXTRACT and TRIM is syntax", `SELECT EXTRACT(EPOCH FROM now() - created_at), TRIM(BOTH ' ' FROM name) FROM ctrlz.sessions`, ""},
		{"IS DISTINCT FROM is an operator", `SELECT 1 FROM ctrlz.sessions WHERE a IS DISTINCT FROM b`, ""},
		{"INTO of a plpgsql select is a variable", `SELECT id INTO v_id FROM ctrlz.sessions WHERE id = $1`, ""},
		{"DELETE USING a ctrlz table", `DELETE FROM ctrlz.sessions s USING ctrlz.users u WHERE u.id = s.user_id`, "sessions refresh_tokens"},
		// db-r6-2: ONLY names the same table, and the readers looked at the word before it.
		{"UPDATE ONLY", `UPDATE ONLY ctrlz.sessions SET revoked_at = now() WHERE id = $1`, "sessions"},
		{"DELETE FROM ONLY reaches the cascade", `DELETE FROM ONLY ctrlz.sessions WHERE id = $1`, "sessions refresh_tokens"},
		{"an update followed by a comment", "UPDATE ctrlz.sessions /* why */ SET revoked_at = now() WHERE id = $1", "sessions"},
	} {
		got, err := lockrank.Analyze(c.sql)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if g := tables(got); g != c.want {
			t.Errorf("%s: got %q, want %q", c.name, g, c.want)
		}
	}
}

func TestAnalyzeRefuses(t *testing.T) {
	for _, c := range []struct{ name, sql string }{
		{"an unranked table", `UPDATE ctrlz.brand_new SET a = 1`},
		{"an unranked table in a lock clause", `SELECT 1 FROM ctrlz.brand_new FOR UPDATE`},
		{"a function with no declared ranks", `SELECT * FROM ctrlz_fn.brand_new($1)`},
		{"an advisory lock on an unranked key", `SELECT pg_advisory_xact_lock(42)`},
		{"a session-level advisory lock", `SELECT pg_advisory_lock(1)`},
		{"a lock clause with no table", `SELECT 1 FOR UPDATE`},
		{"dollar quoting", `SELECT $$x$$ FROM ctrlz.sessions`},
		// db-r5-2: the search_path finds a table written without its schema, the
		// lock order did not. Each shape below ran in the database and was classified
		// as touching nothing.
		{"an update without the schema", `UPDATE sessions SET revoked_at = now() WHERE id = $1`},
		{"an insert without the schema", `INSERT INTO refresh_tokens (tenant_id, session_id, user_id) VALUES ($1, $2, $3)`},
		{"a delete without the schema", `DELETE FROM users WHERE id = $1`},
		{"a delete using a table without the schema", `DELETE FROM ctrlz.sessions s USING users u WHERE u.id = s.user_id`},
		{"a lock on a table without the schema", `SELECT 1 FROM sessions WHERE id = $1 FOR UPDATE`},
		{"a join without the schema", `SELECT 1 FROM ctrlz.sessions s JOIN users u ON u.id = s.user_id`},
		{"a second from-list item without the schema", `SELECT 1 FROM ctrlz.sessions s, users u WHERE u.id = s.user_id`},
		{"a subquery table without the schema", `SELECT 1 FROM ctrlz.sessions WHERE user_id IN (SELECT id FROM users)`},
		{"an update from a table without the schema", `UPDATE ctrlz.sessions s SET revoked_at = now() FROM users u WHERE u.id = s.user_id`},
		{"another schema", `UPDATE other.sessions SET a = 1`},
		{"a quoted table without the schema", `UPDATE "sessions" SET a = 1`},
		{"a quoted name that is not the table", `UPDATE "ctrlz"."Sessions" SET a = 1`},
		{"a merge target", `MERGE INTO sessions USING ctrlz.users ON true WHEN MATCHED THEN DO NOTHING`},
		{"a merge into a ranked table", `MERGE INTO ctrlz.users u USING ctrlz.sessions s ON true WHEN MATCHED THEN DELETE`},
		{"a merge into a quoted table", `MERGE INTO "ctrlz"."users" USING ctrlz.sessions s ON true WHEN MATCHED THEN DELETE`},
		{"truncate", `TRUNCATE ctrlz.sessions`},
		{"lock table", `LOCK TABLE ctrlz.sessions IN ACCESS EXCLUSIVE MODE`},
		{"a write whose target is a subquery", `UPDATE (SELECT 1) SET a = 1`},
	} {
		if _, err := lockrank.Analyze(c.sql); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
}

func apply(t *testing.T, st *lockrank.State, sql string) error {
	t.Helper()
	ts, err := lockrank.Analyze(sql)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return st.Acquire(ts)
}

func TestStateOrder(t *testing.T) {
	const (
		lockUser    = `SELECT 1 FROM ctrlz.users WHERE id = $1 FOR NO KEY UPDATE`
		keyShare    = `SELECT 1 FROM ctrlz.users WHERE id = $1 FOR KEY SHARE`
		lockSession = `SELECT 1 FROM ctrlz.sessions WHERE id = $1 FOR UPDATE`
		rotate      = `UPDATE ctrlz.refresh_tokens SET rotated_at = now() WHERE id = $1`
		touchSess   = `UPDATE ctrlz.sessions SET idle_expires_at = $2 WHERE id = $1`
		newRefresh  = `INSERT INTO ctrlz.refresh_tokens (tenant_id, session_id, user_id) VALUES ($1, $2, $3)`
		audit       = `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.audit_log', 0))`
		setNotice   = `UPDATE ctrlz.admin_users SET pending_notice = $2 WHERE id = $1`
		setGateway  = `UPDATE ctrlz.sms_gateways SET credentials_ct = $2 WHERE id = $1`
	)
	t.Run("the order of spec 4.4 passes", func(t *testing.T) {
		var st lockrank.State
		for _, q := range []string{lockUser, lockSession, rotate, newRefresh} {
			if err := apply(t, &st, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	t.Run("a lock already held can be asked for again", func(t *testing.T) {
		// Refresh: the user's key share first, so the key share its new refresh row
		// takes later is one it already holds.
		var st lockrank.State
		for _, q := range []string{keyShare, lockSession, rotate, touchSess, newRefresh} {
			if err := apply(t, &st, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	t.Run("the refresh insert without the user first is refused", func(t *testing.T) {
		// The db-r4-1 shape: the session is held and the insert wants the user.
		var st lockrank.State
		if err := apply(t, &st, lockSession); err != nil {
			t.Fatal(err)
		}
		err := apply(t, &st, newRefresh)
		var oe *lockrank.OrderError
		if !errors.As(err, &oe) || oe.Table != "users" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a key share is not an upgrade path", func(t *testing.T) {
		var st lockrank.State
		for _, q := range []string{keyShare, lockSession} {
			if err := apply(t, &st, q); err != nil {
				t.Fatal(err)
			}
		}
		if err := apply(t, &st, lockUser); err == nil {
			t.Fatal("NO KEY UPDATE after a key share and a session lock was allowed")
		}
	})
	t.Run("the audit lock is last", func(t *testing.T) {
		var st lockrank.State
		for _, q := range []string{setNotice, setGateway, audit} {
			if err := apply(t, &st, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		var late lockrank.State
		if err := apply(t, &late, audit); err != nil {
			t.Fatal(err)
		}
		if err := apply(t, &late, setNotice); err == nil {
			t.Fatal("an admin row after the audit lock was allowed (admin-r3-3)")
		}
	})
	t.Run("a gateway after the audit lock is refused", func(t *testing.T) {
		var st lockrank.State
		if err := apply(t, &st, audit); err != nil {
			t.Fatal(err)
		}
		if err := apply(t, &st, setGateway); err == nil {
			t.Fatal("sms_gateways after the audit lock was allowed")
		}
	})
	t.Run("a statement that never waits is not refused", func(t *testing.T) {
		var st lockrank.State
		if err := apply(t, &st, setGateway); err != nil {
			t.Fatal(err)
		}
		const claim = `UPDATE ctrlz.otp_challenges o SET delivery_attempts = 1 WHERE o.id IN (SELECT c.id FROM ctrlz.otp_challenges c LIMIT 5 FOR UPDATE SKIP LOCKED)`
		ts, err := lockrank.Analyze(claim)
		if err != nil {
			t.Fatal(err)
		}
		var skip []lockrank.Touch
		for _, x := range ts {
			if x.NoWait {
				skip = append(skip, x)
			}
		}
		if len(skip) == 0 {
			t.Fatal("the claim has no SKIP LOCKED touch")
		}
		if err := st.Acquire(skip); err != nil {
			t.Fatalf("SKIP LOCKED was refused: %v", err)
		}
	})
	t.Run("inserts are trusted", func(t *testing.T) {
		var st lockrank.State
		if err := apply(t, &st, audit); err != nil {
			t.Fatal(err)
		}
		if err := apply(t, &st, `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ($1, $2, $3)`); err != nil {
			t.Fatalf("an insert after the audit lock: %v", err)
		}
	})
}

func TestDeclareRoundTrip(t *testing.T) {
	ts, err := lockrank.Analyze(`SELECT 1 FROM ctrlz.users u WHERE u.id = $1 FOR NO KEY UPDATE; INSERT INTO ctrlz.notifications (tenant_id) VALUES ($1); UPDATE ctrlz.users SET locale = 'fa'`)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(lockrank.Declare(ts), ",")
	if got != "users,notifications:ins" {
		t.Fatalf("got %q", got)
	}
	back, err := lockrank.ParseDeclared(lockrank.Declare(ts))
	if err != nil || tables(back) != "users notifications:ins" {
		t.Fatalf("parsed %q %v", tables(back), err)
	}
}

func mustRank(t *testing.T, table string) lockrank.Rank {
	t.Helper()
	r, ok := lockrank.Of(table)
	if !ok {
		t.Fatalf("%s has no rank", table)
	}
	return r
}

// TestTheOrderOfSpec44 pins the ladder the spec states in prose: users, tickets, sessions,
// refresh tokens, other per-user rows, gateways, counters, the audit log.
func TestTheOrderOfSpec44(t *testing.T) {
	ladder := []string{"users", "recovery_codes", "auth_tickets", "sessions", "refresh_tokens", "api_tokens", "sms_gateways", "sms_counters", "audit_log"}
	for i := 1; i < len(ladder); i++ {
		if mustRank(t, ladder[i-1]) >= mustRank(t, ladder[i]) {
			t.Errorf("%s must rank before %s", ladder[i-1], ladder[i])
		}
	}
	for _, name := range lockrank.Tables() {
		if _, ok := lockrank.Of(name); !ok {
			t.Errorf("%s is listed but has no rank", name)
		}
	}
}

// The asset sweep deletes a logo, and the foreign key from block_pages.logo_asset_id (ON DELETE SET NULL until 0109, NO ACTION since) is checked against block_pages in the same
// statement. The asset therefore may not rank above the page, or the guard refuses the daily sweep (B7 red run).
func TestAssetDeleteDoesNotRankAbovePages(t *testing.T) {
	var st lockrank.State
	const sweep = `DELETE FROM ctrlz.tenant_assets a WHERE a.created_at < $1::timestamptz AND a.id = ANY (ARRAY(SELECT a.id FROM ctrlz.tenant_assets a ORDER BY a.id LIMIT $2))`
	if err := apply(t, &st, sweep); err != nil {
		t.Fatalf("the asset sweep is refused: %v", err)
	}
	if mustRank(t, "tenant_assets") > mustRank(t, "block_pages") {
		t.Error("tenant_assets ranks above block_pages, its child through logo_asset_id")
	}
}

func targetList(ts []lockrank.Target) string {
	var out []string
	for _, t := range ts {
		out = append(out, string(t.Verb)+":"+t.Table)
	}
	return strings.Join(out, " ")
}

// TestTargets is the reader behind catalog check 23: every legal way to write a table is read
// as the table and the verb, and a write it cannot read is an error, never "writes nothing"
// (db-r6-2).
func TestTargets(t *testing.T) {
	for _, c := range []struct{ name, sql, want string }{
		{"plain", `INSERT INTO ctrlz.sessions (a) VALUES (1); UPDATE ctrlz.users SET a = 1; DELETE FROM ctrlz.recovery_codes`, "insert:sessions update:users delete:recovery_codes"},
		{"upper case and ONLY", `UPDATE ONLY ctrlz.sessions SET a = 1; DELETE FROM ONLY CTRLZ.USERS`, "update:sessions delete:users"},
		{"quoted lower case", `UPDATE "ctrlz"."sessions" SET a = 1`, "update:sessions"},
		{"spaces around the dot", `UPDATE ctrlz . sessions SET a = 1`, "update:sessions"},
		{"a block comment between the verb and the table", "UPDATE /* why */ ctrlz.sessions SET a = 1", "update:sessions"},
		{"a block comment after the table", "UPDATE ctrlz.sessions /* why */ SET a = 1", "update:sessions"},
		{"a line comment hides a write", "-- UPDATE ctrlz.sessions\nSELECT 1", ""},
		{"a string hides a write", `SELECT 'UPDATE ctrlz.sessions'`, ""},
		{"a lock clause is not a write", `SELECT 1 FROM ctrlz.users FOR UPDATE; SELECT 1 FROM ctrlz.users FOR NO KEY UPDATE`, ""},
		{"DO UPDATE is the write of its insert", `INSERT INTO ctrlz.sms_counters (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET b = 1`, "insert:sms_counters"},
		{"a write in a CTE", `WITH x AS (UPDATE ctrlz.sessions SET a = 1 RETURNING id) SELECT * FROM x`, "update:sessions"},
	} {
		got, err := lockrank.Targets(c.sql)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if g := targetList(got); g != c.want {
			t.Errorf("%s: got %q, want %q", c.name, g, c.want)
		}
	}
	for _, c := range []struct{ name, sql string }{
		{"merge", `MERGE INTO ctrlz.users u USING ctrlz.sessions s ON true WHEN MATCHED THEN DELETE`},
		{"a quoted capitalised table", `INSERT INTO ctrlz."Users" (a) VALUES (1)`},
		{"an unqualified table", `UPDATE sessions SET a = 1`},
		{"another schema", `DELETE FROM other.sessions`},
		{"dynamic SQL", `EXECUTE format('UPDATE ctrlz.%I SET a = 1', 'sessions')`},
		{"truncate", `TRUNCATE ctrlz.sessions`},
		{"a parenthesis as a target", `UPDATE (SELECT 1) SET a = 1`},
	} {
		if _, err := lockrank.Targets(c.sql); err == nil {
			t.Errorf("%s: no error; a write that cannot be read must be refused", c.name)
		}
	}
}

// TestSetColumns is the reader behind the body half of catalog check 21 (db-r9-5): the columns a
// SET list assigns, on the lexer of Analyze and Targets.
func TestSetColumns(t *testing.T) {
	render := func(ws []lockrank.SetWrite) string {
		var out []string
		for _, w := range ws {
			out = append(out, w.Table+":"+strings.Join(w.Cols, "+"))
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct{ name, sql, want string }{
		{"one column", `UPDATE ctrlz.admin_users SET username = 'x' WHERE id = 1`, "admin_users:username"},
		{"several, with function calls and commas inside them", `UPDATE ctrlz.admin_users SET a = coalesce(b, c), d = 1, e = (SELECT x, y FROM ctrlz.t) WHERE true`, "admin_users:a+d+e"},
		{"a qualified column and an alias", `UPDATE ctrlz.admin_users AS u SET u.username = 'x'`, "admin_users:username"},
		{"an alias with no AS", `UPDATE ctrlz.admin_users u SET username = 'x' RETURNING id`, "admin_users:username"},
		{"a column list", `UPDATE ctrlz.tenants SET (id, name) = (1, 'x')`, "tenants:id+name"},
		{"quoted, upper case and ONLY", `UPDATE ONLY CTRLZ."admin_users" SET "username" = 'x'`, "admin_users:username"},
		{"the DO UPDATE arm of an insert", `INSERT INTO ctrlz.admin_users (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET username = excluded.username, a = 1`, "admin_users:username+a"},
		{"IS DISTINCT FROM is an operator", `UPDATE ctrlz.t SET a = b IS DISTINCT FROM c, d = 1 WHERE true`, "t:a+d"},
		{"an array literal", `UPDATE ctrlz.t SET a = ARRAY[1, 2], b = 3`, "t:a+b"},
		{"a lock clause is not an update", `SELECT 1 FROM ctrlz.admin_users FOR UPDATE; SELECT 1 FROM ctrlz.admin_users FOR NO KEY UPDATE`, ""},
		{"a string and a comment hide nothing and add nothing", "-- UPDATE ctrlz.t SET a = 1\nSELECT 'UPDATE ctrlz.t SET a = 1'", ""},
		{"an update in a CTE ends at the parenthesis", `WITH x AS (UPDATE ctrlz.t SET a = 1 RETURNING id) SELECT * FROM x`, "t:a"},
	} {
		got, err := lockrank.SetColumns(c.sql)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if g := render(got); g != c.want {
			t.Errorf("%s: got %q, want %q", c.name, g, c.want)
		}
	}
	for _, c := range []struct{ name, sql string }{
		{"an unqualified table", `UPDATE admin_users SET username = 'x'`},
		{"no SET", `UPDATE ctrlz.admin_users WHERE true`},
		{"DO UPDATE with no insert", `ON CONFLICT DO UPDATE SET a = 1`},
		{"dynamic SQL", `EXECUTE format('UPDATE ctrlz.%I SET a = 1', 'admin_users')`},
		{"merge", `MERGE INTO ctrlz.users u USING ctrlz.sessions s ON true WHEN MATCHED THEN DELETE`},
		{"a parenthesis as a target", `UPDATE (SELECT 1) SET a = 1`},
	} {
		if got, err := lockrank.SetColumns(c.sql); err == nil {
			t.Errorf("%s: read as %v instead of refused", c.name, got)
		}
	}
}

// TestP5TablesJoinTheConfigBand holds spec P5 3.3 (lock order): the six tables of migration 0108 are ranked, all of them in the band, and the one
// of them that is about a tenant and must outlive it (analytics_purges) has no tenant foreign key and is not a child of a tenant, while the two
// that have one are, so the purge of an account reads them in rank order with everything else.
func TestP5TablesJoinTheConfigBand(t *testing.T) {
	for _, tbl := range []string{"activity_coverage", "analytics_gaps", "analytics_ingest_state", "analytics_purges", "domain_tests", "filter_preview_results"} {
		r, ok := lockrank.Of(tbl)
		if !ok || r != lockrank.RankConfig {
			t.Errorf("%s: rank %d, ranked %v; want the config band %d", tbl, r, ok, lockrank.RankConfig)
		}
	}
	cascade := map[string]bool{}
	for _, c := range lockrank.Children("tenants") {
		if c.OnDelete == "cascade" {
			cascade[c.Table] = true
		}
	}
	for tbl, want := range map[string]bool{"domain_tests": true, "filter_preview_results": true, "analytics_purges": false, "analytics_ingest_state": false, "analytics_gaps": false, "activity_coverage": false} {
		if cascade[tbl] != want {
			t.Errorf("%s in the cascade of a tenant delete: %v, want %v", tbl, cascade[tbl], want)
		}
	}
}

// TestABlockPageWriteWithALogoIsInRankOrder pins the page write that names a logo (P4b B9). B9 found that an upsert naming
// logo_asset_id read as a key share on tenant_assets (then in the config band) before a write of block_pages (profile rank),
// a lock below the highest held, so every page write answered 500 until the statement was split into an insert of the bare row
// and an UPDATE (red run 47061248645). B7 then moved tenant_assets to the profile rank (the logo sweep needs it, see
// TestAssetDeleteDoesNotRankAbovePages), which makes both shapes acceptable to the analyzer. The statement stays split, because at
// run time the page row is locked first in both shapes (see qBlockPageSet) and the split is what keeps that order explicit; the test
// pins what the analyzer accepts, so a move of tenant_assets back above the page fails here and not in production.
func TestABlockPageWriteWithALogoIsInRankOrder(t *testing.T) {
	const guard = `UPDATE ctrlz.profiles SET version = version + 1 WHERE tenant_id = $1 AND id = $2 AND lock_state = 'unlocked' RETURNING id`
	const upsert = `INSERT INTO ctrlz.block_pages (tenant_id, profile_id, logo_asset_id, title, message, unblock_mode, unblock_url)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (tenant_id, profile_id) DO UPDATE SET logo_asset_id = EXCLUDED.logo_asset_id, title = EXCLUDED.title`
	const ensure = `INSERT INTO ctrlz.block_pages (tenant_id, profile_id) VALUES ($1, $2) ON CONFLICT (tenant_id, profile_id) DO NOTHING`
	const set = `UPDATE ctrlz.block_pages SET logo_asset_id = $3, title = $4, message = $5, unblock_mode = $6, unblock_url = $7 WHERE tenant_id = $1 AND profile_id = $2`
	const root = `INSERT INTO ctrlz.block_roots (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING`
	const mark = `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`
	run := func(seq ...string) error {
		var st lockrank.State
		for _, q := range seq {
			ts, err := lockrank.Analyze(q)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Acquire(ts); err != nil {
				return err
			}
		}
		return nil
	}
	if err := run(guard, upsert); err != nil {
		t.Errorf("the upsert that names a logo: %v (tenant_assets ranks above the page again)", err)
	}
	if err := run(guard, ensure, set, root, mark); err != nil {
		t.Errorf("the write of a page with a logo: %v", err)
	}
}

// TestThePurgeOfATenantDeletesItsAnnouncements pins the order of the rest of TenantPurge (p7-admin-ops 5.5): the announcements written to
// the account are read and deleted after the stamp of its erasure, and the delete cascades into announcement_reads, which the purge holds.
// The other transactions that lock an announcement keep their order with its rank where it is: a change by an admin, then the audit log,
// and a read mark. It fails when announcements go back to the config band (the purge is refused below account_erasures).
func TestThePurgeOfATenantDeletesItsAnnouncements(t *testing.T) {
	const purge = `SELECT ctrlz_fn.worker_purge_tenant($1)`
	const stamp = `UPDATE ctrlz.account_erasures SET purged_at = $2::timestamptz WHERE id = $1`
	const ids = `SELECT id FROM ctrlz.announcements WHERE audience = 'tenant' AND tenant_id = $1 ORDER BY id`
	const remove = `DELETE FROM ctrlz.announcements WHERE id = $1 AND audience = 'tenant' AND tenant_id = $2`
	const banner = `SELECT singleton FROM ctrlz.maintenance_settings WHERE singleton FOR NO KEY UPDATE`
	const lock = `SELECT id FROM ctrlz.announcements WHERE id = $1 FOR NO KEY UPDATE`
	const change = `UPDATE ctrlz.announcements SET cancelled_at = now() WHERE id = $1`
	const create = `INSERT INTO ctrlz.announcements (audience, body) VALUES ($1, $2)`
	const audit = `INSERT INTO ctrlz.audit_log (at, action) VALUES ($1, $2)`
	const mark = `INSERT INTO ctrlz.announcement_reads (tenant_id, announcement_id, user_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`
	for name, seq := range map[string][]string{
		"the purge":                {purge, stamp, ids, remove, remove},
		"an admin changes one":     {lock, change, audit},
		"an admin creates one":     {banner, create, audit},
		"a user marks two as read": {mark, mark},
	} {
		var st lockrank.State
		for _, q := range seq {
			ts, err := lockrank.Analyze(q)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Acquire(ts); err != nil {
				t.Errorf("%s: %v", name, err)
				break
			}
		}
	}
}

// TestThePurgeOfATenantIsFollowedByItsErasureStamp pins the order of TenantPurge (P7 B2F): worker_purge_tenant cascades into job_outbox,
// and the erasure of the account is stamped in the same transaction, since the tenant row is gone after it and no later run could stamp it.
// With account_erasures in the config band (700) that stamp asked for a lock below job_outbox (720) and the guard refused every purge (red run
// 49798767686); the table now ranks above the outboxes. The alert of the overdue pass comes first in its transaction, so alerts stay below.
func TestThePurgeOfATenantIsFollowedByItsErasureStamp(t *testing.T) {
	const purge = `SELECT ctrlz_fn.worker_purge_tenant($1)`
	const stamp = `UPDATE ctrlz.account_erasures SET purged_at = $2::timestamptz
WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.account_erasures WHERE tenant_id = $1::uuid AND purged_at IS NULL ORDER BY id LIMIT $3::int FOR NO KEY UPDATE))
  AND tenant_id = $1::uuid AND purged_at IS NULL`
	const alert = `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`
	run := func(seq ...string) error {
		var st lockrank.State
		for _, q := range seq {
			ts, err := lockrank.Analyze(q)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Acquire(ts); err != nil {
				return err
			}
		}
		return nil
	}
	if err := run(purge, stamp); err != nil {
		t.Errorf("the purge of a tenant, then the stamp of its erasure: %v", err)
	}
	if err := run(alert, stamp); err != nil {
		t.Errorf("the overdue alert, then the stamp of the erasure: %v", err)
	}
}
