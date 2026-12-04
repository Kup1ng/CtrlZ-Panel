-- Bootstrap, step 2 of 2: per-database privileges. Spec section 2.
--
-- Run as the superuser, connected to the new database. It is separate from
-- step 1 because the public schema is per database. It is idempotent, and the
-- mutation tests run it again on scratch copies.
--
-- Variable: db_name.

-- Nothing is reachable by default. Services connect by explicit grant, and
-- nobody can create temporary tables or objects in public.
--
-- It converges from any state (db-r16-24: ctrlz migrate asks it on every start and names this file as
-- the repair): every grantee that holds anything on the database, PUBLIC or a role, loses it, and then
-- the login roles get CONNECT back. A static REVOKE ... FROM PUBLIC would leave an explicit grant to a
-- role (CREATE or TEMPORARY for ctrlz_tenant) in place, and the repair would not repair.
REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
DO $acl$
DECLARE
  g record;
BEGIN
  FOR g IN
    SELECT DISTINCT pg_catalog.pg_get_userbyid(x.grantee) AS name
    FROM pg_catalog.pg_database d
    CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) x
    WHERE d.datname = pg_catalog.current_database() AND x.grantee <> d.datdba AND x.grantee <> 0
  LOOP
    EXECUTE pg_catalog.format('REVOKE ALL ON DATABASE %I FROM %I', pg_catalog.current_database(), g.name);
  END LOOP;
END
$acl$;
GRANT CONNECT ON DATABASE :"db_name" TO ctrlz_migrator, ctrlz_tenant, ctrlz_hub, ctrlz_compiler, ctrlz_worker, ctrlz_admin, ctrlz_keytool, ctrlz_domain_apply;

-- public stays empty with every privilege gone, including the implicit
-- ownership rights of pg_database_owner, which would otherwise let the
-- migrator create objects there. The same loop as above: whoever holds anything on it loses it.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM pg_database_owner;
DO $acl$
DECLARE
  g record;
BEGIN
  FOR g IN
    SELECT DISTINCT pg_catalog.pg_get_userbyid(x.grantee) AS name
    FROM pg_catalog.pg_namespace n
    CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) x
    WHERE n.nspname = 'public' AND x.grantee <> 0
  LOOP
    EXECUTE pg_catalog.format('REVOKE ALL ON SCHEMA public FROM %I', g.name);
  END LOOP;
END
$acl$;

-- What Postgres lets every role do in pg_catalog without a grant on anything of ours (P1 auth review
-- round 14, db-r14-3 and db-r14-4). The tables and functions of ctrlz are closed by grants, and this
-- is the part of the server that is open to PUBLIC by default and reaches OTHER sessions' and other
-- tenants' activity or holds shared server state. migrations/catalog/catalog_reach.yaml lists the
-- same families, catalog check 30 reads the live ACLs against it (default deny: a role holds only
-- what the file names, PUBLIC holds nothing), and the list of the file and this block are the two
-- ends of one decision.
--
--  * advisory locks: any role could call pg_advisory_lock(hashtextextended('ctrlz.audit_log', 0)) and
--    keep it, which a statement or idle timeout does not end, so every audited admin write waited
--    lock_timeout and failed (the owner locked out of the console), and the same for the per-tenant
--    key of ip_claim_request. Only what is used is given back, below.
--  * monitoring: the cumulative statistics (pg_stat_*, pg_statio_*, pg_stat_get_*) say how many rows
--    each table received, with no privilege on the table, so a role with no grant on sms_counters or
--    otp_challenges could count what an OTP request wrote there; pg_locks, pg_lock_status and
--    pg_prepared_xacts show which relations other sessions hold. A monitoring user is a role added
--    on purpose (pg_monitor) and is not one of ours.
--  * sizes and WAL position: pg_relation_size and its relatives check no privilege on the relation,
--    and pg_current_wal_lsn is the byte count of everything written, so growth of a table or of the
--    log is a measure of what other sessions did.
--
--  * blocking and server control (db-r15-9): pg_blocking_pids and its two relatives say which session
--    waits for which, so overlapping requests whose writes differ (a real OTP request takes the global
--    counter row, a decoy does not) tell themselves apart; pg_control_checkpoint gives the last
--    checkpoint's WAL position and next xid, and pg_last_wal_*, the WAL summary functions the same
--    kind of position. Check 31 asks the question the other way round (EVERYTHING PUBLIC may use in
--    pg_catalog is on a reviewed list), so a function no pattern here names is still judged.
--
--  * binary upgrade helpers (db-r16-1): a minor release adds one under the same name pattern, and a pattern
--    closes it without a line being written.
--  * large objects (db-r16-15): lo_create and its relatives need no grant and store any amount of data
--    outside every table of ours.
--  * transaction status and snapshots (db-r16-16): which transactions are running, and whether a given one
--    committed, with no privilege on what it wrote.
--  * pg_logical_emit_message (a WAL record of any size) and pg_notify (db-r16-17: nothing notifies, so the
--    function is closed and any spelling of a call fails at once).
--
--  * functions that run a string as SQL, or read a relation named by their argument (T-535, P6 9.8):
--    query_to_xml, cursor_to_xml, table_to_xml, schema_to_xml, database_to_xml and their schema forms,
--    ts_stat (both), currtid2 (it opens the relation its text argument names, checks table privileges
--    only, and its tid error gives the exact block count of any table, as pg_relation_size did) and
--    ts_rewrite(tsquery, text). They turn text the application builds into a
--    statement that no review of the source sees. ts_rewrite is matched by its identity arguments, so
--    the three-argument form, which runs nothing, stays open.
--
-- Not closed, and it cannot be: a role's OWN transaction id (an INSERT or UPDATE with a RETURNING of xmin
-- on any table the role may write, pg_current_xact_id) and timing. What the decoy protects is bounded by
-- the per-address caps and by equal work, not by hiding the clock of the server.
--
-- The loops read pg_proc and pg_class, so a function or view a later Postgres adds under these names is
-- covered the next time this file runs. The patterns use LIKE with the underscore escaped.
DO $reach$
DECLARE
  o record;
BEGIN
  FOR o IN
    SELECT 'FUNCTION' AS kind, p.oid::regprocedure::text AS name
    FROM pg_catalog.pg_proc p
    WHERE p.pronamespace = 'pg_catalog'::regnamespace
      AND (p.proname LIKE ANY (ARRAY['pg\_advisory\_%', 'pg\_try\_advisory\_%', 'pg\_stat\_%', 'pg\_statio\_%',
                                     'binary\_upgrade\_%', 'lo\_%',
                                     'query\_to\_xml%', 'cursor\_to\_xml%', 'table\_to\_xml%', 'schema\_to\_xml%', 'database\_to\_xml%'])
           OR p.proname = ANY (ARRAY['pg_lock_status', 'pg_prepared_xact',
                                     'pg_relation_size', 'pg_total_relation_size', 'pg_table_size', 'pg_indexes_size',
                                     'pg_database_size', 'pg_tablespace_size',
                                     'pg_current_wal_lsn', 'pg_current_wal_insert_lsn', 'pg_current_wal_flush_lsn',
                                     'pg_blocking_pids', 'pg_safe_snapshot_blocking_pids', 'pg_isolation_test_session_is_blocked',
                                     'pg_get_wal_summarizer_state', 'pg_available_wal_summaries',
                                     'loread', 'lowrite',
                                     'pg_current_snapshot', 'txid_current_snapshot', 'pg_xact_status', 'txid_status',
                                     'pg_get_multixact_members', 'pg_xact_commit_timestamp',
                                     'pg_xact_commit_timestamp_origin', 'pg_last_committed_xact',
                                     'pg_logical_emit_message', 'pg_notify',
                                     'ts_stat', 'currtid2'])
           -- Only the two-argument form runs its second argument as SQL; the three-argument one stays open.
           OR (p.proname = 'ts_rewrite' AND pg_catalog.pg_get_function_identity_arguments(p.oid) = 'tsquery, text')
           OR p.proname LIKE ANY (ARRAY['pg\_control\_%', 'pg\_last\_wal\_%']))
    UNION ALL
    SELECT 'TABLE', c.oid::regclass::text
    FROM pg_catalog.pg_class c
    WHERE c.relnamespace = 'pg_catalog'::regnamespace AND c.relkind IN ('v', 'm', 'r')
      AND (c.relname LIKE ANY (ARRAY['pg\_stat\_%', 'pg\_statio\_%'])
           OR c.relname = ANY (ARRAY['pg_locks', 'pg_prepared_xacts']))
  LOOP
    EXECUTE pg_catalog.format('REVOKE ALL ON %s %s FROM PUBLIC', o.kind, o.name);
  END LOOP;
END
$reach$;

-- What is given back. The definer functions of ctrlz_fn run as ctrlz_auth, and ip_claim_request takes
-- a per-tenant transaction lock. The audit lock is ctrlz_fn.audit_lock(), so no login role that takes
-- requests holds any advisory function. ctrlz_migrator is goose's session locker (pg_try_advisory_lock
-- and pg_advisory_unlock on one key, so two migrate containers do not run together); it logs in only
-- from the address of the migrate container (deploy/compose/postgres/pg_hba.conf).
GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_xact_lock(bigint) TO ctrlz_auth;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_try_advisory_lock(bigint) TO ctrlz_migrator;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_unlock(bigint) TO ctrlz_migrator;
