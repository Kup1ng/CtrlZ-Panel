-- P5, package A3 (docs/specs/p5-analytics.md 3.3): the Postgres half of analytics, retention, Clear, Delete Account and the
-- Domain Test. One migration, numbered after D82's 0107.
--
--  1. tenants: delete_analytics, purge_seq, client_cleanup_days, ip_cleanup_days. Two definer functions end an account:
--     ctrlz_fn.tenant_begin_delete (ctrlz_tenant, owned by ctrlz_scoped, acts for the tenant of the call and nobody else) and
--     ctrlz_fn.worker_purge_tenant (ctrlz_worker, owned by ctrlz_auth, the one DELETE on tenants in the system: one statement whose
--     WHERE holds every condition). Both refuse an account that an admin holds (SQLSTATE CZ002, account_held): what only an admin
--     may end, the user does not end by leaving (the hold_blocks_delete rule of PS 3). ctrlz_auth gets DELETE on tenants only
--     under the policy auth_purge (status = 'deleting'), and catalog check 21 admits that grant to the owner of the one
--     inert_delete function and to no one else.
--  2. analytics_purges, no foreign key on tenant_id: the row has to outlive the tenant it is about (a kept analytics set is
--     removed by the TTL, and a purge of an account must still be on record when the tenant row is gone).
--  3. analytics_ingest_state, analytics_gaps, activity_coverage: global, the hub's bookkeeping. They hold no tenant data.
--  4. domain_tests and filter_preview_results are UNLOGGED, so a name a person typed or a name their devices queried reaches
--     no WAL, no replica and no base backup. filter_preview_jobs loses result_ref and gains error.
--  5. analytics_read_floors: a scope, the time of the last write, and no foreign key to endpoints (deleting an Endpoint must not
--     show its cleared rows again). A write never lowers cleared_at: the trigger below is the one place that says so.
--  6. The hub reads the retention of every tenant and the floors of every tenant (policy hub_ingest), and the worker gains the
--     reads the cleanup and purge jobs need.
--  7. clients.label_hash is a generated column over ctrlz.client_label_hash, which is identity.ClientHash of the shared module
--     (a golden test holds the two together).
--
-- A new file and not an edit of an applied one (README, Rules).

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- 1. tenants ------------------------------------------------------------------------------------------------------------

ALTER TABLE ctrlz.tenants
  ADD COLUMN delete_analytics boolean NOT NULL DEFAULT true,
  ADD COLUMN purge_seq bigint,
  ADD COLUMN client_cleanup_days smallint,
  ADD COLUMN ip_cleanup_days smallint,
  ADD CONSTRAINT tenants_client_cleanup_days_check CHECK (client_cleanup_days IS NULL OR client_cleanup_days IN (30, 60, 90, 180, 365)),
  ADD CONSTRAINT tenants_ip_cleanup_days_check CHECK (ip_cleanup_days IS NULL OR ip_cleanup_days IN (30, 60, 90, 180, 365));

-- The tenant sees and sets its two cleanup settings and nothing else of the four. delete_analytics and purge_seq are the
-- account's end: the first is written by tenant_begin_delete alone, the second by the worker alone.
GRANT SELECT (client_cleanup_days, ip_cleanup_days) ON ctrlz.tenants TO ctrlz_tenant;
GRANT UPDATE (client_cleanup_days, ip_cleanup_days) ON ctrlz.tenants TO ctrlz_tenant;
GRANT SELECT (delete_analytics, purge_seq, client_cleanup_days, ip_cleanup_days) ON ctrlz.tenants TO ctrlz_worker;
GRANT UPDATE (purge_seq) ON ctrlz.tenants TO ctrlz_worker;
-- purge_seq is set for a tenant that is 'deleting' and for no other: the row the worker may update is the row of an account that
-- has been told it is ending.
CREATE POLICY worker_purge_seq ON ctrlz.tenants AS PERMISSIVE FOR UPDATE TO ctrlz_worker
  USING (status = 'deleting') WITH CHECK (status = 'deleting');
-- tenant_isolation is permissive too and permissive policies are ORed, so under a tenant setting (a job that works per tenant) the
-- policy above alone would let the worker set purge_seq on an active tenant. This restrictive one is ANDed with whatever else shows the
-- row, so the bound holds with or without a setting (review P5C-r1-4, P5C-r1-8).
CREATE POLICY worker_purge_seq_bound ON ctrlz.tenants AS RESTRICTIVE FOR UPDATE TO ctrlz_worker
  USING (status = 'deleting') WITH CHECK (status = 'deleting');
-- The hub judges every row it takes against the retention of its tenant (5.4), and so reads every tenant's.
GRANT SELECT (id, status, raw_retention_days, aggregate_retention_months) ON ctrlz.tenants TO ctrlz_hub;
CREATE POLICY hub_ingest ON ctrlz.tenants AS PERMISSIVE FOR SELECT TO ctrlz_hub USING (true);
-- tenant_begin_delete runs as ctrlz_scoped: it reads the hold of the tenant, of its Endpoints and of its claims, and writes the
-- three columns of the end of an account. tenant_isolation bounds every one of those reads and writes to the tenant of the call.
GRANT SELECT (admin_hold) ON ctrlz.tenants TO ctrlz_scoped;
-- purge_seq is cleared when an account begins to end: a value left from an earlier deletion (an admin put the tenant back to active)
-- must never satisfy the purge of this one, which waits for the outbox to drain and the nodes to apply (7.4 (a), (b)).
GRANT UPDATE (status, deleted_at, delete_analytics, purge_seq) ON ctrlz.tenants TO ctrlz_scoped;
GRANT SELECT (admin_hold) ON ctrlz.endpoints TO ctrlz_scoped;
GRANT SELECT (tenant_id, state) ON ctrlz.ip_claims TO ctrlz_scoped;
-- worker_purge_tenant runs as ctrlz_auth. The columns of its WHERE are readable (status, admin_hold and the endpoints and claims
-- columns it reads are already), and the DELETE is granted under a policy that names the one state a tenant may be deleted in.
GRANT SELECT (deleted_at, purge_seq) ON ctrlz.tenants TO ctrlz_auth;
GRANT DELETE ON ctrlz.tenants TO ctrlz_auth;
CREATE POLICY auth_purge ON ctrlz.tenants AS PERMISSIVE FOR DELETE TO ctrlz_auth USING (status = 'deleting');

-- The clock and the sequence of an ending account are stamped by the database for every way a tenant becomes 'deleting', not only by
-- tenant_begin_delete. ctrlz_admin holds UPDATE (status) and an admin console of P7 may one day end an account with a plain UPDATE: the
-- purge trusts deleted_at to be when this deletion began (the day of 7.4 (c)) and purge_seq to belong to this deletion (7.4 (a), (b)), and an
-- account that was put back to active leaves both behind. Without this trigger a status set to 'deleting' weeks later would be purged at
-- once, before the outbox drained and the nodes released its claims (review P5C-r2-2).
-- +goose StatementBegin
CREATE FUNCTION ctrlz.tenants_deleting_stamp() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.status = 'deleting' AND OLD.status <> 'deleting' THEN
    NEW.deleted_at := pg_catalog.now();
    NEW.purge_seq := NULL;
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.tenants_deleting_stamp() FROM PUBLIC;
CREATE TRIGGER tenants_deleting_stamp BEFORE UPDATE OF status ON ctrlz.tenants
  FOR EACH ROW EXECUTE FUNCTION ctrlz.tenants_deleting_stamp();

-- ctrlz_scoped owns the functions that act for one tenant but has no CREATE on ctrlz_fn: the schema owner grants it for the length of
-- this file only, as 0055 and 0062 did, and takes it back below.
SET ROLE ctrlz_auth;
GRANT USAGE, CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_scoped;
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.tenant_begin_delete(p_delete_analytics boolean) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
BEGIN
  IF v_tenant IS NULL OR p_delete_analytics IS NULL THEN
    RETURN false;
  END IF;
  -- A hold that an admin put on the account, on one of its Endpoints or on one of its claims is a decision only an admin ends
  -- (PS 3, hold_blocks_delete); leaving the service is not a way round it.
  IF EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = v_tenant AND t.admin_hold)
     OR EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = v_tenant AND e.admin_hold)
     OR EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = v_tenant AND c.state = 'suspended') THEN
    RAISE EXCEPTION 'account_held' USING ERRCODE = 'CZ002';
  END IF;
  -- From active only: a suspended account is the admin's, and a deleting one has begun already.
  UPDATE ctrlz.tenants t
     SET status = 'deleting', deleted_at = pg_catalog.now(), delete_analytics = p_delete_analytics, purge_seq = NULL
   WHERE t.id = v_tenant AND t.status = 'active';
  RETURN FOUND;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.tenant_begin_delete(p_delete_analytics boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.tenant_begin_delete(p_delete_analytics boolean) TO ctrlz_tenant;
RESET ROLE;

SET ROLE ctrlz_auth;
REVOKE USAGE, CREATE ON SCHEMA ctrlz_fn FROM ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_auth;
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.worker_purge_tenant(p_id uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  -- One statement, every condition in its WHERE: a tenant is deleted only when it is 'deleting', its day has passed, the
  -- worker has set the sequence of its last deletions, and nothing holds it. The cascade is the foreign keys' (it runs as the
  -- owner of each child and takes no policy into account), in the order internal/lockrank reads from foreign_keys.yaml.
  DELETE FROM ctrlz.tenants t
   WHERE t.id = p_id
     AND t.status = 'deleting'
     AND t.deleted_at < pg_catalog.now() - interval '24 hours'
     AND t.purge_seq IS NOT NULL
     AND NOT t.admin_hold
     AND NOT EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = t.id AND e.admin_hold)
     AND NOT EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = t.id AND c.state = 'suspended');
  IF FOUND THEN
    RETURN true;
  END IF;
  -- Nothing was deleted. A hold that landed after the account began to end is the one reason the job tells apart (it raises
  -- account_purge_held once and leaves the tenant without access until an admin ends the hold); every other reason is a tenant
  -- that is not ready or is gone, and the next run asks again.
  IF EXISTS (SELECT 1 FROM ctrlz.tenants t
              WHERE t.id = p_id AND t.status = 'deleting'
                AND (t.admin_hold
                     OR EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = t.id AND e.admin_hold)
                     OR EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = t.id AND c.state = 'suspended'))) THEN
    RAISE EXCEPTION 'account_held' USING ERRCODE = 'CZ002';
  END IF;
  RAISE EXCEPTION 'tenant_not_purgeable' USING ERRCODE = 'CZ003';
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.worker_purge_tenant(p_id uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.worker_purge_tenant(p_id uuid) TO ctrlz_worker;
RESET ROLE;

-- 2. analytics_purges ----------------------------------------------------------------------------------------------------

-- The key is (tenant_id, id): every tenant table keys on tenant_id first (catalog check 06). No foreign key to tenants: the row
-- is the record that rows of ClickHouse are to be removed and it outlives the tenant (7.4).
CREATE TABLE ctrlz.analytics_purges (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL DEFAULT uuidv7(),
  endpoint_id uuid,
  scope       text NOT NULL CHECK (scope IN ('raw', 'all')),
  before_ts   timestamptz NOT NULL,
  reason      text NOT NULL CHECK (reason IN ('clear', 'retention', 'account')),
  redo_until  timestamptz,
  raised_at   timestamptz NOT NULL DEFAULT now(),
  applied_ts  timestamptz,
  masked_at   timestamptz,
  done_at     timestamptz,
  PRIMARY KEY (tenant_id, id)
);
-- One open row for a tenant, an Endpoint (or the whole account), a scope and a reason: a repeated request raises the open row.
CREATE UNIQUE INDEX analytics_purges_open_uq ON ctrlz.analytics_purges (tenant_id, endpoint_id, scope, reason) NULLS NOT DISTINCT
  WHERE masked_at IS NULL;
{{rls "ctrlz.analytics_purges"}}
-- The tenant raises a purge and raises an open one; it never marks one applied, masked or done.
GRANT SELECT, INSERT (tenant_id, id, endpoint_id, scope, before_ts, reason, redo_until, raised_at),
  UPDATE (before_ts, redo_until, raised_at) ON ctrlz.analytics_purges TO ctrlz_tenant;
-- The janitor works on the open purges of every tenant, and on those of a tenant that no longer exists.
CREATE POLICY worker_purges ON ctrlz.analytics_purges AS PERMISSIVE FOR ALL TO ctrlz_worker USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE (before_ts, applied_ts, masked_at, done_at), DELETE ON ctrlz.analytics_purges TO ctrlz_worker;

-- 3. The hub's bookkeeping -----------------------------------------------------------------------------------------------

CREATE TABLE ctrlz.analytics_ingest_state (
  stream         text PRIMARY KEY CHECK (stream IN ('logs', 'counters')),
  newest_ts      timestamptz,
  last_insert_at timestamptz,
  backlog_bytes  bigint NOT NULL DEFAULT 0 CHECK (backlog_bytes >= 0),
  state          text NOT NULL DEFAULT 'ok' CHECK (state IN ('ok', 'delayed', 'stopped')),
  judged_from    timestamptz,
  disk_free_pct  smallint CHECK (disk_free_pct BETWEEN 0 AND 100),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER touch_updated_at BEFORE UPDATE ON ctrlz.analytics_ingest_state
  FOR EACH ROW EXECUTE FUNCTION ctrlz.touch_updated_at();
GRANT SELECT, INSERT, UPDATE ON ctrlz.analytics_ingest_state TO ctrlz_hub;
GRANT SELECT ON ctrlz.analytics_ingest_state TO ctrlz_tenant, ctrlz_worker, ctrlz_admin;

-- A 5-minute bucket whose counters are lost for good.
CREATE TABLE ctrlz.analytics_gaps (
  node_id uuid NOT NULL,
  bucket  timestamptz NOT NULL,
  PRIMARY KEY (node_id, bucket)
);
GRANT SELECT, INSERT ON ctrlz.analytics_gaps TO ctrlz_hub;
GRANT SELECT ON ctrlz.analytics_gaps TO ctrlz_tenant;
GRANT SELECT, DELETE ON ctrlz.analytics_gaps TO ctrlz_worker;

-- 4. activity coverage ---------------------------------------------------------------------------------------------------

CREATE TABLE ctrlz.activity_coverage (
  hour   timestamptz PRIMARY KEY,
  checks smallint NOT NULL CHECK (checks >= 0)
);
GRANT SELECT, INSERT, UPDATE ON ctrlz.activity_coverage TO ctrlz_hub;
GRANT SELECT, DELETE ON ctrlz.activity_coverage TO ctrlz_worker;

-- The hub marks an Endpoint whose activity may be short of rows for a stretch (5.5); the cleanup leaves such an Endpoint out.
ALTER TABLE ctrlz.endpoints ADD COLUMN activity_lossy_at timestamptz;
GRANT SELECT (activity_lossy_at), UPDATE (activity_lossy_at) ON ctrlz.endpoints TO ctrlz_hub;
GRANT SELECT (activity_lossy_at) ON ctrlz.endpoints TO ctrlz_worker;

-- 5. domain_tests --------------------------------------------------------------------------------------------------------

-- UNLOGGED, so a qname reaches no WAL, replica or base backup (spec 3.3 item 5). A table that is not logged may point at a logged
-- one, and these do.
CREATE UNLOGGED TABLE ctrlz.domain_tests (
  tenant_id    uuid NOT NULL REFERENCES ctrlz.tenants (id) ON DELETE CASCADE,
  id           uuid NOT NULL DEFAULT uuidv7(),
  endpoint_id  uuid NOT NULL,
  client_label text,
  qname        text NOT NULL CHECK (char_length(qname) BETWEEN 1 AND 1100),
  qtype        smallint NOT NULL CHECK (qtype IN (1, 28)),
  source_ip    inet,
  state        text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'sent', 'done', 'failed')),
  node_id      uuid,
  result       jsonb CHECK (octet_length(result::text) <= 131072),
  error        text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, endpoint_id) REFERENCES ctrlz.endpoints (tenant_id, id) ON DELETE CASCADE
);
-- The hub finds the queued tests of every tenant (state first, tables.yaml non_leading_indexes), and a delete of an Endpoint
-- finds its tests (tenant first).
CREATE INDEX domain_tests_state_idx ON ctrlz.domain_tests (state, created_at);
CREATE INDEX domain_tests_endpoint_idx ON ctrlz.domain_tests (tenant_id, endpoint_id);
{{rls "ctrlz.domain_tests"}}
-- The tenant asks for a test and reads its answer; the state, the node and the result are the hub's.
GRANT SELECT, INSERT (tenant_id, id, endpoint_id, client_label, qname, qtype, source_ip) ON ctrlz.domain_tests TO ctrlz_tenant;
-- The hub reads the queued tests of every tenant and writes the answer back; it inserts and deletes none (spec 3.3 item 5), so the
-- policies are for those two commands only and a later grant of INSERT or DELETE reaches no row.
CREATE POLICY hub_domain_tests_read ON ctrlz.domain_tests AS PERMISSIVE FOR SELECT TO ctrlz_hub USING (true);
CREATE POLICY hub_domain_tests_answer ON ctrlz.domain_tests AS PERMISSIVE FOR UPDATE TO ctrlz_hub USING (true) WITH CHECK (true);
GRANT SELECT, UPDATE (state, node_id, result, error) ON ctrlz.domain_tests TO ctrlz_hub;
-- The sweep removes a test ten minutes after it was asked, and nothing younger.
CREATE POLICY worker_expired ON ctrlz.domain_tests AS RESTRICTIVE FOR DELETE TO ctrlz_worker
  USING (created_at < (now() - interval '10 minutes'));
GRANT SELECT (tenant_id, id, created_at), DELETE ON ctrlz.domain_tests TO ctrlz_worker;

-- 6. filter_preview_jobs and its results --------------------------------------------------------------------------------

ALTER TABLE ctrlz.filter_preview_jobs DROP COLUMN result_ref;
ALTER TABLE ctrlz.filter_preview_jobs ADD COLUMN error text;

CREATE UNLOGGED TABLE ctrlz.filter_preview_results (
  tenant_id  uuid NOT NULL REFERENCES ctrlz.tenants (id) ON DELETE CASCADE,
  job_id     uuid NOT NULL,
  result     jsonb NOT NULL CHECK (octet_length(result::text) <= 1048576),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, job_id),
  FOREIGN KEY (tenant_id, job_id) REFERENCES ctrlz.filter_preview_jobs (tenant_id, id) ON DELETE CASCADE
);
{{rls "ctrlz.filter_preview_results"}}
GRANT SELECT, DELETE ON ctrlz.filter_preview_results TO ctrlz_tenant;
GRANT SELECT, INSERT, DELETE ON ctrlz.filter_preview_results TO ctrlz_worker;

-- 7. analytics_read_floors ----------------------------------------------------------------------------------------------

ALTER TABLE ctrlz.analytics_read_floors
  ADD COLUMN scope text NOT NULL DEFAULT 'all' CHECK (scope IN ('raw', 'all')),
  ADD COLUMN set_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE ctrlz.analytics_read_floors DROP CONSTRAINT analytics_read_floors_tenant_id_endpoint_id_key;
ALTER TABLE ctrlz.analytics_read_floors ADD CONSTRAINT analytics_read_floors_tenant_endpoint_scope_key
  UNIQUE NULLS NOT DISTINCT (tenant_id, endpoint_id, scope);
-- A floor outlives its Endpoint: deleting an Endpoint must not show its cleared rows again.
ALTER TABLE ctrlz.analytics_read_floors DROP CONSTRAINT analytics_read_floors_tenant_id_endpoint_id_fkey;

-- Every write keeps the greater cleared_at, and says when the row was last written. A Clear or a decrease of retention that a later
-- write (the user's, a thief's, a retry's) could lower again would show again what it hid.
-- +goose StatementBegin
CREATE FUNCTION ctrlz.analytics_read_floors_keep_greater() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.cleared_at < OLD.cleared_at THEN
    NEW.cleared_at := OLD.cleared_at;
  END IF;
  -- The key of a floor never moves: an UPDATE that turned an 'all' floor into a 'raw' one, or a tenant-wide floor into one of an
  -- Endpoint, would show again what the Clear hid (review P5C-r1-5, P5C-r1-11).
  NEW.tenant_id := OLD.tenant_id;
  NEW.endpoint_id := OLD.endpoint_id;
  NEW.scope := OLD.scope;
  NEW.set_at := pg_catalog.now();
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.analytics_read_floors_keep_greater() FROM PUBLIC;
CREATE TRIGGER analytics_read_floors_keep_greater BEFORE UPDATE ON ctrlz.analytics_read_floors
  FOR EACH ROW EXECUTE FUNCTION ctrlz.analytics_read_floors_keep_greater();

GRANT DELETE ON ctrlz.analytics_read_floors TO ctrlz_worker;
GRANT SELECT (tenant_id, endpoint_id, scope, cleared_at) ON ctrlz.analytics_read_floors TO ctrlz_hub;
CREATE POLICY hub_ingest ON ctrlz.analytics_read_floors AS PERMISSIVE FOR SELECT TO ctrlz_hub USING (true);

-- 9. feedback_items ------------------------------------------------------------------------------------------------------

ALTER TABLE ctrlz.feedback_items ADD CONSTRAINT feedback_items_context_size CHECK (octet_length(context::text) <= 4096);

-- 10. what the worker's jobs read ----------------------------------------------------------------------------------------

-- Delete Account (7.4 (a)) asks whether the tenant has an outbox row left; cleanup (7.5) asks which addresses appear in the
-- audit rows of the last 90 days. config_log (seq) and nodes (status, applied_seq) are the worker's already (P4).
GRANT SELECT (tenant_id, id) ON ctrlz.policy_outbox TO ctrlz_worker;
GRANT SELECT (ip) ON ctrlz.tenant_audit_log TO ctrlz_worker;

-- 11. clients.label_hash -------------------------------------------------------------------------------------------------

-- identity.ClientHash: the first 16 bytes of SHA-256("ctrlz-client-v1" 0x00 label). The analytics rows carry that hash and
-- not the label, so a client of a log row is found by it. Immutable, so a stored generated column may use it.
-- +goose StatementBegin
CREATE FUNCTION ctrlz.client_label_hash(p_label text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path = pg_catalog, pg_temp
AS $$ SELECT pg_catalog.substr(pg_catalog.sha256('\x6374726c7a2d636c69656e742d763100'::pg_catalog.bytea || pg_catalog.convert_to(p_label, 'UTF8')), 1, 16) $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.client_label_hash(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz.client_label_hash(text) TO ctrlz_tenant, ctrlz_hub;

ALTER TABLE ctrlz.clients ADD COLUMN label_hash bytea GENERATED ALWAYS AS (ctrlz.client_label_hash(label)) STORED NOT NULL;
CREATE INDEX clients_label_hash_idx ON ctrlz.clients (tenant_id, endpoint_id, label_hash);
GRANT SELECT (label_hash) ON ctrlz.clients TO ctrlz_tenant;
