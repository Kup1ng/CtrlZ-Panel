-- P6, package M1 (docs/specs/p6-catalog.md 3.2): the data model of the catalogue importer.
--
--  1. catalog_sources and catalog_revisions: the registry's state and every body the importer saw (6.2, 6.3).
--  2. catalog_versions gains the trigger, the inputs and the report of a build, and the state `retired`; one `current` and one `previous` at most (6.4, 6.5).
--  3. catalog_filter_table loses `state` and `store_ref` (the version row says the first and the hash is the path) and gains `size` and `entries`;
--     catalog_file holds the three single-file tables of a version; catalog_rewrites gets the key and the foreign key of 4 item 2.
--  4. catalog_service_category.wire (SC 9.5), the origin columns of services and lists, catalog_domain_check, catalog_overrides, catalog_requests,
--     geoip_versions.revision_id and catalog_public_sources.
--  5. The grants of item 11: the worker is the one writer of the content (S I U D), the admin loses its writes and asks through catalog_overrides
--     and catalog_requests, the compiler and the hub read catalog_file, the tenant reads catalog_public_sources.
--  6. ctrlz_fn.catalog_release_lock(), the kinds of 6.6 in the two alert-close functions, and the per-role list of admin_jobs kinds.
--
-- What is not here. No role and no view changes, and no role gains a function of pg_catalog. Every timestamp is the database clock, and
-- clocks.yaml is not touched: none of these tables is guarded (guarded.yaml write, read or trail), and that file lists the tables the clock rule judges.
-- Nothing wrote catalog_filter_table or catalog_rewrites before this migration but `ctrlz catalog load-fixture` (which inserts the version row
-- in the same transaction), so the new foreign keys find no orphan. A version row that load-fixture wrote has no inputs and no report: the empty
-- object, and the trigger `fixture`, which is also what the column holds when a row is made without one (the older tests do).
--
-- A new file and not an edit of an old one: 0002, 0007, 0070 and 0100 are applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- 1. Sources and revisions ----------------------------------------------------------------------

-- One row for each source of the registry in the binary, made by the worker when it starts (a source gone from the registry becomes `off`).
-- The id is the registry's, which has slashes and, for two geosite cuts, a `!`. `parsing` and `parsing_tries` are the body the worker was
-- parsing when it last died and how many times it started on it (6.2): both or neither. last_error is a code of the vocabulary of 6.6, a reason
-- of 6.3, or `empty`, never a message.
CREATE TABLE ctrlz.catalog_sources (
  id              text PRIMARY KEY CONSTRAINT catalog_sources_id_form CHECK (id ~ '^[a-z0-9][a-z0-9!./_-]{0,63}$'),
  class           text NOT NULL CONSTRAINT catalog_sources_class_check CHECK (class IN ('filters', 'services', 'geoip')),
  enabled         boolean NOT NULL DEFAULT true,
  state           text NOT NULL DEFAULT 'ok' CONSTRAINT catalog_sources_state_check CHECK (state IN ('ok', 'failing', 'stale', 'held', 'off')),
  failures        integer NOT NULL DEFAULT 0 CONSTRAINT catalog_sources_failures_check CHECK (failures >= 0),
  last_checked_at timestamptz,
  last_success_at timestamptz,
  last_error      text CONSTRAINT catalog_sources_last_error_len CHECK (pg_catalog.char_length(last_error) <= 64),
  etag            text CONSTRAINT catalog_sources_etag_len CHECK (pg_catalog.char_length(etag) <= 256),
  parsing         bytea CONSTRAINT catalog_sources_parsing_len CHECK (pg_catalog.octet_length(parsing) = 32),
  parsing_tries   smallint NOT NULL DEFAULT 0 CONSTRAINT catalog_sources_parsing_tries_check CHECK (parsing_tries >= 0),
  -- The base is the one source that cannot be switched off: nothing is built without it (6.1).
  CONSTRAINT catalog_sources_base_enabled CHECK (id <> 'base' OR enabled),
  CONSTRAINT catalog_sources_parsing_shape CHECK ((parsing IS NULL) = (parsing_tries = 0))
);

-- Every body a source brought and what was decided about it. sha256 is over the files in registry order and the licence text (for a cut, the
-- export's). `body` is the base alone (8.1): its files as one gzip tar, so a backup of the database has them; no other role than the worker reads it,
-- and the admin's column grant leaves it out. The size checks are text lengths, because the limits of 6.3 and 14 are on what a person reads.
CREATE TABLE ctrlz.catalog_revisions (
  id               uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  source_id        text NOT NULL REFERENCES ctrlz.catalog_sources (id) ON DELETE CASCADE,
  sha256           bytea NOT NULL CONSTRAINT catalog_revisions_sha256_len CHECK (pg_catalog.octet_length(sha256) = 32),
  upstream_version text CONSTRAINT catalog_revisions_upstream_version_len CHECK (pg_catalog.char_length(upstream_version) <= 128),
  upstream_time    timestamptz,
  bytes            bigint NOT NULL DEFAULT 0 CONSTRAINT catalog_revisions_bytes_check CHECK (bytes >= 0),
  counts           jsonb NOT NULL DEFAULT '{}' CONSTRAINT catalog_revisions_counts_size CHECK (pg_catalog.octet_length(counts::pg_catalog.text) <= 65536),
  origin           text NOT NULL CONSTRAINT catalog_revisions_origin_check CHECK (origin IN ('online', 'bundle')),
  state            text NOT NULL CONSTRAINT catalog_revisions_state_check CHECK (state IN ('accepted', 'previous', 'held', 'rejected')),
  reasons          text[] NOT NULL DEFAULT '{}'
    CONSTRAINT catalog_revisions_reasons_closed CHECK (reasons <@ ARRAY['size', 'churn', 'parse_rate', 'range', 'licence', 'uncompared', 'coverage', 'base']::pg_catalog.text[]),
  sample           jsonb CONSTRAINT catalog_revisions_sample_size CHECK (pg_catalog.octet_length(sample::pg_catalog.text) <= 65536),
  licence_text     text CONSTRAINT catalog_revisions_licence_text_size CHECK (pg_catalog.octet_length(licence_text) <= 65536),
  body             bytea CONSTRAINT catalog_revisions_body_size CHECK (pg_catalog.octet_length(body) <= 16777216),
  fetched_at       timestamptz NOT NULL DEFAULT pg_catalog.now(),
  -- NULL: no person accepted or restored this row itself (6.3, 9.1 item 4).
  decided_by       uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  decided_at       timestamptz,
  CONSTRAINT catalog_revisions_source_sha_uq UNIQUE (source_id, sha256)
);
-- One accepted and one held revision of a source at most: the database holds the rule that 6.3 states, so two racing runs cannot both win.
CREATE UNIQUE INDEX catalog_revisions_accepted_uq ON ctrlz.catalog_revisions (source_id) WHERE state = 'accepted';
CREATE UNIQUE INDEX catalog_revisions_held_uq ON ctrlz.catalog_revisions (source_id) WHERE state = 'held';
-- The list of a source, newest first, and the sweep of rows older than 90 days (6.3).
CREATE INDEX catalog_revisions_source_idx ON ctrlz.catalog_revisions (source_id, fetched_at DESC);
CREATE INDEX catalog_revisions_decided_by_idx ON ctrlz.catalog_revisions (decided_by) WHERE decided_by IS NOT NULL;

-- 2. Versions -----------------------------------------------------------------------------------

-- trigger: why the version was built. Its default is `fixture` because a row made by hand, by load-fixture and by the older tests carries
-- no inputs; the importer always names its trigger. inputs and report are cut to their size by the importer (a cap never fails a run, 6.3), and
-- the database holds the cut. released_at is set when the version becomes current; retired_at when it is retired or, for a failed one, when the
-- hourly step of 3.3 treats it as retired.
ALTER TABLE ctrlz.catalog_versions
  ADD COLUMN trigger     text NOT NULL DEFAULT 'fixture'
    CONSTRAINT catalog_versions_trigger_check CHECK (trigger IN ('schedule', 'admin', 'bundle', 'fixture', 'restore')),
  ADD COLUMN inputs      jsonb NOT NULL DEFAULT '{}'
    CONSTRAINT catalog_versions_inputs_size CHECK (pg_catalog.octet_length(inputs::pg_catalog.text) <= 65536),
  ADD COLUMN report      jsonb NOT NULL DEFAULT '{}'
    CONSTRAINT catalog_versions_report_size CHECK (pg_catalog.octet_length(report::pg_catalog.text) <= 262144),
  ADD COLUMN built_at    timestamptz,
  ADD COLUMN released_at timestamptz,
  ADD COLUMN retired_at  timestamptz,
  ADD COLUMN build_ms    integer CONSTRAINT catalog_versions_build_ms_check CHECK (build_ms >= 0);
UPDATE ctrlz.catalog_versions SET released_at = created_at WHERE state IN ('current', 'previous') AND released_at IS NULL;
ALTER TABLE ctrlz.catalog_versions DROP CONSTRAINT catalog_versions_state_check;
ALTER TABLE ctrlz.catalog_versions ADD CONSTRAINT catalog_versions_state_check CHECK (state IN ('staged', 'current', 'previous', 'failed', 'retired'));
-- `ctrlz catalog load-fixture` used to demote every current row to previous and never retire the old previous, and a hand-made second current row is
-- possible too, so a panel that ran it three times holds two `previous` rows and the two unique indexes below would fail with 23505 and roll the whole
-- migration back. The greatest number of each state stays; a surplus current row becomes previous (it was one), then every previous but the greatest
-- is retired, with the clock of the database (the hourly step of 3.3 purges it later like any retired one).
UPDATE ctrlz.catalog_versions SET state = 'previous'
  WHERE state = 'current' AND version < (SELECT pg_catalog.max(version) FROM ctrlz.catalog_versions WHERE state = 'current');
UPDATE ctrlz.catalog_versions SET state = 'retired', retired_at = pg_catalog.now()
  WHERE state = 'previous' AND version < (SELECT pg_catalog.max(version) FROM ctrlz.catalog_versions WHERE state = 'previous');
CREATE UNIQUE INDEX catalog_versions_current_uq ON ctrlz.catalog_versions (state) WHERE state = 'current';
CREATE UNIQUE INDEX catalog_versions_previous_uq ON ctrlz.catalog_versions (state) WHERE state = 'previous';

-- 3. The tables of a version --------------------------------------------------------------------

-- The path of a table is its hash (3.3), and the version row says whether it is current, so `state` and `store_ref` go. A row made before this
-- migration (a fixture) gets size 0 and entries 0, which nothing reads for a fixture; the defaults are dropped at once so that a writer names both.
ALTER TABLE ctrlz.catalog_filter_table
  ADD COLUMN size    bigint NOT NULL DEFAULT 0 CONSTRAINT catalog_filter_table_size_check CHECK (size >= 0),
  ADD COLUMN entries bigint NOT NULL DEFAULT 0 CONSTRAINT catalog_filter_table_entries_check CHECK (entries >= 0),
  DROP COLUMN state,
  DROP COLUMN store_ref,
  ADD CONSTRAINT catalog_filter_table_hash_len CHECK (pg_catalog.octet_length(hash) = 32);
ALTER TABLE ctrlz.catalog_filter_table ALTER COLUMN size DROP DEFAULT, ALTER COLUMN entries DROP DEFAULT;
ALTER TABLE ctrlz.catalog_filter_table
  ADD CONSTRAINT catalog_filter_table_version_fkey FOREIGN KEY (version) REFERENCES ctrlz.catalog_versions (version) ON DELETE CASCADE;
-- The primary key leads with the filter, so the cascade from a version would scan the table without this.
CREATE INDEX catalog_filter_table_version_idx ON ctrlz.catalog_filter_table (version);

-- The service table, the category table and the no-redirect table of a version: one file each (SC 10.5, 12).
CREATE TABLE ctrlz.catalog_file (
  version bigint NOT NULL REFERENCES ctrlz.catalog_versions (version) ON DELETE CASCADE,
  kind    text NOT NULL CONSTRAINT catalog_file_kind_check CHECK (kind IN ('service', 'category', 'no_redirect')),
  hash    bytea NOT NULL CONSTRAINT catalog_file_hash_len CHECK (pg_catalog.octet_length(hash) = 32),
  size    bigint NOT NULL CONSTRAINT catalog_file_size_check CHECK (size >= 0),
  entries bigint NOT NULL CONSTRAINT catalog_file_entries_check CHECK (entries >= 0),
  PRIMARY KEY (version, kind)
);

-- One name in each kind (4 item 2), and the rows of a version go with it.
ALTER TABLE ctrlz.catalog_rewrites DROP CONSTRAINT catalog_rewrites_pkey;
ALTER TABLE ctrlz.catalog_rewrites
  ADD CONSTRAINT catalog_rewrites_pkey PRIMARY KEY (version, kind, name),
  ADD CONSTRAINT catalog_rewrites_kind_check CHECK (kind IN ('safe_search', 'youtube')),
  ADD CONSTRAINT catalog_rewrites_version_fkey FOREIGN KEY (version) REFERENCES ctrlz.catalog_versions (version) ON DELETE CASCADE;

-- 4. Services, lists and the rest of the data model ---------------------------------------------

-- The number of a category on the wire (SC 9.5): 101 for `audio` to 112 for `video`, in id order.
ALTER TABLE ctrlz.catalog_service_category ADD COLUMN wire smallint;
UPDATE ctrlz.catalog_service_category c SET wire = 100 + r.n
FROM (SELECT id, pg_catalog.row_number() OVER (ORDER BY id) AS n FROM ctrlz.catalog_service_category) r
WHERE r.id = c.id;
ALTER TABLE ctrlz.catalog_service_category
  ALTER COLUMN wire SET NOT NULL,
  ADD CONSTRAINT catalog_service_category_wire_key UNIQUE (wire),
  ADD CONSTRAINT catalog_service_category_wire_check CHECK (wire BETWEEN 101 AND 112);

-- origin: who made the row. The seeded services and domains are the base's. name_fa_reviewed is false until a person read the Persian name (8.9).
ALTER TABLE ctrlz.catalog_service
  ADD COLUMN origin text NOT NULL DEFAULT 'base' CONSTRAINT catalog_service_origin_check CHECK (origin IN ('base', 'admin')),
  ADD COLUMN name_fa_reviewed boolean NOT NULL DEFAULT false;
ALTER TABLE ctrlz.catalog_service_domain
  ADD COLUMN origin text NOT NULL DEFAULT 'base' CONSTRAINT catalog_service_domain_origin_check CHECK (origin IN ('base', 'import', 'admin')),
  ADD COLUMN source text CONSTRAINT catalog_service_domain_source_len CHECK (pg_catalog.char_length(source) <= 512),
  ADD COLUMN license text CONSTRAINT catalog_service_domain_license_len CHECK (pg_catalog.char_length(license) <= 128);
-- 8.2 asks which services hold a pattern, and 8.5 checks patterns.
CREATE INDEX catalog_service_domain_pattern_idx ON ctrlz.catalog_service_domain (pattern);

-- The state of a service domain, for a person to read (8.5). It changes no table.
CREATE TABLE ctrlz.catalog_domain_check (
  pattern         text PRIMARY KEY CONSTRAINT catalog_domain_check_pattern_len CHECK (pg_catalog.char_length(pattern) BETWEEN 1 AND 253),
  state           text NOT NULL DEFAULT 'unknown' CONSTRAINT catalog_domain_check_state_check CHECK (state IN ('unknown', 'alive', 'dead')),
  first_seen_at   timestamptz NOT NULL DEFAULT pg_catalog.now(),
  checked_at      timestamptz,
  dead_since      timestamptz,
  reregistered_at timestamptz
);
-- The daily slice takes the domains not asked for longest, never asked first.
CREATE INDEX catalog_domain_check_checked_idx ON ctrlz.catalog_domain_check (checked_at NULLS FIRST);

-- The three lists: who made each row, and for the never-proxied list the flags and the count of runs that missed an import row (9.1 item 4).
-- The protected list and the denylist get the canonical-pattern CHECK of 0070: the write path matches by exact equality on canonical suffixes, so
-- a name that is not canonical would be accepted and never match.
ALTER TABLE ctrlz.catalog_protected_domains
  ADD COLUMN origin text NOT NULL DEFAULT 'base' CONSTRAINT catalog_protected_domains_origin_check CHECK (origin IN ('base', 'import', 'admin')),
  ADD CONSTRAINT catalog_protected_domains_pattern_len CHECK (pg_catalog.char_length(pattern) BETWEEN 1 AND 253),
  ADD CONSTRAINT catalog_protected_domains_canonical CHECK (
    pattern ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');
ALTER TABLE ctrlz.catalog_infra_denylist
  ADD COLUMN origin text NOT NULL DEFAULT 'base' CONSTRAINT catalog_infra_denylist_origin_check CHECK (origin IN ('base', 'import', 'admin')),
  ADD CONSTRAINT catalog_infra_denylist_pattern_len CHECK (pg_catalog.char_length(pattern) BETWEEN 1 AND 253),
  ADD CONSTRAINT catalog_infra_denylist_canonical CHECK (
    pattern ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');
ALTER TABLE ctrlz.catalog_no_redirect_domain
  ADD COLUMN origin text NOT NULL DEFAULT 'base' CONSTRAINT catalog_no_redirect_domain_origin_check CHECK (origin IN ('base', 'import', 'admin')),
  ADD COLUMN flags text[] NOT NULL DEFAULT '{}'
    CONSTRAINT catalog_no_redirect_domain_flags_shape CHECK (pg_catalog.cardinality(flags) <= 16 AND pg_catalog.array_position(flags, NULL::pg_catalog.text) IS NULL),
  ADD COLUMN missing_runs smallint NOT NULL DEFAULT 0 CONSTRAINT catalog_no_redirect_domain_missing_runs_check CHECK (missing_runs >= 0);

-- What an admin changed by hand (15.1): a service, a domain of one, an alias, a list row. The builder replays them over the base and the imports, so an
-- admin never writes a content table. One override for a target and a key; a change of mind is a delete and a new row. key is a slug, a slug and a
-- pattern, an alias or a pattern.
CREATE TABLE ctrlz.catalog_overrides (
  id         uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  target     text NOT NULL CONSTRAINT catalog_overrides_target_check CHECK (target IN ('service', 'service_domain', 'alias', 'protected', 'no_redirect', 'infra_denylist')),
  key        text NOT NULL CONSTRAINT catalog_overrides_key_len CHECK (pg_catalog.char_length(key) BETWEEN 1 AND 512),
  op         text NOT NULL CONSTRAINT catalog_overrides_op_check CHECK (op IN ('add', 'remove', 'set')),
  value      jsonb CONSTRAINT catalog_overrides_value_size CHECK (pg_catalog.octet_length(value::pg_catalog.text) <= 4096),
  note       text CONSTRAINT catalog_overrides_note_len CHECK (pg_catalog.char_length(note) <= 500),
  created_by uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  CONSTRAINT catalog_overrides_target_key_uq UNIQUE (target, key)
);
CREATE INDEX catalog_overrides_created_by_idx ON ctrlz.catalog_overrides (created_by) WHERE created_by IS NOT NULL;

-- A request of the admin to the worker (15.1): a rebuild, the decision on a revision, a restore, a check of the domains. The worker answers within 15 s
-- (6.1). params_sha256 is the digest of the canonical JSON of the parameters, which the admin route computes, so that the same request twice while
-- one is open is one request. Rows are kept 90 days (14).
CREATE TABLE ctrlz.catalog_requests (
  id            uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  kind          text NOT NULL CONSTRAINT catalog_requests_kind_check CHECK (kind IN ('rebuild', 'accept', 'reject', 'reopen', 'restore', 'check_domains')),
  params        jsonb NOT NULL DEFAULT '{}' CONSTRAINT catalog_requests_params_size CHECK (pg_catalog.octet_length(params::pg_catalog.text) <= 65536),
  params_sha256 bytea NOT NULL CONSTRAINT catalog_requests_params_sha256_len CHECK (pg_catalog.octet_length(params_sha256) = 32),
  state         text NOT NULL DEFAULT 'queued' CONSTRAINT catalog_requests_state_check CHECK (state IN ('queued', 'running', 'done', 'failed')),
  error         text CONSTRAINT catalog_requests_error_len CHECK (pg_catalog.char_length(error) <= 500),
  requested_by  uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT pg_catalog.now(),
  -- The worker sets it when it takes the request. The hourly step that fails a request nobody finished counts from here and not from created_at,
  -- because a request may wait in the queue for longer than any bound (a stopped worker, asks behind a 15-minute build).
  started_at    timestamptz,
  finished_at   timestamptz
);
CREATE UNIQUE INDEX catalog_requests_open_uq ON ctrlz.catalog_requests (kind, params_sha256) WHERE state IN ('queued', 'running');
CREATE INDEX catalog_requests_queue_idx ON ctrlz.catalog_requests (id) WHERE state = 'queued';
CREATE INDEX catalog_requests_requested_by_idx ON ctrlz.catalog_requests (requested_by) WHERE requested_by IS NOT NULL;

-- The row of the accepted DB-IP revision (10.1) that a geoip version came from, and the build epoch the file says. Nullable: the key is one the importer
-- sets, and a row made before this migration has none. NO ACTION: a revision that an active version names is not deleted, the importer deletes the
-- geoip rows first.
ALTER TABLE ctrlz.geoip_versions
  ADD COLUMN revision_id uuid CONSTRAINT geoip_versions_revision_id_fkey REFERENCES ctrlz.catalog_revisions (id),
  ADD COLUMN build_epoch timestamptz;
CREATE INDEX geoip_versions_revision_idx ON ctrlz.geoip_versions (revision_id) WHERE revision_id IS NOT NULL;

-- What the tenant's data-sources page shows (15.2): the version and the time of each source of the current version, and one row for DB-IP.
-- version is the one importer text that every tenant reads, and its source is upstream metadata (a release tag, a header), so it has a form: no
-- control character, no bidi override and no prose from a list publisher reaches the page under Ctrl Z's name. The importer normalizes anything
-- else to a date.
CREATE TABLE ctrlz.catalog_public_sources (
  id         text PRIMARY KEY CONSTRAINT catalog_public_sources_id_form CHECK (id ~ '^[a-z0-9][a-z0-9!./_-]{0,63}$'),
  version    text NOT NULL CONSTRAINT catalog_public_sources_version_len CHECK (pg_catalog.char_length(version) <= 128)
    CONSTRAINT catalog_public_sources_version_form CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$'),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

-- 5. Grants -------------------------------------------------------------------------------------

-- The worker is the one writer of the content (finding 7 of 0): S I U D on every catalog table and on geoip_versions. The admin keeps S, asks
-- through catalog_overrides and catalog_requests, and switches a source on and off.
REVOKE INSERT, UPDATE, DELETE ON ctrlz.catalog_versions, ctrlz.catalog_filter, ctrlz.catalog_filter_mode, ctrlz.catalog_filter_table,
  ctrlz.catalog_service_category, ctrlz.catalog_service, ctrlz.catalog_service_domain, ctrlz.catalog_service_alias, ctrlz.catalog_protected_domains,
  ctrlz.catalog_infra_denylist, ctrlz.catalog_common_domains, ctrlz.catalog_rewrites, ctrlz.catalog_no_redirect_domain, ctrlz.geoip_versions
  FROM ctrlz_admin;
GRANT DELETE ON ctrlz.catalog_versions, ctrlz.catalog_filter, ctrlz.catalog_filter_mode, ctrlz.catalog_filter_table,
  ctrlz.catalog_service_category, ctrlz.catalog_service, ctrlz.catalog_service_domain, ctrlz.catalog_service_alias, ctrlz.catalog_protected_domains,
  ctrlz.catalog_infra_denylist, ctrlz.catalog_common_domains, ctrlz.catalog_rewrites, ctrlz.geoip_versions
  TO ctrlz_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON ctrlz.catalog_sources TO ctrlz_worker;
GRANT SELECT ON ctrlz.catalog_sources TO ctrlz_admin;
GRANT UPDATE (enabled) ON ctrlz.catalog_sources TO ctrlz_admin;

-- The body is the worker's alone (K1): the admin's list is every column but it.
GRANT SELECT, INSERT, UPDATE, DELETE ON ctrlz.catalog_revisions TO ctrlz_worker;
GRANT SELECT (id, source_id, sha256, upstream_version, upstream_time, bytes, counts, origin, state, reasons, sample, licence_text, fetched_at, decided_by, decided_at)
  ON ctrlz.catalog_revisions TO ctrlz_admin;

GRANT SELECT, INSERT, UPDATE, DELETE ON ctrlz.catalog_file TO ctrlz_worker;
GRANT SELECT ON ctrlz.catalog_file TO ctrlz_hub, ctrlz_compiler, ctrlz_admin;

GRANT SELECT, INSERT, UPDATE, DELETE ON ctrlz.catalog_domain_check TO ctrlz_worker;
GRANT SELECT ON ctrlz.catalog_domain_check TO ctrlz_admin;

-- The admin writes an override and removes one; the worker reads them and writes none.
GRANT SELECT ON ctrlz.catalog_overrides TO ctrlz_worker, ctrlz_admin;
GRANT INSERT (target, key, op, value, note, created_by) ON ctrlz.catalog_overrides TO ctrlz_admin;
GRANT DELETE ON ctrlz.catalog_overrides TO ctrlz_admin;

-- The admin asks; the worker answers (state, error, started_at, finished_at) and deletes what is 90 days old. No INSERT for the worker.
GRANT SELECT, INSERT (kind, params, params_sha256, requested_by) ON ctrlz.catalog_requests TO ctrlz_admin;
GRANT SELECT, DELETE ON ctrlz.catalog_requests TO ctrlz_worker;
GRANT UPDATE (state, error, started_at, finished_at) ON ctrlz.catalog_requests TO ctrlz_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON ctrlz.catalog_public_sources TO ctrlz_worker;
GRANT SELECT ON ctrlz.catalog_public_sources TO ctrlz_admin, ctrlz_tenant;

-- The release queues a locations_changed job when allowed_regions changes (6.5); the trigger below says it is the one kind the worker queues.
-- The UPDATE it holds since 0011 ends the job that a new one supersedes.
GRANT INSERT (kind, params) ON ctrlz.admin_jobs TO ctrlz_worker;

-- 6. The kinds of admin_jobs per role ------------------------------------------------------------

-- The hub queues domain_change (P4) and the worker locations_changed (6.5): a list for each role, and any other role queues any kind as before. A column
-- grant cannot say which values a column takes, so the trigger does. The name is the old one, which says hub: it is the same trigger, and a new name
-- would move the trigger, the catalog file and every test that names it for no change in what it does.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz.admin_jobs_hub_kind() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_kinds text[];
BEGIN
  v_kinds := CASE current_user
    WHEN 'ctrlz_hub' THEN ARRAY['domain_change']
    WHEN 'ctrlz_worker' THEN ARRAY['locations_changed']
  END;
  IF v_kinds IS NOT NULL AND NEW.kind <> ALL (v_kinds) THEN
    RAISE EXCEPTION 'this role queues only its own job kinds'
      USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'admin_jobs_hub_kind';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd

-- 7. The functions of ctrlz_auth ------------------------------------------------------------------

SET ROLE ctrlz_auth;

-- The lock of one release (6.5): the compiler's compensation (P4 6.4) and the worker's release and restore take it first, so two never write the
-- references of the catalogue together. pg_advisory_xact_lock is ctrlz_auth's alone, so both take it through this definer function, as
-- config_log_lock (0100) does for the log. The key is the lock's own text; the rank it takes in lockrank is admin_jobs, because the release updates that
-- table right after it (6.5).
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.catalog_release_lock() RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.catalog_release', 0)) $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.catalog_release_lock() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.catalog_release_lock() TO ctrlz_compiler, ctrlz_worker;

-- worker_alert_close (0117) gains the kinds the worker raises in 6.6 and the one the compiler raises and the worker closes at the next release
-- (catalog_failed); node_alert_close gains the one the hub raises about a node (catalog_node_lag). The rest of each body is as 0117 made it.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.worker_alert_close(p_kind text, p_key text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  -- The ordered shape of every multi-row writer (db-r16-19): one open row of a kind and a key is all there is, but the open-key index is
  -- partial, so the statement names its rows by id, locked in id order.
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_key
      AND s.kind = ANY (ARRAY['update_failed', 'update_stale', 'update_available', 'trust_expiring', 'trust_critical',
                              'cert_renew_failed', 'cert_expiring', 'cert_critical', 'cert_revoke_pending', 'cert_apply_late',
                              'caa_missing', 'acme_waiting_node', 'acme_terms_changed', 'host_firewall',
                              'catalog_source_stale', 'catalog_change_held', 'catalog_filter_unavailable', 'catalog_sentinel',
                              'catalog_build_failed', 'catalog_restored', 'catalog_failed']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.node_alert_close(p_kind text, p_node uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  -- The ordered shape of every multi-row writer (db-r16-19): the open row of a kind and a node is one by
  -- alerts_open_key_uq, but that index is partial, so the statement names its rows by id, locked in id order.
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_node::pg_catalog.text
      AND s.kind = ANY (ARRAY['nft_failed', 'xray_down', 'block_key_missing', 'grants_full', 'xray_stuck',
                              'location_down', 'xray_upgrade_blocked', 'proxy_unreachable',
                              'root_refused', 'root_zone_refused', 'root_stale_isolated', 'host_filter',
                              'catalog_node_lag']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd
RESET ROLE;
