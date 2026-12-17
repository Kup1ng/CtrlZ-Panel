-- ctrlz:expand
-- P7, package B1 (docs/specs/p7-admin-ops.md 3): the data model of the admin console, without item 14 (schema_compat, package C3).
-- The functions that use it are in 0140. Files up to and including the one of item 14 are not linted (10.5), so the header is
-- the form the lint will want, not a claim the lint has checked: this file holds CHECKs and a trigger on older tables.
--
--  1. tenants: the status trigger tenants_status_moves, and the grants the admin and the scoped functions need.
--  2. plans: description, the admin's write grants. 3. The maxima of 7.3 on plans and tenant_entitlements, and admin_read.
--  4. tenant_admin_events. 5. user_resets and admin_action_days. 8. account_erasures.
--  9. announcements: plan audience, titles, severity, banner, cancelled_at. 10. maintenance_settings. 11. feedback_items.
-- 12. ops_runs and ops_status. 13. restore_state and restore_phones. 15. nodes.target_version and target_set_at.
-- 16. invites. 17. admin_jobs.kind plan_change. 19. The two SMS templates and the notice kinds of the outbox.
-- Item 7 (the grants of the new scoped functions) is at the end of this file.
--
-- A CHECK added to a table that may hold rows from before is validated against them, not NOT VALID: catalog check 28 holds every
-- constraint of the schema to be enforced and validated, with no list of exceptions, because a NOT VALID one stores what it was
-- written to refuse. No release is in use before this file (10.5, P6 1.2), so no row of an older deployment is past a maximum; a
-- database that has one stops the migration, and its operator fixes the row first.

-- +goose Up

-- 1. tenants ----------------------------------------------------------------------------------------------------------------

-- Who moves a status, said in the database and not only in a route (3 item 1, 9.7, 9.9):
--   * a row leaves 'deleting' only by a superuser session (a restore) or by ctrlz_scoped while deleted_at is under 24 hours old
--     (admin_undo_delete); nobody else, so a plain UPDATE by the admin role cannot bring an erased account back;
--   * only ctrlz_scoped (tenant_begin_delete, admin_begin_delete) and a superuser session move a row to 'deleting'; the admin
--     role holds UPDATE (status) and cannot start an erasure with a bare statement;
--   * active and suspended move both ways, but 'active' is refused while the tenant has a row in restore_phones (9.7): the other
--     numbers of an account whose phone changed after the point of a closing-only restore must be settled first.
-- The function runs with the rights of the caller. current_user is therefore the role that wrote the UPDATE, and for a statement
-- inside a SECURITY DEFINER function it is the owner of that function. The restore_phones read is a definer function of
-- ctrlz_scoped that acts for the tenant of the call, so a caller that does not name this tenant is refused instead of reading a
-- table through a context that is not its own. (A superuser session has no tenant context and is not asked.)
-- +goose StatementBegin
CREATE FUNCTION ctrlz.tenants_status_moves() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_super boolean := pg_catalog.current_setting('is_superuser') = 'on';
BEGIN
  IF NEW.status IS NOT DISTINCT FROM OLD.status OR v_super THEN
    RETURN NEW;
  END IF;
  IF OLD.status = 'deleting' THEN
    IF current_user <> 'ctrlz_scoped' OR OLD.deleted_at IS NULL OR OLD.deleted_at <= pg_catalog.now() - interval '24 hours' THEN
      RAISE EXCEPTION 'a tenant leaves deleting only inside its first day, by the account functions'
        USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'tenants_status_moves';
    END IF;
  END IF;
  IF NEW.status = 'deleting' AND current_user <> 'ctrlz_scoped' THEN
    RAISE EXCEPTION 'a tenant begins to end only through the account functions'
      USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'tenants_status_moves';
  END IF;
  IF NEW.status = 'active' THEN
    IF ctrlz.current_tenant_id() IS DISTINCT FROM NEW.id THEN
      RAISE EXCEPTION 'an account is made active in its own tenant context'
        USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'tenants_status_moves';
    END IF;
    IF ctrlz_fn.tenant_phones_unsettled() THEN
      RAISE EXCEPTION 'phone_unsettled'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'tenants_status_moves';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.tenants_status_moves() FROM PUBLIC;
-- tenant_phones_unsettled is created in 0140, before any status changes: this trigger is created disabled by the order of the files.
-- A body is late-bound, so the reference above is only looked up when a status moves.
CREATE TRIGGER tenants_status_moves BEFORE UPDATE OF status ON ctrlz.tenants
  FOR EACH ROW EXECUTE FUNCTION ctrlz.tenants_status_moves();

-- The admin moves a tenant between plans (7.2); the scoped functions read what they decide on and move the account's state.
GRANT UPDATE (plan_id) ON ctrlz.tenants TO ctrlz_admin;
GRANT SELECT (deleted_at, delete_analytics, purge_seq) ON ctrlz.tenants TO ctrlz_scoped;
GRANT UPDATE (admin_hold) ON ctrlz.tenants TO ctrlz_scoped;
GRANT SELECT (plan_id) ON ctrlz.tenants TO ctrlz_worker;

-- 2. plans ------------------------------------------------------------------------------------------------------------------

ALTER TABLE ctrlz.plans
  ADD COLUMN description text NOT NULL DEFAULT '' CONSTRAINT plans_description_len CHECK (pg_catalog.char_length(description) <= 200);
-- The admin writes plans (7.1); the default marker moves through plans_one_default and plans_one_default_row as built.
GRANT INSERT (name, description, is_default, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens,
              max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour,
              max_ip_claims) ON ctrlz.plans TO ctrlz_admin;
GRANT UPDATE (name, description, is_default, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens,
              max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour,
              max_ip_claims) ON ctrlz.plans TO ctrlz_admin;
GRANT DELETE ON ctrlz.plans TO ctrlz_admin;
GRANT SELECT (description) ON ctrlz.plans TO ctrlz_scoped;

-- 3. The maxima of 7.3 --------------------------------------------------------------------------------------------------------
-- max_rules_per_profile has its maximum since 0074 on plans (plans_rules_per_profile_max) and since 0070 on tenant_entitlements
-- (tenant_entitlements_rules_per_profile_max, validated), so neither table gets it again here: the name is taken.

ALTER TABLE ctrlz.plans
  ADD CONSTRAINT plans_profiles_max CHECK (max_profiles <= 1000),
  ADD CONSTRAINT plans_endpoints_max CHECK (max_endpoints <= 10000),
  ADD CONSTRAINT plans_api_tokens_max CHECK (max_api_tokens <= 100),
  ADD CONSTRAINT plans_rules_per_request_max CHECK (max_rules_per_request <= 10000),
  ADD CONSTRAINT plans_wildcards_per_profile_max CHECK (max_wildcards_per_profile <= 10000),
  ADD CONSTRAINT plans_clients_per_endpoint_max CHECK (max_clients_per_endpoint <= 10000),
  ADD CONSTRAINT plans_authorized_ips_max CHECK (max_authorized_ips <= 800),
  ADD CONSTRAINT plans_ip_claims_max CHECK (max_ip_claims <= 256),
  ADD CONSTRAINT plans_realtime_sessions_max CHECK (max_realtime_sessions <= 20),
  ADD CONSTRAINT plans_publishes_per_hour_max CHECK (max_publishes_per_hour <= 3600);

ALTER TABLE ctrlz.tenant_entitlements
  ADD CONSTRAINT tenant_entitlements_profiles_max CHECK (max_profiles <= 1000),
  ADD CONSTRAINT tenant_entitlements_endpoints_max CHECK (max_endpoints <= 10000),
  ADD CONSTRAINT tenant_entitlements_api_tokens_max CHECK (max_api_tokens <= 100),
  ADD CONSTRAINT tenant_entitlements_rules_per_request_max CHECK (max_rules_per_request <= 10000),
  ADD CONSTRAINT tenant_entitlements_wildcards_per_profile_max CHECK (max_wildcards_per_profile <= 10000),
  ADD CONSTRAINT tenant_entitlements_clients_per_endpoint_max CHECK (max_clients_per_endpoint <= 10000),
  ADD CONSTRAINT tenant_entitlements_authorized_ips_max CHECK (max_authorized_ips <= 800),
  ADD CONSTRAINT tenant_entitlements_ip_claims_max CHECK (max_ip_claims <= 256),
  ADD CONSTRAINT tenant_entitlements_realtime_sessions_max CHECK (max_realtime_sessions <= 20),
  ADD CONSTRAINT tenant_entitlements_publishes_per_hour_max CHECK (max_publishes_per_hour <= 3600);

-- The list of 5.1 reads every tenant's caps. The table has tenant_isolation for the roles that act for one tenant.
CREATE POLICY admin_read ON ctrlz.tenant_entitlements AS PERMISSIVE FOR SELECT TO ctrlz_admin USING (true);

-- 4. tenant_admin_events ------------------------------------------------------------------------------------------------------
-- The note lives here and not in audit_log, so it ends with the account (5.5). The administrator is a value kept as a foreign key
-- that is set to NULL when that administrator is removed, as invites.created_by is.

CREATE TABLE ctrlz.tenant_admin_events (
  tenant_id uuid NOT NULL REFERENCES ctrlz.tenants (id) ON DELETE CASCADE,
  id        uuid NOT NULL DEFAULT uuidv7(),
  action    text NOT NULL CONSTRAINT tenant_admin_events_action_len CHECK (pg_catalog.char_length(action) BETWEEN 1 AND 64),
  reason    text NOT NULL CONSTRAINT tenant_admin_events_reason_check
            CHECK (reason IN ('user_request', 'support', 'abuse', 'payment', 'security', 'legal', 'test', 'other')),
  note      text NOT NULL DEFAULT '' CONSTRAINT tenant_admin_events_note_len CHECK (pg_catalog.char_length(note) <= 300),
  admin_id  uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  at        timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX tenant_admin_events_at_idx ON ctrlz.tenant_admin_events (tenant_id, at DESC);
{{rls "ctrlz.tenant_admin_events"}}
GRANT SELECT, INSERT ON ctrlz.tenant_admin_events TO ctrlz_admin;
CREATE POLICY admin_read ON ctrlz.tenant_admin_events AS PERMISSIVE FOR SELECT TO ctrlz_admin USING (true);

-- 5. user_resets and admin_action_days ----------------------------------------------------------------------------------------
-- user_resets is the count behind the rule of 5.3 (a person is reset at most so often); admin_action_days is the count of a day
-- behind the daily limits of 5.3 and 5.5. Both are bounded by those counts and need no sweep.

CREATE TABLE ctrlz.user_resets (
  tenant_id uuid NOT NULL REFERENCES ctrlz.tenants (id) ON DELETE CASCADE,
  id        uuid NOT NULL DEFAULT uuidv7(),
  user_id   uuid NOT NULL,
  kind      text NOT NULL CONSTRAINT user_resets_kind_check CHECK (kind IN ('password', 'totp', 'passkeys')),
  at        timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ctrlz.users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX user_resets_user_idx ON ctrlz.user_resets (tenant_id, user_id, at DESC);
{{rls "ctrlz.user_resets"}}
GRANT SELECT, INSERT ON ctrlz.user_resets TO ctrlz_scoped;

CREATE TABLE ctrlz.admin_action_days (
  day  date NOT NULL,
  kind text NOT NULL CONSTRAINT admin_action_days_kind_check CHECK (kind IN ('reset', 'delete')),
  n    integer NOT NULL CONSTRAINT admin_action_days_n_check CHECK (n >= 0),
  PRIMARY KEY (day, kind)
);
GRANT SELECT, INSERT, UPDATE ON ctrlz.admin_action_days TO ctrlz_scoped;

-- 8. account_erasures -----------------------------------------------------------------------------------------------------------
-- Global and without a key to tenants: it outlives the tenant, and it holds random ids and times (5.5). The partial unique index
-- allows one open row per tenant, so an account that came back (undone_at set) can be deleted again, and the newest row counts.

CREATE TABLE ctrlz.account_erasures (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id           uuid NOT NULL,
  requested_at        timestamptz NOT NULL DEFAULT pg_catalog.now(),
  requested_by        text NOT NULL CONSTRAINT account_erasures_requested_by_check CHECK (requested_by IN ('user', 'admin')),
  keep_analytics      boolean NOT NULL,
  nodes_cleared_at    timestamptz,
  purged_at           timestamptz,
  analytics_masked_at timestamptz,
  done_at             timestamptz,
  undone_at           timestamptz
);
CREATE UNIQUE INDEX account_erasures_open_uq ON ctrlz.account_erasures (tenant_id) WHERE undone_at IS NULL AND done_at IS NULL;
CREATE INDEX account_erasures_requested_idx ON ctrlz.account_erasures (tenant_id, requested_at DESC);
GRANT SELECT, INSERT, UPDATE (undone_at) ON ctrlz.account_erasures TO ctrlz_scoped;
GRANT SELECT, UPDATE (nodes_cleared_at, purged_at, analytics_masked_at, done_at), DELETE ON ctrlz.account_erasures TO ctrlz_worker;
GRANT SELECT ON ctrlz.account_erasures TO ctrlz_admin;
-- worker_purge_tenant (ctrlz_auth) requires an open row.
GRANT SELECT ON ctrlz.account_erasures TO ctrlz_auth;

-- A tenant that is already 'deleting' when this migration runs has no row: the purge would wait for it forever. The row is made
-- with the request time the tenant's own deleted_at holds, by the user (the only way an account has ended until now), and the
-- analytics choice the tenant row holds.
-- The migration role sees no tenants row (FORCE row level security, and no policy for it), so the statement would add nothing and
-- say nothing. ctrlz_auth reads every tenant through auth_lookup, as 0107 does for its data steps. It holds no INSERT here and no
-- SELECT on delete_analytics, so both are granted for these statements and taken back.
GRANT INSERT ON ctrlz.account_erasures TO ctrlz_auth;
GRANT SELECT (delete_analytics) ON ctrlz.tenants TO ctrlz_auth;
SET ROLE ctrlz_auth;
INSERT INTO ctrlz.account_erasures (tenant_id, requested_at, requested_by, keep_analytics)
SELECT t.id, COALESCE(t.deleted_at, pg_catalog.now()), 'user', NOT COALESCE(t.delete_analytics, false)
FROM ctrlz.tenants t WHERE t.status = 'deleting';
-- Fails the migration when a deleting tenant is still without its open row: an account that is never purged is worse than a
-- migration that does not apply.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.status = 'deleting'
              AND NOT EXISTS (SELECT 1 FROM ctrlz.account_erasures a
                               WHERE a.tenant_id = t.id AND a.undone_at IS NULL AND a.done_at IS NULL)) THEN
    RAISE EXCEPTION 'a deleting tenant has no open account_erasures row';
  END IF;
END
$$;
-- +goose StatementEnd
RESET ROLE;
REVOKE INSERT ON ctrlz.account_erasures FROM ctrlz_auth;
REVOKE SELECT (delete_analytics) ON ctrlz.tenants FROM ctrlz_auth;

-- 9. announcements --------------------------------------------------------------------------------------------------------------

ALTER TABLE ctrlz.announcements DROP CONSTRAINT announcements_audience_check;
ALTER TABLE ctrlz.announcements
  ADD CONSTRAINT announcements_audience_check CHECK (audience IN ('all', 'tenant', 'plan')),
  ADD COLUMN plan_id      uuid,
  ADD COLUMN title        text,
  ADD COLUMN title_en     text,
  ADD COLUMN body_en      text,
  ADD COLUMN severity     text NOT NULL DEFAULT 'info' CONSTRAINT announcements_severity_check CHECK (severity IN ('info', 'warning')),
  ADD COLUMN banner       boolean NOT NULL DEFAULT true,
  ADD COLUMN cancelled_at timestamptz,
  ADD CONSTRAINT announcements_plan_audience CHECK ((audience = 'plan') = (plan_id IS NOT NULL)),
  ADD CONSTRAINT announcements_title_len CHECK (title IS NULL OR pg_catalog.char_length(title) BETWEEN 1 AND 120),
  ADD CONSTRAINT announcements_title_en_len CHECK (title_en IS NULL OR pg_catalog.char_length(title_en) BETWEEN 1 AND 120),
  ADD CONSTRAINT announcements_body_len CHECK (pg_catalog.char_length(body) BETWEEN 1 AND 2000),
  ADD CONSTRAINT announcements_body_en_len CHECK (body_en IS NULL OR pg_catalog.char_length(body_en) BETWEEN 1 AND 2000),
  ADD CONSTRAINT announcements_window CHECK (ends_at IS NULL OR ends_at > starts_at);

-- The plan of the calling tenant, for the policy below. A policy of ctrlz_scoped that names a subquery would be stored in a form
-- the catalog compares as text and a later Postgres may print differently; a call is the same text in every version. It runs as
-- ctrlz_scoped and reads only the tenant's own row under tenant_isolation.
-- +goose StatementBegin
CREATE FUNCTION ctrlz.tenant_plan_id() RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $$ SELECT t.plan_id FROM ctrlz.tenants t WHERE t.id = ctrlz.current_tenant_id() $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.tenant_plan_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz.tenant_plan_id() TO ctrlz_scoped;

DROP POLICY scoped_tenant ON ctrlz.announcements;
CREATE POLICY scoped_tenant ON ctrlz.announcements AS PERMISSIVE FOR SELECT TO ctrlz_scoped
  USING (ctrlz.current_tenant_id() IS NOT NULL AND (audience = 'all' OR tenant_id = ctrlz.current_tenant_id()
    OR (audience = 'plan' AND plan_id = ctrlz.tenant_plan_id())));

-- The worker deletes the announcements that name an erased tenant, in the transaction of its purge (5.5). The policy is the rows
-- that can name one: an announcement to all, or to a plan, is no erased tenant's and is not the worker's to delete.
CREATE POLICY announcements_worker_delete ON ctrlz.announcements AS PERMISSIVE FOR DELETE TO ctrlz_worker USING (audience = 'tenant');
GRANT DELETE ON ctrlz.announcements TO ctrlz_worker;

-- 10. maintenance_settings --------------------------------------------------------------------------------------------------------

CREATE TABLE ctrlz.maintenance_settings (
  singleton  boolean PRIMARY KEY DEFAULT true CONSTRAINT maintenance_settings_singleton CHECK (singleton),
  analytics  boolean NOT NULL DEFAULT false,
  text_fa    text CONSTRAINT maintenance_settings_text_fa_len CHECK (pg_catalog.char_length(text_fa) <= 300),
  text_en    text CONSTRAINT maintenance_settings_text_en_len CHECK (pg_catalog.char_length(text_en) <= 300),
  until_at   timestamptz,
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);
INSERT INTO ctrlz.maintenance_settings DEFAULT VALUES;
GRANT SELECT ON ctrlz.maintenance_settings TO ctrlz_tenant, ctrlz_admin;
GRANT UPDATE ON ctrlz.maintenance_settings TO ctrlz_admin;

-- 11. feedback_items ----------------------------------------------------------------------------------------------------------------

ALTER TABLE ctrlz.feedback_items
  ADD CONSTRAINT feedback_items_admin_reply_len CHECK (pg_catalog.char_length(admin_reply) <= 4000);
CREATE INDEX feedback_items_status_created_idx ON ctrlz.feedback_items (status, created_at);
-- The worker's sweep of old answered items (8.2) reads and deletes across tenants. The grant is the column list of its statement.
GRANT SELECT (tenant_id, id, status, updated_at), DELETE ON ctrlz.feedback_items TO ctrlz_worker;
-- Two policies, as there are two statements: the sweep reads every tenant's items and deletes only those that were answered or
-- closed, so open feedback is not the worker's to delete.
CREATE POLICY worker_feedback_read ON ctrlz.feedback_items AS PERMISSIVE FOR SELECT TO ctrlz_worker USING (true);
CREATE POLICY worker_feedback_sweep ON ctrlz.feedback_items AS PERMISSIVE FOR DELETE TO ctrlz_worker USING (status IN ('replied', 'closed'));

-- 12. ops_runs and ops_status -------------------------------------------------------------------------------------------------------

CREATE TABLE ctrlz.ops_runs (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  kind        text NOT NULL CONSTRAINT ops_runs_kind_check
              CHECK (kind IN ('base', 'clickhouse', 'secrets', 'rehearsal', 'restore', 'tenant_restore', 'upgrade', 'rollback')),
  state       text NOT NULL DEFAULT 'running' CONSTRAINT ops_runs_state_check CHECK (state IN ('running', 'ok', 'failed')),
  started_at  timestamptz NOT NULL DEFAULT pg_catalog.now(),
  finished_at timestamptz,
  version     text CONSTRAINT ops_runs_version_len CHECK (pg_catalog.char_length(version) <= 64),
  detail      jsonb NOT NULL DEFAULT '{}' CONSTRAINT ops_runs_detail_size CHECK (pg_catalog.octet_length(detail::text) <= 8192)
);
CREATE INDEX ops_runs_kind_started_idx ON ctrlz.ops_runs (kind, started_at DESC);
GRANT SELECT, INSERT, UPDATE (state, finished_at, detail) ON ctrlz.ops_runs TO ctrlz_admin;
GRANT SELECT, DELETE ON ctrlz.ops_runs TO ctrlz_worker;

CREATE TABLE ctrlz.ops_status (
  singleton boolean PRIMARY KEY DEFAULT true CONSTRAINT ops_status_singleton CHECK (singleton),
  at        timestamptz NOT NULL DEFAULT pg_catalog.now(),
  detail    jsonb NOT NULL DEFAULT '{}' CONSTRAINT ops_status_detail_size CHECK (pg_catalog.octet_length(detail::text) <= 8192)
);
GRANT SELECT, INSERT, UPDATE ON ctrlz.ops_status TO ctrlz_admin;
GRANT SELECT ON ctrlz.ops_status TO ctrlz_worker;

-- 13. restore_state and restore_phones ---------------------------------------------------------------------------------------------

-- Only a restore sets these, as a superuser session (9.6, 9.7). The row exists from the start so that no reader needs a default.
CREATE TABLE ctrlz.restore_state (
  singleton           boolean PRIMARY KEY DEFAULT true CONSTRAINT restore_state_singleton CHECK (singleton),
  log_restart_wanted  boolean NOT NULL DEFAULT false,
  head_floor          bigint CONSTRAINT restore_state_head_floor_check CHECK (head_floor >= 0),
  restored_to         timestamptz
);
INSERT INTO ctrlz.restore_state DEFAULT VALUES;
GRANT SELECT ON ctrlz.restore_state TO ctrlz_hub, ctrlz_compiler, ctrlz_admin;
GRANT UPDATE (log_restart_wanted) ON ctrlz.restore_state TO ctrlz_compiler;

CREATE TABLE ctrlz.restore_phones (
  tenant_id  uuid NOT NULL REFERENCES ctrlz.tenants (id) ON DELETE CASCADE,
  user_id    uuid NOT NULL,
  phone_e164 text NOT NULL CONSTRAINT restore_phones_phone_form CHECK (phone_e164 ~ '^\+[1-9][0-9]{7,14}$'),
  PRIMARY KEY (tenant_id, user_id, phone_e164),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ctrlz.users (tenant_id, id) ON DELETE CASCADE
);
{{rls "ctrlz.restore_phones"}}
GRANT SELECT ON ctrlz.restore_phones TO ctrlz_scoped;

-- 15. nodes ---------------------------------------------------------------------------------------------------------------------------

-- The admin and the hub already read nodes as a whole. No role writes these two but admin_set_node_target (0140), which belongs to
-- ctrlz_auth because nodes is a global table: the grants are the columns that function reads and writes.
ALTER TABLE ctrlz.nodes ADD COLUMN target_version bigint CONSTRAINT nodes_target_version_check CHECK (target_version > 0),
  ADD COLUMN target_set_at timestamptz;
GRANT SELECT (version_info, target_version, target_set_at), UPDATE (target_version, target_set_at) ON ctrlz.nodes TO ctrlz_auth;
-- endpoint_pair_ips (item 18) reads the state of the nodes of a pair.
GRANT SELECT (id, status) ON ctrlz.nodes TO ctrlz_scoped;

-- 16. invites -------------------------------------------------------------------------------------------------------------------------

GRANT SELECT (accepted_tenant_id) ON ctrlz.invites TO ctrlz_admin, ctrlz_worker;

-- 17. admin_jobs.kind -----------------------------------------------------------------------------------------------------------------

ALTER TABLE ctrlz.admin_jobs DROP CONSTRAINT admin_jobs_kind_check;
ALTER TABLE ctrlz.admin_jobs ADD CONSTRAINT admin_jobs_kind_check
  CHECK (kind IN ('registration_transition', 'webauthn_rp_change', 'pair_change', 'domain_change', 'node_revoked', 'locations_changed', 'plan_change'));

-- 19. The notice SMS ------------------------------------------------------------------------------------------------------------------
-- Two templates for the four notice kinds of an administrator's act (5.3, 5.5): a reset of password, TOTP or passkeys shares the first and a
-- deletion has the second. One billed part each (spec 9.4): 59 and 58 UCS-2 units in Persian, 81 and 93 GSM-7 units in English.

ALTER TABLE ctrlz.sms_outbox DROP CONSTRAINT sms_outbox_notice_bare;
ALTER TABLE ctrlz.sms_outbox ADD CONSTRAINT sms_outbox_notice_bare CHECK (kind <> 'notice'
  OR (params_ct IS NULL AND gateway_id IS NULL
      AND template_key IN ('notice_passkey', 'notice_recovery', 'notice_admin_reset', 'notice_admin_delete')));

INSERT INTO ctrlz.sms_templates (key, locale, body) VALUES
  ('notice_admin_reset', 'fa', 'ورود حساب Ctrl Z بازنشانی شد. شما نبودید؟ با ما تماس بگیرید'),
  ('notice_admin_reset', 'en', 'Ctrl Z: support reset your account sign-in. If this was not you, contact support.'),
  ('notice_admin_delete', 'fa', 'حذف حساب Ctrl Z شما آغاز شد. شما نبودید؟ با ما تماس بگیرید'),
  ('notice_admin_delete', 'en', 'Ctrl Z: support began deleting your account. If this was not you, contact support right away.')
ON CONFLICT (key, locale) DO NOTHING;

-- 7. What the scoped functions of 0140 read and write (3 item 7) ---------------------------------------------------------------------
-- Under tenant_isolation on every tenant table: the function names the tenant of the call and sees no other. alerts and the global
-- tables hold no tenant row to hide, so the function states its tenant in its own statements.

GRANT UPDATE (enforce_lift_at) ON ctrlz.users TO ctrlz_scoped;
GRANT UPDATE (admin_hold) ON ctrlz.endpoints TO ctrlz_scoped;
-- The id columns are for the subselects that take the rows in key order (the rule of catalog check on definer writes).
GRANT UPDATE (state) ON ctrlz.ip_claims TO ctrlz_scoped;
GRANT SELECT (id) ON ctrlz.ip_claims TO ctrlz_scoped;
GRANT UPDATE (revoked_at) ON ctrlz.api_tokens TO ctrlz_scoped;
GRANT SELECT (tenant_id, id, user_id, revoked_at, expires_at) ON ctrlz.api_tokens TO ctrlz_scoped;
GRANT SELECT (tenant_id, id, user_id), DELETE ON ctrlz.recovery_codes TO ctrlz_scoped;
GRANT SELECT (tenant_id, user_id), DELETE ON ctrlz.webauthn_credentials TO ctrlz_scoped;
GRANT SELECT (tenant_id, id), DELETE ON ctrlz.setup_share_tokens TO ctrlz_scoped;
GRANT SELECT (tenant_id, id), DELETE ON ctrlz.profile_download_tokens TO ctrlz_scoped;
GRANT SELECT (tenant_id, id), INSERT (tenant_id, aggregate_type, aggregate_id, batch_id) ON ctrlz.policy_outbox TO ctrlz_scoped;
GRANT INSERT (severity, kind, params) ON ctrlz.alerts TO ctrlz_scoped;
-- tenant_notice_sms counts the notices of one kind from the last day (the audit row of an admin act names no user); a column
-- privilege is checked when the statement runs, so the function needs this one.
GRANT SELECT (created_at) ON ctrlz.notifications TO ctrlz_scoped;
GRANT SELECT (tenant_id, id) ON ctrlz.profiles TO ctrlz_scoped;
GRANT SELECT (tenant_id, id, endpoint_id, source) ON ctrlz.authorized_ips TO ctrlz_scoped;
GRANT SELECT (tenant_id, id, endpoint_id, source) ON ctrlz.clients TO ctrlz_scoped;
GRANT SELECT (tenant_id, id, profile_id, match_kind) ON ctrlz.rules TO ctrlz_scoped;
-- admin_user_reset and the re-issue read when an account last signed in, and when an enforce lift time was set; the re-issue also reads
-- when the user last chose a password.
GRANT SELECT (last_login_at, enforce_lift_at, password_changed_at) ON ctrlz.users TO ctrlz_scoped;
