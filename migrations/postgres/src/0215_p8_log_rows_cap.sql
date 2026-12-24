-- ctrlz:expand
-- Owner decision 4 of D167 (docs/specs/p5-analytics.md 5.6): the daily ceiling of query log rows belongs to the plan.
--
--  1. plans.max_log_rows_per_day and tenant_entitlements.max_log_rows_per_day (NULL follows the plan): the log rows kept for one account
--     from one node in one UTC day, as LogRowCost counts them. The default is 60,000,000 for every plan, the ones that exist included, and
--     it is a column DEFAULT, so the previous release can still insert a plan after a rollback. Zero keeps no query log.
--  2. analytics_log_cuts: the days the hub refused rows of an account, and why, so the Activity Log can say it. A day, a closed reason
--     word and nothing about any name or query.
--  3. tenant_plan() returns the new limit, last, so a statement that reads lim.<column> of it is untouched.
--  4. The hub reads the effective ceiling with its maps (plan_id, the two columns) and writes, reads and, past 90 days, deletes the cuts.
--     The tenant and the worker read them: the worker because the preview's job reads the same Access as the pages do.
--
-- The file was numbered 0192 on the lane. main had already applied 0198 by then, and goose refuses an unapplied number below the
-- highest one applied, so no database of main could have been upgraded. It sits above every number a release has applied.

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- A new column that the previous release neither reads nor writes: its inserts take the default, which the CHECK allows.
-- ctrlz:compatible max_log_rows_per_day
ALTER TABLE ctrlz.plans
  ADD COLUMN max_log_rows_per_day integer NOT NULL DEFAULT 60000000
    CONSTRAINT plans_log_rows_per_day_range CHECK (max_log_rows_per_day >= 0 AND max_log_rows_per_day <= 500000000);

-- The same for the override: the previous release never writes it, so it stays NULL.
-- ctrlz:compatible max_log_rows_per_day
ALTER TABLE ctrlz.tenant_entitlements
  ADD COLUMN max_log_rows_per_day integer
    CONSTRAINT tenant_entitlements_log_rows_per_day_range CHECK (max_log_rows_per_day >= 0 AND max_log_rows_per_day <= 500000000);

GRANT INSERT (max_log_rows_per_day), UPDATE (max_log_rows_per_day) ON ctrlz.plans TO ctrlz_admin;
GRANT SELECT (max_log_rows_per_day) ON ctrlz.plans TO ctrlz_scoped;

CREATE TABLE ctrlz.analytics_log_cuts (
  tenant_id uuid NOT NULL REFERENCES ctrlz.tenants (id) ON DELETE CASCADE,
  day      date NOT NULL,
  reason   text NOT NULL CONSTRAINT analytics_log_cuts_reason_check CHECK (reason IN ('plan', 'disk')),
  first_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, day, reason)
);
{{rls "ctrlz.analytics_log_cuts"}}

-- The tenant reads its own cuts (tenant_isolation bounds it), and so does the worker inside a tenant's transaction: the filter mode
-- preview reads the reader's Access, which holds them, and without the grant every preview job fails. The hub has no tenant: it writes and reads every account's mark, and deletes
-- only marks past the 90 days the rollups of raw rows live, which the restrictive policy holds even if a statement of it were wrong.
GRANT SELECT ON ctrlz.analytics_log_cuts TO ctrlz_tenant, ctrlz_worker;
GRANT SELECT, INSERT, DELETE ON ctrlz.analytics_log_cuts TO ctrlz_hub;
CREATE POLICY hub_cuts_read ON ctrlz.analytics_log_cuts AS PERMISSIVE FOR SELECT TO ctrlz_hub USING (true);
CREATE POLICY hub_cuts_add ON ctrlz.analytics_log_cuts AS PERMISSIVE FOR INSERT TO ctrlz_hub WITH CHECK (true);
CREATE POLICY hub_cuts_sweep ON ctrlz.analytics_log_cuts AS PERMISSIVE FOR DELETE TO ctrlz_hub USING (true);
CREATE POLICY hub_cuts_sweep_age ON ctrlz.analytics_log_cuts AS RESTRICTIVE FOR DELETE TO ctrlz_hub USING (day < CURRENT_DATE - 90);

-- The effective ceiling of the hub's maps: the account's plan, and its own value where it has one. It reads no more of either table.
GRANT SELECT (plan_id) ON ctrlz.tenants TO ctrlz_hub;
GRANT SELECT (id, max_log_rows_per_day) ON ctrlz.plans TO ctrlz_hub;
GRANT SELECT (tenant_id, max_log_rows_per_day) ON ctrlz.tenant_entitlements TO ctrlz_hub;
CREATE POLICY hub_ingest ON ctrlz.tenant_entitlements AS PERMISSIVE FOR SELECT TO ctrlz_hub USING (true);

-- ctrlz_scoped owns tenant_plan() and has no CREATE on ctrlz_fn: the schema owner grants it for the length of this file only.
SET ROLE ctrlz_auth;
GRANT CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_scoped;

-- A function's row type cannot gain a column by CREATE OR REPLACE. The previous release selects its limits by name (or * inside a CTE
-- that names each one it reads), so the column added last is one it never sees.
-- ctrlz:compatible ctrlz_fn.tenant_plan
DROP FUNCTION ctrlz_fn.tenant_plan();
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.tenant_plan()
RETURNS TABLE (plan_id uuid, name text, max_profiles integer, max_endpoints integer, max_clients_per_endpoint integer,
               max_authorized_ips integer, max_api_tokens integer, max_rules_per_request integer,
               max_rules_per_profile integer, max_wildcards_per_profile integer, max_realtime_sessions integer,
               max_publishes_per_hour integer, max_ip_claims integer, description text, max_log_rows_per_day integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
  -- The effective limits: the tenant's own value where it has one, the plan's otherwise (as built in 0074). The description is
  -- the plan's and is not a limit.
  SELECT p.id, p.name,
         COALESCE(te.max_profiles, p.max_profiles), COALESCE(te.max_endpoints, p.max_endpoints),
         COALESCE(te.max_clients_per_endpoint, p.max_clients_per_endpoint), COALESCE(te.max_authorized_ips, p.max_authorized_ips),
         COALESCE(te.max_api_tokens, p.max_api_tokens), COALESCE(te.max_rules_per_request, p.max_rules_per_request),
         COALESCE(te.max_rules_per_profile, p.max_rules_per_profile), COALESCE(te.max_wildcards_per_profile, p.max_wildcards_per_profile),
         COALESCE(te.max_realtime_sessions, p.max_realtime_sessions), COALESCE(te.max_publishes_per_hour, p.max_publishes_per_hour),
         COALESCE(te.max_ip_claims, p.max_ip_claims), p.description,
         COALESCE(te.max_log_rows_per_day, p.max_log_rows_per_day)
  FROM ctrlz.tenants t
  JOIN ctrlz.plans p ON p.id = t.plan_id
  LEFT JOIN ctrlz.tenant_entitlements te ON te.tenant_id = t.id
  WHERE t.id = ctrlz.current_tenant_id()
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.tenant_plan() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.tenant_plan() TO ctrlz_tenant, ctrlz_worker;

RESET ROLE;

SET ROLE ctrlz_auth;
-- Takes back the grant of this file, which leaves the schema as the previous release knows it.
-- ctrlz:compatible ctrlz_fn
REVOKE CREATE ON SCHEMA ctrlz_fn FROM ctrlz_scoped;
RESET ROLE;
