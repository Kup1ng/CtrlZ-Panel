-- ctrlz:expand
-- P7, package B2F (docs/specs/p7-admin-ops.md 5.5 and 12, P7B2F-r1-1 and r1-5): the erasure record remembers its overdue alert, and the
-- erasures that the purge of int-22 left open are closed.
--
--  1. account_erasures.overdue_alerted_at, nullable, stamped by the worker in the transaction that raises erasure_overdue for the row. The
--     alert is raised once for each erasure, and the only place that can say so is the erasure itself: the worker cannot read alerts, and
--     the open-key index of alerts forgets an alert the moment an admin acknowledges it, so without a stamp a held erasure would raise a
--     new critical alert at every ten-minute run. ctrlz_worker may write this column and no other new one.
--  2. A data step for the databases that ran int-22. Nothing stamped account_erasures there, so a tenant that worker_purge_tenant had
--     deleted left an open row with purged_at NULL, and nothing after this package would ever close it: its critical erasure_overdue
--     would be raised at 40 days and the row would never be swept. Every open row whose tenant row is gone is stamped as the purge
--     stamps it now (nodes_cleared_at and purged_at; with keep_analytics also analytics_masked_at and done_at, because there is no purge
--     of analytics to wait for). The rows of an account that did not keep its analytics get no more than that: the pass of the worker
--     reads their purge rows and stamps the rest. The migration role sees no tenants row (FORCE row level security), so the step runs as
--     ctrlz_auth, which reads every tenant through auth_lookup, as 0139 does; it holds no UPDATE here, so the columns are granted for
--     the statement and taken back.
--  3. Those same rows need a purge for the pass to follow (P7B2F-r2-2). The 30-day sweep removes a done account purge, so an erasure of
--     an account that was purged more than 30 days ago has no purge row left, and the pass would never mask it or finish it. Each such
--     erasure with no 'account' purge row of its tenant gets one, raised now with a before_ts a day ahead as step (c) of the account
--     purge raises it; the worker runs it, and the pass ends the erasure after it. analytics_purges has a policy for the tenant and one
--     for ctrlz_worker and none for ctrlz_auth, so the insert runs under a policy that exists for the statement and is dropped after it.

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.account_erasures ADD COLUMN overdue_alerted_at timestamptz;
GRANT UPDATE (overdue_alerted_at) ON ctrlz.account_erasures TO ctrlz_worker;

GRANT UPDATE (nodes_cleared_at, purged_at, analytics_masked_at, done_at) ON ctrlz.account_erasures TO ctrlz_auth;
GRANT SELECT (tenant_id, reason) ON ctrlz.analytics_purges TO ctrlz_auth;
GRANT INSERT (tenant_id, scope, before_ts, reason, raised_at) ON ctrlz.analytics_purges TO ctrlz_auth;
CREATE POLICY b2f_erasure_backfill ON ctrlz.analytics_purges AS PERMISSIVE FOR ALL TO ctrlz_auth USING (true) WITH CHECK (true);
SET ROLE ctrlz_auth;
-- The purge rows come first: the update below sets purged_at, and these rows are chosen by their open record and their missing tenant.
INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at)
SELECT a.tenant_id, 'all', pg_catalog.now() + interval '1 day', 'account', pg_catalog.now()
FROM ctrlz.account_erasures a
WHERE a.undone_at IS NULL AND a.done_at IS NULL AND NOT a.keep_analytics
  AND NOT EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = a.tenant_id)
  AND NOT EXISTS (SELECT 1 FROM ctrlz.analytics_purges p WHERE p.tenant_id = a.tenant_id AND p.reason = 'account');
UPDATE ctrlz.account_erasures a SET
  nodes_cleared_at    = COALESCE(a.nodes_cleared_at, pg_catalog.now()),
  purged_at           = pg_catalog.now(),
  analytics_masked_at = CASE WHEN a.keep_analytics THEN COALESCE(a.analytics_masked_at, pg_catalog.now()) ELSE a.analytics_masked_at END,
  done_at             = CASE WHEN a.keep_analytics THEN pg_catalog.now() ELSE a.done_at END
WHERE a.undone_at IS NULL AND a.done_at IS NULL AND a.purged_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = a.tenant_id);
RESET ROLE;
DROP POLICY b2f_erasure_backfill ON ctrlz.analytics_purges;
REVOKE SELECT (tenant_id, reason), INSERT (tenant_id, scope, before_ts, reason, raised_at) ON ctrlz.analytics_purges FROM ctrlz_auth;
REVOKE UPDATE (nodes_cleared_at, purged_at, analytics_masked_at, done_at) ON ctrlz.account_erasures FROM ctrlz_auth;
