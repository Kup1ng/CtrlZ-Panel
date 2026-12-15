-- P4b, package B9 (docs/specs/p4b-proxy.md 10.5, 13.2): the worker runs the batch jobs of a profile, and an Import or a Duplicate
-- now carries the block page.
--
-- A job runs the code of the route (internal/profiles.JobRunner) as ctrlz_worker. ReadDocument of a Duplicate reads the page row and
-- the bytes of its logo, and ImportDocument writes the page row, the logo (assets.Store) and the account's empty block root, as the
-- routes do for the tenant. 0105 gave the worker `SELECT (logo_asset_id)` of block_pages and `SELECT (id, created_at)` of
-- tenant_assets, which is all the sweep of 11 reads, so every Duplicate and every Import failed with a permission error that River
-- retried until the job was given up: the same privileges the tenant holds on the three tables, no more.
--
--  * block_pages: S I U (the column grant of the sweep is covered by the table grant, and keeping both would leave the catalog test an
--    extra). The worker deletes no page: a profile goes with its rows by the foreign key.
--  * tenant_assets: S I (the same reason), with D as before for the sweep.
--  * block_roots: S, I (tenant_id), as the tenant: the empty row every writer of a page adds. The worker never writes a certificate.
--
-- A new file and not an edit of 0105, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

REVOKE SELECT (logo_asset_id) ON ctrlz.block_pages FROM ctrlz_worker;
GRANT SELECT, INSERT, UPDATE ON ctrlz.block_pages TO ctrlz_worker;

REVOKE SELECT (id, created_at) ON ctrlz.tenant_assets FROM ctrlz_worker;
GRANT SELECT, INSERT ON ctrlz.tenant_assets TO ctrlz_worker;

GRANT SELECT, INSERT (tenant_id) ON ctrlz.block_roots TO ctrlz_worker;
