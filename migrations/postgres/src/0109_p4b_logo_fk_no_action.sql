-- P4b, package B7 review round 4 (B7-r4-1): a block page that names a logo is never cleared by the logo sweep.
--
-- block_pages(tenant_id, logo_asset_id) was ON DELETE SET NULL. The daily sweep judges "no page names this logo" on the snapshot of its
-- own DELETE. A page save that commits a reference after that snapshot holds only FOR KEY SHARE on the logo row, so the DELETE waits for
-- it, goes ahead without a recheck (the row was locked, not changed), and the SET NULL action then cleared logo_asset_id of the page
-- that had just been saved, with no error. The tenant lost its branding silently.
--
-- NO ACTION makes the reference win. The check of the key runs after the DELETE has waited, on a fresh read-committed snapshot, so it
-- sees the committed page and fails the statement (23503); the batch is retried by the next daily sweep, when the page names the logo
-- and the logo is no longer a candidate. The sweep is the only code that deletes a logo, and a tenant purge deletes the pages in the
-- same statement as the logos (the check of NO ACTION runs at the end of the statement), so nothing else depends on the old action.
--
-- A new file and not an edit of 0003, which is applied.

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.block_pages DROP CONSTRAINT block_pages_tenant_id_logo_asset_id_fkey;
ALTER TABLE ctrlz.block_pages ADD CONSTRAINT block_pages_tenant_id_logo_asset_id_fkey
  FOREIGN KEY (tenant_id, logo_asset_id) REFERENCES ctrlz.tenant_assets (tenant_id, id);
