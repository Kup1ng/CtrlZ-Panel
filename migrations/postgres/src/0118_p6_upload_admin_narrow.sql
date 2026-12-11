-- P6, package O2, review round 2 (finding O2-r2-3): the admin's reach on bundle_uploads, narrowed to what its methods do.
--
-- 0117 gave ctrlz_admin UPDATE (next_chunk, state, error_code) and a FOR ALL policy with USING (true) on bundle_uploads. The admin's methods
-- count a chunk of its own open upload and move it from open to received (BundleUploadChunk, BundleUploadReceived); nothing of the admin writes
-- error_code or any other state, and BundleUploadSetState is the worker's alone. So code running as ctrlz_admin could still mark another
-- admin's received upload failed, with a forged code, before the worker took it, or reopen a taken row. The grant loses error_code, and the
-- one policy becomes four, each as wide as its command needs:
--   SELECT and DELETE   every row (an operator sees the uploads and may drop one, as before);
--   INSERT              an open row only (the column grant already keeps state out of the INSERT, this is the same fact in the policy);
--   UPDATE              from an open row, to an open or a received one: a chunk counted, or the upload closed by the sender.
--
-- A new file and not an edit of 0117: a snapshot of 0117 is published, and a published migration is never edited (applied.sum).

-- +goose Up

SET LOCAL search_path = pg_catalog;

REVOKE UPDATE (error_code) ON ctrlz.bundle_uploads FROM ctrlz_admin;
DROP POLICY admin_all ON ctrlz.bundle_uploads;
CREATE POLICY admin_select ON ctrlz.bundle_uploads AS PERMISSIVE FOR SELECT TO ctrlz_admin
  USING (true);
CREATE POLICY admin_delete ON ctrlz.bundle_uploads AS PERMISSIVE FOR DELETE TO ctrlz_admin
  USING (true);
CREATE POLICY admin_insert ON ctrlz.bundle_uploads AS PERMISSIVE FOR INSERT TO ctrlz_admin
  WITH CHECK (state = 'open');
CREATE POLICY admin_update ON ctrlz.bundle_uploads AS PERMISSIVE FOR UPDATE TO ctrlz_admin
  USING (state = 'open')
  WITH CHECK (state IN ('open', 'received'));
