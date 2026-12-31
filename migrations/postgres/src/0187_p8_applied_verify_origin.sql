-- ctrlz:expand
-- P8, lane DOMAINREL (VERIFY-ISSUED; docs/specs/p4-nodes.md 3.2 item 6 and 10.3): `ctrlz domain-apply` records the
-- CTRLZ_VERIFY_ORIGIN it wrote, beside the other applied values.
--
-- The admin has to say when that value is out of date. It used to infer it from the history of the wildcard rows since
-- applied_at, and the inference could be wrong for good: a certificate issued between the read the .env was made from and the
-- write of applied_at looked seen while the .env did not list it, and every renewal after it looked like no change. With the
-- written value recorded the admin computes today's value by the same rule and compares.
--
-- NULL is "no origin written": an empty value, or no full apply since this file. An install whose last apply predates it shows
-- apply_pending once when a wildcard covers a live zone, and one run records the value.
--
-- applied_claim_cert_id is the third certificate a run installs: the claim host (verify.<domain>) is served on a row of the
-- panel kind that may not be the panel host's. Without the id the admin cannot say that the claim host still serves a row in
-- revocation. NULL is "private CA, or no apply since this file".
--
-- The markers: the previous release's domain-apply names neither column, so the CHECK and the foreign key bind no write of it. The bound is two
-- origins of a 253-byte zone and a comma.

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- ctrlz:compatible domain_settings
ALTER TABLE ctrlz.domain_settings ADD COLUMN applied_verify_origin text
  CONSTRAINT domain_settings_applied_verify_origin_len CHECK (pg_catalog.char_length(applied_verify_origin) <= 600);
-- ctrlz:compatible domain_settings
ALTER TABLE ctrlz.domain_settings ADD COLUMN applied_claim_cert_id uuid REFERENCES ctrlz.certificates (id) ON DELETE SET NULL;
GRANT UPDATE (applied_verify_origin, applied_claim_cert_id) ON ctrlz.domain_settings TO ctrlz_domain_apply;
