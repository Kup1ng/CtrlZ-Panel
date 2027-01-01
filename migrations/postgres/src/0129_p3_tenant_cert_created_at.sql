-- P3, package T-248 (docs/specs/p3-endpoints.md 7.3, p4-nodes.md 3.2 item 6): ctrlz_tenant may read certificates.created_at.
--
-- The staleness of an Apple profile after a root reissue compared apple_profile_generated_at with the largest not_before of the
-- active zone_ca rows. The hub issues the zone CA with a NotBefore five minutes in the past (hubpki backdate, for clock skew) and
-- inserts the row some time after the change that made it, so a profile downloaded inside that window carries the old root and still
-- had a generated_at after the new row's not_before: it was never marked stale. created_at is the moment the row exists, which is
-- the moment an installed profile became older than the root, so the comparison reads it instead. The tenant policy still shows
-- zone_ca rows alone, and the column is a public fact of a public certificate.
--
-- A new file and not an edit of 0100, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

GRANT SELECT (created_at) ON ctrlz.certificates TO ctrlz_tenant;
