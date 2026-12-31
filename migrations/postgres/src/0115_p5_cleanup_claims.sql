-- P5 C4 (docs/specs/p5-analytics.md 7.5, T-261, T-265): what the daily cleanup of authorized addresses reads.
--
-- The job never removes an authorized address that holds, or lies inside, the prefix of a claim that serves traffic (state active
-- or grace), because that address is the one the person's router still uses. The worker held S on ip_claims (tenant_id, state)
-- only, since it reaches the claim table through ip_claim_sweep alone (0107). The prefix is the one column more it needs: the job
-- compares it with the address row in the same statement and returns neither. The worker already reads authorized_ips.cidr and the
-- audit addresses of the last 90 days (0108), so no reader of a new kind of personal data appears; guarded.yaml lists the role.

-- +goose Up

SET LOCAL search_path = pg_catalog;

GRANT SELECT (cidr) ON ctrlz.ip_claims TO ctrlz_worker;
