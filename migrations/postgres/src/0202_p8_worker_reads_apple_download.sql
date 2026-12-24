-- ctrlz:expand
-- P3 7.3 and T-248 (the P3 gate, T-402): the pair change job tells a tenant whose Apple profile holds the old DNS addresses to download it
-- again, so the worker must be able to ask whether a tenant ever downloaded one (internal/store/p4_jobs.go, HasDownloadedAppleProfile). It
-- reads that one column and writes none of the apple ones. The time of a download is no secret: the tenant and admin roles read it already.

-- +goose Up

SET LOCAL search_path = pg_catalog;

GRANT SELECT (apple_profile_generated_at) ON ctrlz.endpoints TO ctrlz_worker;
