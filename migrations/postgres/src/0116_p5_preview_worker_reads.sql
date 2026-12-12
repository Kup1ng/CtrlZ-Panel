-- P5, package C5 (docs/specs/p5-analytics.md 9.2): the filter mode preview runs on the worker and reads the tenant's Access (6.1) before
-- it asks ClickHouse, with the statement the reader makes for the api (internal/store/analytics_read.go, AnalyticsAccess).
--
-- That statement reads two columns the worker could not: `tenants.home_countries` (the same statement reads the retention and the home
-- countries of the tenant) and `endpoints.analytics_level` (the levels that decide the reason `level` of a preview's coverage, 6.5).
-- Neither is written by the worker, and neither is a secret: the tenant role holds both.
--
-- A new file and not an edit of 0108, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

GRANT SELECT (home_countries) ON ctrlz.tenants TO ctrlz_worker;
GRANT SELECT (analytics_level) ON ctrlz.endpoints TO ctrlz_worker;
