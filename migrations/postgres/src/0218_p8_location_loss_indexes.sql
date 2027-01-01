-- ctrlz:expand
-- P4b, gate finding GATEP4BP-S1-3 (docs/specs/p4b-proxy.md 13.1): the indexes under the Auto and Random half of the count that says what a change of
-- the global pair takes away. When nothing stays shared it counts every profile with such a target, across all tenants, and the route that does so
-- takes an admin session without a fresh code, so without an index a loop of requests kept full scans of the four tables running.
--
-- Beside the four indexes of 0111, which cover the targets that name a location. Each holds the two columns the count reads and leads with tenant_id
-- (catalog check 06). Plain CREATE INDEX: the migrator runs the file in a transaction. These are core tables that hold data, and each index takes a
-- SHARE lock that stops writes until the commit. No writer waits for it: `ctrlz upgrade` stops hub, worker, admin and api (the verb stop-apps of
-- internal/hostops/upgradescript/host-upgrade.sh) before its verb migrate runs this file.

-- +goose Up

SET LOCAL search_path = pg_catalog;

CREATE INDEX rules_unnamed_target_idx ON ctrlz.rules (tenant_id, profile_id) WHERE target_kind IN ('auto', 'random');
CREATE INDEX rule_folders_unnamed_target_idx ON ctrlz.rule_folders (tenant_id, profile_id) WHERE target_kind IN ('auto', 'random');
CREATE INDEX profile_services_unnamed_target_idx ON ctrlz.profile_services (tenant_id, profile_id) WHERE target_kind IN ('auto', 'random');
CREATE INDEX profile_options_unnamed_target_idx ON ctrlz.profile_options (tenant_id, profile_id) WHERE default_target_kind IN ('auto', 'random');
