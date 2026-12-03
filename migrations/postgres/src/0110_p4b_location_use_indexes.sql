-- P4b, package B8 (docs/specs/p4b-proxy.md 13.1), review round 2: the indexes under the count of 0109. They are a file of their own because 0109 was
-- published before the round (a migration that was published is never edited), so the fix goes forward.
--
-- The count of 0109 reads only the rows that target a location, through a partial index that holds exactly the three columns it needs, so the
-- poll of GET /locations (every 30 seconds, from three pages) costs what the targeted rows cost and not the size of the four tables of every
-- tenant (B8 review round 2, B8-r2-1 and B8-r2-3). Each leads with tenant_id as the index rule (catalog check 06) asks. Plain CREATE INDEX:
-- the migrator runs in a transaction, and the tables of a feature that has not shipped are small.

-- +goose Up

SET LOCAL search_path = pg_catalog;

CREATE INDEX rules_location_use_idx ON ctrlz.rules (tenant_id, profile_id, target_location_id) WHERE target_kind = 'location';
CREATE INDEX rule_folders_location_use_idx ON ctrlz.rule_folders (tenant_id, profile_id, target_location_id) WHERE target_kind = 'location';
CREATE INDEX profile_services_location_use_idx ON ctrlz.profile_services (tenant_id, profile_id, target_location_id) WHERE target_kind = 'location';
CREATE INDEX profile_options_location_use_idx ON ctrlz.profile_options (tenant_id, profile_id, default_target_location_id) WHERE default_target_kind = 'location';
