-- P4b, package B8 (docs/specs/p4b-proxy.md 13.1): the number of profiles that target a location.
--
-- A delete or a switch that empties a location a pair still uses sends every profile that targets it to Bypass (6.3), and the page has to
-- say how many before the change, not after it. The admin role reads no rule, so it could not count. This lets it read the four columns
-- that name where a target goes (the tenant, the profile, the kind of the target and the location) in the four tables that hold a target:
-- a rule, a folder, a service and the Default Rule of a profile. Not the rule's key, its match, its comment, its action set or any other
-- column: no domain, no name and no address of a tenant is readable. The admin API returns a number for each location and nothing else.
--
-- A named policy for the admin besides tenant_isolation, as endpoints and profiles have (0004): without one the admin sees no row.
--
-- A new file and not an edit of 0105, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

GRANT SELECT (tenant_id, profile_id, target_kind, target_location_id) ON ctrlz.rules TO ctrlz_admin;
GRANT SELECT (tenant_id, profile_id, target_kind, target_location_id) ON ctrlz.rule_folders TO ctrlz_admin;
GRANT SELECT (tenant_id, profile_id, target_kind, target_location_id) ON ctrlz.profile_services TO ctrlz_admin;
GRANT SELECT (tenant_id, profile_id, default_target_kind, default_target_location_id) ON ctrlz.profile_options TO ctrlz_admin;

CREATE POLICY admin_location_use ON ctrlz.rules FOR SELECT TO ctrlz_admin USING (true);
CREATE POLICY admin_location_use ON ctrlz.rule_folders FOR SELECT TO ctrlz_admin USING (true);
CREATE POLICY admin_location_use ON ctrlz.profile_services FOR SELECT TO ctrlz_admin USING (true);
CREATE POLICY admin_location_use ON ctrlz.profile_options FOR SELECT TO ctrlz_admin USING (true);

-- The count reads only the rows that target a location, through a partial index that holds exactly the three columns it needs, so the
-- poll of GET /locations (every 30 seconds, from three pages) costs what the targeted rows cost and not the size of the four tables of every
-- tenant (B8 review round 2, B8-r2-1 and B8-r2-3). Each leads with tenant_id as the index rule (catalog check 06) asks. Plain CREATE INDEX:
-- the migrator runs in a transaction, and the tables of a feature that has not shipped are small.
CREATE INDEX rules_location_use_idx ON ctrlz.rules (tenant_id, profile_id, target_location_id) WHERE target_kind = 'location';
CREATE INDEX rule_folders_location_use_idx ON ctrlz.rule_folders (tenant_id, profile_id, target_location_id) WHERE target_kind = 'location';
CREATE INDEX profile_services_location_use_idx ON ctrlz.profile_services (tenant_id, profile_id, target_location_id) WHERE target_kind = 'location';
CREATE INDEX profile_options_location_use_idx ON ctrlz.profile_options (tenant_id, profile_id, default_target_location_id) WHERE default_target_kind = 'location';
