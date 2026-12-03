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
