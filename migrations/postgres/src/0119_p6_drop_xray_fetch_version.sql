-- P6, package O13b (docs/specs/p6-ops.md 3.2 item 6, 14): nodes.xray_fetch_version goes.
--
-- The column held the release the admin asked a node to fetch (P4b 3.2 item 7), and the hub copied it into NodeConfig field 18. A node now
-- fetches an Xray release the way it fetches every bundle: the admin's bundles:fetch writes node_bundle_wants and the hub sends it in
-- NodeConfig.wanted_bundles (p6-ops 7.1). Its last reader (the hub's config read, the admin's release list), its last writer (the route
-- POST /nodes/{id}/xray:fetch) and the node's own reader (xray.Manager) are removed by the same package, so nothing reads or writes it.
--
-- The REVOKE is stated although dropping a column drops its grants: it says in the file
-- what the admin loses. ctrlz_admin keeps UPDATE (dns_bind_ip, proxy_bind_ip, xray_rev):
-- xray_rev is stepped by the trigger node_location_configs_limit, which runs as the writer of a config, so the admin must still hold it.
-- The hub reads the whole table, so its read of the column goes with the column. The CHECK nodes_xray_fetch_version_form is the column's own
-- and goes with it. xray_rev stays: it is the counter of the configs, not of the fetch (the route only stepped it so the hub would read the
-- row again).
--
-- A new file and not an edit of 0105: a published migration is never edited (applied.sum).

-- +goose Up

SET LOCAL search_path = pg_catalog;

REVOKE UPDATE (xray_fetch_version) ON ctrlz.nodes FROM ctrlz_admin;
ALTER TABLE ctrlz.nodes DROP COLUMN xray_fetch_version;
