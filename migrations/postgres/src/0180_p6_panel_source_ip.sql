-- ctrlz:expand
-- P6 (docs/specs/p6-ops.md 3.2 and 9.5): nodes.panel_source_ip, the one private address a node dials the panel from, and the two
-- columns of node_enrollments the worker's writer of the host firewall's node file reads.
--
--  * panel_source_ip is written once, at the confirmation of an enrolment, from the source address `Enroll` saw, and only under
--    the rules of 9.5 (internal/hostfw PanelSource): not the advertised DNS address, not of class public, no proxy address of any
--    node. The database holds its form alone, as it does for the other addresses of a node: a full host address that embeds no
--    IPv4 one. The class and the comparisons are the code's: a later change of a DNS or proxy address by the admin must not be
--    refused by a CHECK that names a column its form does not show (a proxy address set later is judged where the sets are
--    built, hostfw.Build).
--  * The admin inserts it (its grant on nodes lists columns). No role updates it yet.
--  * The worker builds the node file, so it reads bound_ip and enrolled_from of an enrolment beside what it read already, and
--    node rows through the table-level SELECT it holds. It still cannot write either.
--
-- A node confirmed before this file has no value: the enrolment that held the address may be gone, and nothing was released
-- that needs it (P6 1.2).
--
-- A new file and not an edit of an applied one (README, Rules).

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.nodes ADD COLUMN panel_source_ip inet;

-- A CHECK on the new column alone: the previous release never writes it, and NULL passes.
-- ctrlz:compatible ctrlz.nodes
ALTER TABLE ctrlz.nodes ADD CONSTRAINT nodes_panel_source_ip_form CHECK (panel_source_ip IS NULL OR (
  pg_catalog.masklen(panel_source_ip) = (CASE pg_catalog.family(panel_source_ip) WHEN 4 THEN 32 ELSE 128 END)
  AND NOT (
    panel_source_ip <<= '::ffff:0:0/96'::pg_catalog.inet OR panel_source_ip <<= '64:ff9b::/96'::pg_catalog.inet
    OR panel_source_ip <<= '::/96'::pg_catalog.inet OR panel_source_ip <<= '2002::/16'::pg_catalog.inet
    OR panel_source_ip <<= '2001::/32'::pg_catalog.inet)));

GRANT INSERT (panel_source_ip) ON ctrlz.nodes TO ctrlz_admin;
GRANT SELECT (bound_ip, enrolled_from) ON ctrlz.node_enrollments TO ctrlz_worker;
