-- P3, package PT2 (docs/specs/p3-endpoints.md 7.3, decision D106 for finding PT-r1-7): the root the downloaded Apple profile embeds.
--
-- A profile is built in the mode the zone is served in: with the zone CA as a root while no public wildcard covers the zone, with no root
-- while one does. When the wildcard later ends and no zone CA reissue follows, the nodes serve the private-CA leaf again, the devices that hold
-- a root-less profile fail every DoH and DoT lookup, and nothing in the row said so: the CA row almost always predates such a profile, so the
-- "root newer than the profile" clause never fired. The row now records what the profile holds, so the staleness check can compare it with
-- what the zone needs now.
--
-- Three states: NULL is a profile made before this migration, or never downloaded (unknown: the check adds no reason for it); the empty
-- string is a profile that embeds no root (public mode); else the lowercase hex SHA-256 of the DER certificate of the zone CA the profile
-- embeds. The fingerprint and not the certificate row's id: the tenant holds no SELECT on certificates.id, and the fingerprint is a fact of the
-- certificate the device installed, so the comparison does not depend on which row carried it.
--
-- Grants are those of apple_profile_generated_at: the tenant reads, inserts and updates it (the download path writes it with the three
-- columns that go with it), the compiler and the admin read it. It holds nothing secret, the hash of a public certificate. The existing RLS
-- policy tenant_isolation covers the column, which is a column of the same table.
--
-- A new file and not an edit of 0075, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.endpoints ADD COLUMN apple_profile_root text
  CONSTRAINT endpoints_apple_profile_root_format CHECK (apple_profile_root ~ '^([0-9a-f]{64})?$');

GRANT SELECT (apple_profile_root) ON ctrlz.endpoints TO ctrlz_tenant, ctrlz_compiler, ctrlz_admin;
GRANT INSERT (apple_profile_root) ON ctrlz.endpoints TO ctrlz_tenant;
GRANT UPDATE (apple_profile_root) ON ctrlz.endpoints TO ctrlz_tenant;
