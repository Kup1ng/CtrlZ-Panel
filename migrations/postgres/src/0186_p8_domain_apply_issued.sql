-- ctrlz:expand
-- P8, lane DOMAINREL (VERIFY-ISSUED and V1-r2-5; docs/specs/p4-nodes.md 10.3): `ctrlz domain-apply` sees the certificate rows the
-- hub and Caddy can use, whatever their source, and can read no sealed key that it does not open.
--
-- Before this file the role held SELECT on wrapped_key_ct and its policy showed it every row of the three web kinds, so it could
-- read the sealed key of each wildcard, which it cannot open and never needs, and of each retired panel and admin row. A policy
-- chooses rows and a grant chooses columns, so no policy alone hides the key of a row that must stay visible for its chain.
-- The one key the role opens therefore moves to a column of its own, web_key_ct, which Postgres fills for the panel and admin
-- rows only, and the grant on wrapped_key_ct goes.
--
-- The policy now shows active rows: the panel and admin ones, and a wildcard only when it holds a sealed key, which is the hub's
-- filter (HubWildcardRows) and so what a node is served. The key test is in the policy because the role may not name that column.
--
-- On the markers below: the previous release's domain-apply selects wrapped_key_ct and would be refused (42501). No release has
-- shipped since 0178 set the floor of schema_compat, so there is none to live with this. Should one ship before this file lands,
-- this becomes a contract migration.

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- ctrlz:compatible certificates
ALTER TABLE ctrlz.certificates ADD COLUMN web_key_ct bytea GENERATED ALWAYS AS (CASE WHEN kind IN ('panel', 'admin') THEN wrapped_key_ct END) STORED;

-- ctrlz:compatible certificates
REVOKE SELECT (wrapped_key_ct) ON ctrlz.certificates FROM ctrlz_domain_apply;
GRANT SELECT (web_key_ct) ON ctrlz.certificates TO ctrlz_domain_apply;

-- ctrlz:compatible certificates
ALTER POLICY domain_apply_read ON ctrlz.certificates
  USING (state = 'active' AND (kind IN ('panel', 'admin') OR (kind = 'wildcard' AND wrapped_key_ct IS NOT NULL)));
