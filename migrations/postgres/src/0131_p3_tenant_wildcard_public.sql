-- P3, package PT (docs/specs/p3-endpoints.md 7.3, p4-nodes.md 3.2 item 5 and 4.3): ctrlz_tenant sees the active wildcard rows.
--
-- The Apple profile is built in one of two modes: the nodes serve the zone with a private CA (the profile embeds the zone CA as a
-- root) or with a public wildcard certificate (it embeds nothing). Which one is not stored anywhere; it is the hub's own choice
-- (certcheck.Choose over the active wildcard rows and the zone's three names, p4-nodes 4.3), so the API makes the same choice from
-- the same rows. Until now the tenant policy showed zone_ca rows alone, so the API had no way to tell, built every profile as if the
-- zone were public, and still marked all of them stale when the zone CA was reissued.
--
-- What the tenant gains is the chain and the names of an active wildcard certificate, columns it already reads on zone_ca rows
-- (0117). Both are public: the chain is what every node presents in the TLS handshake of the resolver names. The sealed key
-- (wrapped_key_ct) stays out of the tenant's column grant, so it is unreadable whatever the policy shows. A retired row is not shown:
-- the choice only ever reads active rows.
--
-- A new file and not an edit of 0100, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

CREATE POLICY tenant_wildcard_public ON ctrlz.certificates AS PERMISSIVE FOR SELECT TO ctrlz_tenant
  USING (kind = 'wildcard' AND state = 'active');
