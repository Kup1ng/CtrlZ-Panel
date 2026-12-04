-- P6 shared 1.14.0 (G-PG1-20): proxy_settings.probe_urls refuses the character '%'.
--
-- A probe address with a zone, http://[fe80::1%25eth0]/, is a host on the node's own link and no probe of an exit. netclass.ClassOf
-- classed a zoned address as public (netip.Prefix.Contains is false for it; fixed in shared 1.14.0), so the zoned form passed the
-- check of the admin route until the route refused a zone itself, and the CHECK of 0105 takes every printable ASCII byte, '%' included.
-- The row is global: one such value would stop every node's config at wire.ValidateNodeConfig. A percent sign has no other use in
-- the two addresses a probe holds (a generate_204 style address), so the form refuses the character, which also refuses a
-- percent-encoded zone however it is spelled.
--
-- A row that already holds one goes back to the two default addresses before the constraint is made, so the migration cannot stop on
-- it; the admin sets their own again. A new file and not an edit of 0105, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

UPDATE ctrlz.proxy_settings
   SET probe_urls = ARRAY['http://www.gstatic.com/generate_204', 'http://cp.cloudflare.com/generate_204']::pg_catalog.text[]
 WHERE pg_catalog.strpos(pg_catalog.array_to_string(probe_urls, pg_catalog.chr(1)), '%') > 0;

ALTER TABLE ctrlz.proxy_settings
  DROP CONSTRAINT proxy_settings_probe_urls_form,
  ADD CONSTRAINT proxy_settings_probe_urls_form CHECK (
    pg_catalog.array_to_string(probe_urls, pg_catalog.chr(1)) ~ ('^https?://[!-~]+(' || pg_catalog.chr(1) || 'https?://[!-~]+)?$')
    AND pg_catalog.array_to_string(probe_urls, pg_catalog.chr(1)) !~ '[!-~]{255}[!-~]{2}'  -- 257 in a row; a count above 255 is refused
    AND pg_catalog.strpos(pg_catalog.array_to_string(probe_urls, pg_catalog.chr(1)), '%') = 0);
