-- ctrlz:expand
-- P6 (docs/specs/p6-ops.md 5.6; int-42 review S42-2-1): what a CAA sighting was made for, beside its time.
--
-- Why. caa_*_seen_at held a time and nothing of what was looked at. After the panel or admin host changed, or the Let's Encrypt
-- account did, the admin went on reading the old time as "seen" for the new names: it showed their CNAME step while no CAA record
-- limited who may issue for them, which is what the CAA step is there to prevent.
--
-- What. The names asked and the account's kid_url, in the one text internal/certcheck CAASubject writes. A time counts only while
-- this equals that text for the present host and account. A time with none beside it (written before this file, or by the previous
-- release) counts for nothing, and the worker looks again.
--
-- The bound is in the type and not in a CHECK: a new constraint on a table the previous release writes is a change of its rules. The
-- longest value is a host of 253, its claim host of 260, a URL of 500 and two spaces.

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.acme_settings ADD COLUMN caa_panel_seen_for varchar(1100);
ALTER TABLE ctrlz.acme_settings ADD COLUMN caa_admin_seen_for varchar(1100);

GRANT UPDATE (caa_panel_seen_for, caa_admin_seen_for) ON ctrlz.acme_settings TO ctrlz_worker;
