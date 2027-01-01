-- ctrlz:expand
-- P8, lane PANELCERT (docs/specs/p6-ops.md 5.11 items 2 to 4): what the issuer saw in DNS of the three public hosts, and which uploaded certificate the
-- owner chose to serve. On top of 0210; 0211 to 0213 belong to another lane and are not used here.
--
-- acme_settings, written by the worker. The panel's certificate names the claim host (verify.<domain>) too, which needs its own CAA sighting. The
-- CNAME of each host is looked up before an order, so that a missing record is said before the CA is asked and not after a failed validation, and a
-- CNAME to another name is marked: the owner removes the CAA records only once no CNAME stands, and a CNAME left to another name would let whoever
-- answers for it get a certificate of that host from any CA. dns_checked_at is the last look that got an answer.
--
-- cname_*_seen_for is to the CNAME sightings and marks what 0210's caa_*_seen_for is to the CAA times: the names asked and the zone their challenge
-- names have to point into, in the one text internal/certcheck CNAMESubject writes. They count only while it equals that text for the present host and
-- zone, so a change of either voids them at once. The claim host goes with the panel's text. The longest value is a host of 253, its claim host of 260,
-- a zone of 253 and two spaces.
--
-- domain_settings, written by the admin: the uploaded row of each kind the owner chose. It wins over every other row until its last 72 hours, so a
-- renewal never replaces what the owner uploaded; NULL is the automatic rule (the row that ends last). Retiring the chosen row clears the choice.
--
-- The markers: the previous release names none of these columns, so no foreign key here binds a write of it.

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.acme_settings
  ADD COLUMN caa_claim_seen_at timestamptz,
  ADD COLUMN cname_panel_seen_at timestamptz,
  ADD COLUMN cname_admin_seen_at timestamptz,
  ADD COLUMN cname_claim_seen_at timestamptz,
  ADD COLUMN dns_checked_at timestamptz,
  ADD COLUMN cname_panel_other boolean,
  ADD COLUMN cname_admin_other boolean,
  ADD COLUMN cname_claim_other boolean,
  ADD COLUMN cname_panel_seen_for varchar(800),
  ADD COLUMN cname_admin_seen_for varchar(800);
GRANT UPDATE (caa_claim_seen_at, cname_panel_seen_at, cname_admin_seen_at, cname_claim_seen_at, dns_checked_at, cname_panel_other, cname_admin_other,
  cname_claim_other, cname_panel_seen_for, cname_admin_seen_for) ON ctrlz.acme_settings TO ctrlz_worker;

-- ctrlz:compatible domain_settings
ALTER TABLE ctrlz.domain_settings ADD COLUMN pinned_panel_cert_id uuid REFERENCES ctrlz.certificates (id) ON DELETE SET NULL;
-- ctrlz:compatible domain_settings
ALTER TABLE ctrlz.domain_settings ADD COLUMN pinned_admin_cert_id uuid REFERENCES ctrlz.certificates (id) ON DELETE SET NULL;
ALTER TABLE ctrlz.domain_settings
  ADD COLUMN pinned_panel_at timestamptz,
  ADD COLUMN pinned_admin_at timestamptz;
GRANT UPDATE (pinned_panel_cert_id, pinned_admin_cert_id, pinned_panel_at, pinned_admin_at) ON ctrlz.domain_settings TO ctrlz_admin;
