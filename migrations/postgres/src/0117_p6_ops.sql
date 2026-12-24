-- P6, package O2 (docs/specs/p6-ops.md 3.2): the data model of certificates, signed bundles and update status.
--
--  1. acme_settings, acme_accounts, acme_orders, acme_challenges, acme_challenge_acks: the ACME issuer (5.1 to 5.4).
--  2. certificate_revocations and the new columns of certificates: issued rows, their slots, revocation (5.5).
--  3. bundles, bundle_requests, node_bundle_wants, bundle_uploads: the bundle store of the panel (6.2, 7.1).
--  4. update_status: the ten classes of 6.1 with their state.
--  5. ctrlz_fn.worker_alert_close, and the four node kinds more for node_alert_close (6.6).
--
-- What is not here. nodes.version_info keeps its shape: the new keys of 3.2 item 6 are keys of the jsonb the hub writes. nodes.xray_fetch_version
-- stays until O13b removes it after its last reader. The audit events of item 7 are text.
--
-- Every table has no tenant: ctrlz_tenant, ctrlz_auth, ctrlz_compiler and ctrlz_keytool hold nothing on a new table. A table whose rows a
-- role may delete only when they are old (acme_orders, bundle_requests, bundle_uploads), or whose insert depends on another row
-- (certificate_revocations), has row-level security with named policies, as certificates has had since 0100: a bound that is a column
-- grant cannot say which rows.
--
-- A new file and not an edit of an old one: 0002, 0007, 0100 and 0105 are applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- 1. The ACME issuer ----------------------------------------------------------------------------

-- One row. enabled is the gate of 5.4 and closed by default: a fresh install issues nothing and raises no alert. ca is the chosen CA; a test
-- order always uses letsencrypt_staging, so that value is never a choice. The caa_* times are the worker's: when it last saw the CAA record
-- of 5.6 on the panel host and on the admin host, so the two switches cannot be on without it.
CREATE TABLE ctrlz.acme_settings (
  singleton         boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  enabled           boolean NOT NULL DEFAULT false,
  ca                text NOT NULL DEFAULT 'letsencrypt' CONSTRAINT acme_settings_ca_check CHECK (ca IN ('letsencrypt', 'zerossl')),
  auto_panel        boolean NOT NULL DEFAULT false,
  auto_admin        boolean NOT NULL DEFAULT false,
  caa_panel_seen_at timestamptz,
  caa_admin_seen_at timestamptz,
  updated_at        timestamptz NOT NULL DEFAULT pg_catalog.now()
);
CREATE TRIGGER touch_updated_at BEFORE UPDATE ON ctrlz.acme_settings
  FOR EACH ROW EXECUTE FUNCTION ctrlz.touch_updated_at();
INSERT INTO ctrlz.acme_settings DEFAULT VALUES;

-- The three accounts, seeded. key_ct is the account key and eab_hmac_ct the EAB secret, both sealed to acme_key (3.3): the worker opens them
-- and the admin writes the EAB value and never reads it back. A new acme_key is a new account, so the row never holds a key that the
-- present acme_key cannot open without saying so (5.2, state failed with acme_account_lost).
CREATE TABLE ctrlz.acme_accounts (
  ca                      text PRIMARY KEY CONSTRAINT acme_accounts_ca_check CHECK (ca IN ('letsencrypt', 'letsencrypt_staging', 'zerossl')),
  key_ct                  bytea CONSTRAINT acme_accounts_key_ct_len CHECK (pg_catalog.octet_length(key_ct) <= 4096),
  kid_url                 text CONSTRAINT acme_accounts_kid_url_len CHECK (pg_catalog.char_length(kid_url) <= 500),
  eab_kid                 text CONSTRAINT acme_accounts_eab_kid_len CHECK (pg_catalog.char_length(eab_kid) <= 256),
  eab_hmac_ct             bytea CONSTRAINT acme_accounts_eab_hmac_ct_len CHECK (pg_catalog.octet_length(eab_hmac_ct) <= 4096),
  terms_url               text CONSTRAINT acme_accounts_terms_url_len CHECK (pg_catalog.char_length(terms_url) <= 500),
  accepted_terms_url      text CONSTRAINT acme_accounts_accepted_terms_url_len CHECK (pg_catalog.char_length(accepted_terms_url) <= 500),
  accepted_by             uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  accepted_at             timestamptz,
  state                   text NOT NULL DEFAULT 'new' CONSTRAINT acme_accounts_state_check CHECK (state IN ('new', 'terms', 'ready', 'failed')),
  deactivate_requested_at timestamptz,
  error_code              text CONSTRAINT acme_accounts_error_code_len CHECK (pg_catalog.char_length(error_code) <= 64),
  updated_at              timestamptz NOT NULL DEFAULT pg_catalog.now()
);
CREATE TRIGGER touch_updated_at BEFORE UPDATE ON ctrlz.acme_accounts
  FOR EACH ROW EXECUTE FUNCTION ctrlz.touch_updated_at();
CREATE INDEX acme_accounts_accepted_by_idx ON ctrlz.acme_accounts (accepted_by) WHERE accepted_by IS NOT NULL;
INSERT INTO ctrlz.acme_accounts (ca) VALUES ('letsencrypt'), ('letsencrypt_staging'), ('zerossl');

-- One order, one certificate (5.1). names are the SANs asked for, lower case, at most eight and 2,048 bytes joined, as for a certificate row.
-- error_detail is what the CA said, cut to 300 printable ASCII bytes by the worker and held there by the database. missing_nodes are the
-- nodes without an answer when the order went to waiting_node (5.3 step 6). certificate_id is the row the order made.
CREATE TABLE ctrlz.acme_orders (
  id             uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  ca             text CONSTRAINT acme_orders_ca_check CHECK (ca IN ('letsencrypt', 'letsencrypt_staging', 'zerossl')),
  kind           text NOT NULL CONSTRAINT acme_orders_kind_check CHECK (kind IN ('wildcard', 'panel', 'admin')),
  purpose        text NOT NULL CONSTRAINT acme_orders_purpose_check CHECK (purpose IN ('issue', 'renew', 'test')),
  names          text[] NOT NULL
    CONSTRAINT acme_orders_names_shape CHECK (pg_catalog.cardinality(names) BETWEEN 1 AND 8 AND pg_catalog.octet_length(pg_catalog.array_to_string(names, ',')) <= 2048
      AND pg_catalog.array_position(names, NULL::pg_catalog.text) IS NULL AND pg_catalog.array_position(names, ''::pg_catalog.text) IS NULL)
    CONSTRAINT acme_orders_names_lower CHECK (pg_catalog.array_to_string(names, ',') = pg_catalog.lower(pg_catalog.array_to_string(names, ','))),
  state          text NOT NULL DEFAULT 'queued'
    CONSTRAINT acme_orders_state_check CHECK (state IN ('queued', 'presenting', 'validating', 'waiting_node', 'done', 'failed')),
  error_code     text CONSTRAINT acme_orders_error_code_len CHECK (pg_catalog.char_length(error_code) <= 64),
  error_detail   text CONSTRAINT acme_orders_error_detail_form CHECK (pg_catalog.octet_length(error_detail) <= 300 AND error_detail ~ '^[ -~]*$'),
  missing_nodes  uuid[] NOT NULL DEFAULT '{}' CONSTRAINT acme_orders_missing_nodes_len CHECK (pg_catalog.cardinality(missing_nodes) <= 16 AND pg_catalog.array_position(missing_nodes, NULL::pg_catalog.uuid) IS NULL),
  certificate_id uuid REFERENCES ctrlz.certificates (id) ON DELETE SET NULL,
  requested_by   uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  created_at     timestamptz NOT NULL DEFAULT pg_catalog.now(),
  finished_at    timestamptz,
  next_try_at    timestamptz,
  -- A finished order carries its time, or the 180-day delete policy would never see it; and the time is never before the row's own, which the worker
  -- cannot write, so it cannot make a young row look old (worker_finished).
  CONSTRAINT acme_orders_finished_check CHECK ((state NOT IN ('done', 'failed') OR finished_at IS NOT NULL) AND (finished_at IS NULL OR finished_at >= created_at))
);
-- At most one order of a name set outside done and failed, and a test never stands in the way of a real order (5.3).
CREATE UNIQUE INDEX acme_orders_open_uq ON ctrlz.acme_orders (kind, names, ((purpose = 'test')))
  WHERE state NOT IN ('done', 'failed');
CREATE INDEX acme_orders_certificate_idx ON ctrlz.acme_orders (certificate_id) WHERE certificate_id IS NOT NULL;
-- The keys to admin_users are looked up when an operator is deleted (SET NULL or CASCADE), so each has an index.
CREATE INDEX acme_orders_requested_by_idx ON ctrlz.acme_orders (requested_by) WHERE requested_by IS NOT NULL;

-- The TXT value of one challenge, which the hub sends to every node (5.3). value is 43 base64url characters, the SHA-256 digest of the key
-- authorisation, so a worker that was taken over cannot hand the hub a longer string. needed and ready_at are the hub's.
CREATE TABLE ctrlz.acme_challenges (
  id         uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  order_id   uuid NOT NULL REFERENCES ctrlz.acme_orders (id) ON DELETE CASCADE,
  fqdn       text NOT NULL CONSTRAINT acme_challenges_fqdn_len CHECK (pg_catalog.char_length(fqdn) <= 253),
  value      text NOT NULL CONSTRAINT acme_challenges_value_form CHECK (value ~ '^[A-Za-z0-9_-]{43}$'),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  expires_at timestamptz NOT NULL,
  needed     uuid[] NOT NULL DEFAULT '{}' CONSTRAINT acme_challenges_needed_len CHECK (pg_catalog.cardinality(needed) <= 16 AND pg_catalog.array_position(needed, NULL::pg_catalog.uuid) IS NULL),
  ready_at   timestamptz
);
CREATE INDEX acme_challenges_order_idx ON ctrlz.acme_challenges (order_id);

CREATE TABLE ctrlz.acme_challenge_acks (
  challenge_id uuid NOT NULL REFERENCES ctrlz.acme_challenges (id) ON DELETE CASCADE,
  node_id      uuid NOT NULL REFERENCES ctrlz.nodes (id) ON DELETE CASCADE,
  acked_at     timestamptz NOT NULL DEFAULT pg_catalog.now(),
  seen_at      timestamptz,
  PRIMARY KEY (challenge_id, node_id)
);
CREATE INDEX acme_challenge_acks_node_idx ON ctrlz.acme_challenge_acks (node_id);

-- 2. certificates and revocations ---------------------------------------------------------------

-- acme_ca is the CA that issued a row, ari_start the earlier renewal point the CA gave (5.4). issue_slot numbers the active issued rows of a
-- kind from 1 to 32, so that whatever runs in worker, a reader meets at most 32 of them (2 MiB): a LIMIT on a read would let rows with a
-- false not_after hide the good one. A row of another source or kind has none (the CHECK says both ways).
ALTER TABLE ctrlz.certificates
  ADD COLUMN acme_ca    text CONSTRAINT certificates_acme_ca_check CHECK (acme_ca IN ('letsencrypt', 'letsencrypt_staging', 'zerossl')),
  ADD COLUMN ari_start  timestamptz,
  ADD COLUMN issue_slot smallint;

-- An issued row of the three kinds that exists already (nothing wrote one before this migration, so this is the fail-safe of a database
-- somebody wrote to by hand) gets the slot its order among the newest gives it; past 32 of a kind the older rows are retired.
WITH ranked AS (
  SELECT id, pg_catalog.row_number() OVER (PARTITION BY kind ORDER BY (state = 'active') DESC, created_at DESC, id DESC) AS rn
  FROM ctrlz.certificates
  WHERE source = 'issued' AND kind IN ('wildcard', 'panel', 'admin'))
UPDATE ctrlz.certificates c
SET issue_slot = ((r.rn - 1) % 32) + 1,
    state = CASE WHEN r.rn > 32 AND c.state = 'active' THEN 'retired' ELSE c.state END
FROM ranked r WHERE r.id = c.id;

ALTER TABLE ctrlz.certificates
  ADD CONSTRAINT certificates_issue_slot_check CHECK (
    ((kind IN ('wildcard', 'panel', 'admin') AND source = 'issued') = (issue_slot IS NOT NULL))
    AND (issue_slot IS NULL OR issue_slot BETWEEN 1 AND 32)),
  ADD CONSTRAINT certificates_chain_pem_len CHECK (pg_catalog.octet_length(chain_pem) <= 65536),
  ADD CONSTRAINT certificates_wrapped_key_ct_len CHECK (pg_catalog.octet_length(wrapped_key_ct) <= 8192),
  ADD CONSTRAINT certificates_names_len CHECK (pg_catalog.cardinality(names) <= 8 AND pg_catalog.octet_length(pg_catalog.array_to_string(names, ',')) <= 2048
    AND pg_catalog.array_position(names, NULL::pg_catalog.text) IS NULL AND pg_catalog.array_position(names, ''::pg_catalog.text) IS NULL);
CREATE UNIQUE INDEX certificates_issue_slot_uq ON ctrlz.certificates (kind, issue_slot) WHERE state = 'active';

-- The worker no longer holds a policy over every row. It reads all of them, inserts an active issued row of the three kinds and moves the
-- state and the ARI start of such a row: no uploaded, node_ca or zone_ca row is its to write (11.1). The admin retires any row of the
-- three kinds, so a false issued row can be retired too. It retires and nothing else: an active row becomes retired and no row becomes active
-- again, so a revoked or compromised row cannot be put back in service by whatever holds the admin's login.
DROP POLICY worker_all ON ctrlz.certificates;
CREATE POLICY worker_read ON ctrlz.certificates AS PERMISSIVE FOR SELECT TO ctrlz_worker
  USING (true);
CREATE POLICY worker_issue ON ctrlz.certificates AS PERMISSIVE FOR INSERT TO ctrlz_worker
  WITH CHECK (kind IN ('wildcard', 'panel', 'admin') AND source = 'issued' AND state = 'active');
CREATE POLICY worker_update ON ctrlz.certificates AS PERMISSIVE FOR UPDATE TO ctrlz_worker
  USING (kind IN ('wildcard', 'panel', 'admin') AND source = 'issued')
  WITH CHECK (kind IN ('wildcard', 'panel', 'admin') AND source = 'issued');
DROP POLICY admin_retire ON ctrlz.certificates;
CREATE POLICY admin_retire ON ctrlz.certificates AS PERMISSIVE FOR UPDATE TO ctrlz_admin
  USING (kind IN ('wildcard', 'panel', 'admin') AND state = 'active')
  WITH CHECK (kind IN ('wildcard', 'panel', 'admin') AND state = 'retired');

-- The worker's reach: the two new columns beside the others (never the sealed key), the slot for itself alone, and an UPDATE of two columns
-- where it held the table. The admin reads the two new columns and not the slot. The tenant reads the chain and the names of a zone CA
-- row, which its policy tenant_zone_ca holds to the public chain of the zone CA (the Linux script reads them, 9.9).
GRANT SELECT (acme_ca, ari_start) ON ctrlz.certificates TO ctrlz_admin, ctrlz_worker;
GRANT SELECT (issue_slot) ON ctrlz.certificates TO ctrlz_worker;
REVOKE UPDATE ON ctrlz.certificates FROM ctrlz_worker;
GRANT UPDATE (state, ari_start) ON ctrlz.certificates TO ctrlz_worker;
GRANT SELECT (chain_pem, names) ON ctrlz.certificates TO ctrlz_tenant;

-- The request to revoke a row at its CA, one per certificate (5.5). The admin asks for an active row of the three kinds; the policy says so in
-- the database. The worker alone writes the outcome, and the hub and domain-apply read the key of the row to pick it last.
CREATE TABLE ctrlz.certificate_revocations (
  certificate_id uuid PRIMARY KEY REFERENCES ctrlz.certificates (id) ON DELETE CASCADE,
  reason         text NOT NULL CONSTRAINT certificate_revocations_reason_check CHECK (reason IN ('key_compromise', 'superseded', 'cessation')),
  requested_by   uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  created_at     timestamptz NOT NULL DEFAULT pg_catalog.now(),
  next_try_at    timestamptz,
  done_at        timestamptz,
  error_code     text CONSTRAINT certificate_revocations_error_code_len CHECK (pg_catalog.char_length(error_code) <= 64)
);
CREATE INDEX certificate_revocations_requested_by_idx ON ctrlz.certificate_revocations (requested_by) WHERE requested_by IS NOT NULL;

-- 3. Bundles ------------------------------------------------------------------------------------

-- Nothing wrote bundles before this migration (the table had no reader), so a row that cannot be a version of the new scheme is removed
-- and not guessed at. The kinds are the lower-case names of SC 13.
DELETE FROM ctrlz.bundles WHERE version !~ '^[1-9][0-9]{0,17}$';
ALTER TABLE ctrlz.bundles
  ALTER COLUMN version TYPE bigint USING version::bigint,
  ADD COLUMN manifest_sha256 bytea CONSTRAINT bundles_manifest_sha256_len CHECK (pg_catalog.octet_length(manifest_sha256) = 32),
  ADD COLUMN min_version     bigint CONSTRAINT bundles_min_version_check CHECK (min_version >= 0),
  ADD COLUMN tag             text CONSTRAINT bundles_tag_len CHECK (pg_catalog.char_length(tag) <= 64),
  ADD COLUMN origin          text CONSTRAINT bundles_origin_check CHECK (origin IN ('upload', 'cli', 'mirror', 'built')),
  ADD COLUMN signer          text CONSTRAINT bundles_signer_check CHECK (signer IN ('panel', 'offline')),
  ADD COLUMN size_bytes      bigint CONSTRAINT bundles_size_bytes_check CHECK (size_bytes >= 0),
  ADD COLUMN built_at        timestamptz,
  ADD COLUMN expires_at      timestamptz,
  ADD COLUMN activated_at    timestamptz,
  ADD COLUMN error_code      text CONSTRAINT bundles_error_code_len CHECK (pg_catalog.char_length(error_code) <= 64);
ALTER TABLE ctrlz.bundles
  ADD CONSTRAINT bundles_version_check CHECK (version > 0),
  ADD CONSTRAINT bundles_kind_check CHECK (kind IN ('filters', 'geoip', 'services', 'xray', 'images', 'node', 'unbound', 'dnsroot', 'certs', 'os_debs', 'panel')),
  ADD CONSTRAINT bundles_store_ref_len CHECK (pg_catalog.char_length(store_ref) <= 300),
  ADD CONSTRAINT bundles_kind_version_key UNIQUE (kind, version);
-- One active and one previous version of a kind, in the database and not in the worker's care.
CREATE UNIQUE INDEX bundles_one_active_uq ON ctrlz.bundles (kind) WHERE state = 'active';
CREATE UNIQUE INDEX bundles_one_previous_uq ON ctrlz.bundles (kind) WHERE state = 'previous';

-- The worker writes (and, by 6.2 item 6, deletes the versions the retention does not keep); the admin and the hub read. The admin's INSERT
-- and UPDATE of 0007 go: an operator asks through bundle_requests and bundle_uploads and the worker does.
REVOKE INSERT, UPDATE ON ctrlz.bundles FROM ctrlz_admin;
GRANT DELETE ON ctrlz.bundles TO ctrlz_worker;

-- An operator's request to the worker: activate or roll back a version of a kind, or fetch a class from the mirror (6.1, 6.2 item 5).
-- The CHECK gives a fetch a class and no kind or version, and the other two a kind and a version and no class.
CREATE TABLE ctrlz.bundle_requests (
  id         uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  action     text NOT NULL CONSTRAINT bundle_requests_action_check CHECK (action IN ('activate', 'rollback', 'fetch')),
  class      text CONSTRAINT bundle_requests_class_check CHECK (class IN ('filters', 'services', 'geoip', 'dnsroot', 'xray', 'unbound', 'node', 'panel', 'os', 'certificate')),
  kind       text CONSTRAINT bundle_requests_kind_check CHECK (kind IN ('filters', 'geoip', 'services', 'xray', 'images', 'node', 'unbound', 'dnsroot', 'certs', 'os_debs', 'panel')),
  version    bigint CONSTRAINT bundle_requests_version_check CHECK (version > 0),
  created_by uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  done_at    timestamptz,
  result_code text CONSTRAINT bundle_requests_result_code_len CHECK (pg_catalog.char_length(result_code) <= 64),
  CONSTRAINT bundle_requests_shape CHECK (
    (action = 'fetch' AND class IS NOT NULL AND kind IS NULL AND version IS NULL)
    OR (action IN ('activate', 'rollback') AND class IS NULL AND kind IS NOT NULL AND version IS NOT NULL))
);
CREATE INDEX bundle_requests_open_idx ON ctrlz.bundle_requests (created_at) WHERE done_at IS NULL;
CREATE INDEX bundle_requests_created_by_idx ON ctrlz.bundle_requests (created_by) WHERE created_by IS NOT NULL;

-- Which version of a kind a node may fetch (7.1): FetchBundle gives a node what is named here and nothing else.
CREATE TABLE ctrlz.node_bundle_wants (
  node_id    uuid NOT NULL REFERENCES ctrlz.nodes (id) ON DELETE CASCADE,
  kind       text NOT NULL CONSTRAINT node_bundle_wants_kind_check CHECK (kind IN ('filters', 'geoip', 'services', 'xray', 'images', 'node', 'unbound', 'dnsroot', 'certs', 'os_debs', 'panel')),
  version    bigint NOT NULL CONSTRAINT node_bundle_wants_version_check CHECK (version > 0),
  created_by uuid REFERENCES ctrlz.admin_users (id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (node_id, kind)
);
CREATE INDEX node_bundle_wants_created_by_idx ON ctrlz.node_bundle_wants (created_by) WHERE created_by IS NOT NULL;

-- A file on its way in by the page, in chunks of 1 MiB that resume after a new code (10.2). One open upload per admin; a bundle is at most
-- 256 MiB through the page.
CREATE TABLE ctrlz.bundle_uploads (
  id         uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  admin_id   uuid NOT NULL REFERENCES ctrlz.admin_users (id) ON DELETE CASCADE,
  size_bytes bigint NOT NULL CONSTRAINT bundle_uploads_size_bytes_check CHECK (size_bytes BETWEEN 1 AND 268435456),
  sha256     bytea CONSTRAINT bundle_uploads_sha256_len CHECK (pg_catalog.octet_length(sha256) = 32),
  next_chunk integer NOT NULL DEFAULT 0 CONSTRAINT bundle_uploads_next_chunk_check CHECK (next_chunk >= 0),
  state      text NOT NULL DEFAULT 'open' CONSTRAINT bundle_uploads_state_check CHECK (state IN ('open', 'received', 'taken', 'failed')),
  error_code text CONSTRAINT bundle_uploads_error_code_len CHECK (pg_catalog.char_length(error_code) <= 64),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);
CREATE UNIQUE INDEX bundle_uploads_one_open_uq ON ctrlz.bundle_uploads (admin_id) WHERE state = 'open';
-- The partial index above cannot serve the cascade when an admin is deleted.
CREATE INDEX bundle_uploads_admin_idx ON ctrlz.bundle_uploads (admin_id);

-- 4. update_status ------------------------------------------------------------------------------

-- No code wrote the table before this migration, so a row of another class is removed. age goes: the age is computed from last_ok_at.
DELETE FROM ctrlz.update_status WHERE class NOT IN ('filters', 'services', 'geoip', 'dnsroot', 'xray', 'unbound', 'node', 'panel', 'os', 'certificate');
ALTER TABLE ctrlz.update_status
  DROP COLUMN age,
  ADD COLUMN state             text NOT NULL DEFAULT 'never' CONSTRAINT update_status_state_check CHECK (state IN ('never', 'ok', 'failing', 'stale', 'off')),
  ADD COLUMN enabled           boolean NOT NULL DEFAULT true,
  ADD COLUMN online            boolean NOT NULL DEFAULT false,
  ADD COLUMN active_version    bigint,
  ADD COLUMN available_version text CONSTRAINT update_status_available_version_len CHECK (pg_catalog.char_length(available_version) <= 64),
  ADD COLUMN available_note    text CONSTRAINT update_status_available_note_len CHECK (pg_catalog.char_length(available_note) <= 300),
  ADD COLUMN last_try_at       timestamptz,
  ADD COLUMN last_ok_at        timestamptz,
  ADD COLUMN next_try_at       timestamptz,
  ADD COLUMN failures          integer NOT NULL DEFAULT 0 CONSTRAINT update_status_failures_check CHECK (failures >= 0),
  ADD CONSTRAINT update_status_class_check CHECK (class IN ('filters', 'services', 'geoip', 'dnsroot', 'xray', 'unbound', 'node', 'panel', 'os', 'certificate')),
  ADD CONSTRAINT update_status_version_len CHECK (pg_catalog.char_length(version) <= 64),
  ADD CONSTRAINT update_status_last_error_len CHECK (pg_catalog.char_length(last_error) <= 64);
INSERT INTO ctrlz.update_status (class) VALUES
  ('filters'), ('services'), ('geoip'), ('dnsroot'), ('xray'), ('unbound'), ('node'), ('panel'), ('os'), ('certificate')
  ON CONFLICT (class) DO NOTHING;
-- The worker reads and moves the state, the admin reads it and switches a class on or off, the hub reads it. The compiler has no use for it.
REVOKE SELECT ON ctrlz.update_status FROM ctrlz_compiler;
REVOKE INSERT ON ctrlz.update_status FROM ctrlz_worker;
REVOKE INSERT, UPDATE ON ctrlz.update_status FROM ctrlz_admin;
GRANT UPDATE (enabled) ON ctrlz.update_status TO ctrlz_admin;

-- 5. Grants and policies of the new tables -------------------------------------------------------

-- acme_settings: the admin sets the gate, the CA and the two switches; the worker writes the two times it saw the CAA records.
GRANT SELECT ON ctrlz.acme_settings TO ctrlz_admin, ctrlz_worker;
GRANT UPDATE (enabled, ca, auto_panel, auto_admin) ON ctrlz.acme_settings TO ctrlz_admin;
GRANT UPDATE (caa_panel_seen_at, caa_admin_seen_at) ON ctrlz.acme_settings TO ctrlz_worker;

-- acme_accounts: the worker reads everything and writes what the account's life changes; the admin reads what is not sealed and writes the EAB
-- value, the acceptance of the terms and the request to deactivate.
GRANT SELECT ON ctrlz.acme_accounts TO ctrlz_worker;
GRANT UPDATE (key_ct, kid_url, terms_url, accepted_terms_url, state, deactivate_requested_at, error_code) ON ctrlz.acme_accounts TO ctrlz_worker;
GRANT SELECT (ca, kid_url, eab_kid, terms_url, accepted_terms_url, accepted_by, accepted_at, state, deactivate_requested_at, error_code, updated_at)
  ON ctrlz.acme_accounts TO ctrlz_admin;
GRANT UPDATE (eab_kid, eab_hmac_ct, accepted_terms_url, accepted_by, accepted_at, deactivate_requested_at) ON ctrlz.acme_accounts TO ctrlz_admin;

-- acme_orders: the admin asks and reads, the worker does everything and deletes what finished more than 180 days ago. The hub reads none.
GRANT SELECT, INSERT, DELETE ON ctrlz.acme_orders TO ctrlz_worker;
-- No UPDATE of kind, names, requested_by or created_at: the worker moves the order along and cannot age a row, which is what the 180-day
-- delete policy trusts (the CHECK holds finished_at to the row's own created_at).
GRANT UPDATE (ca, state, error_code, error_detail, missing_nodes, certificate_id, finished_at, next_try_at) ON ctrlz.acme_orders TO ctrlz_worker;
GRANT SELECT ON ctrlz.acme_orders TO ctrlz_admin;
GRANT INSERT (kind, purpose, names, requested_by) ON ctrlz.acme_orders TO ctrlz_admin;
ALTER TABLE ctrlz.acme_orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY worker_all ON ctrlz.acme_orders AS PERMISSIVE FOR ALL TO ctrlz_worker
  USING (true) WITH CHECK (true);
CREATE POLICY worker_finished ON ctrlz.acme_orders AS RESTRICTIVE FOR DELETE TO ctrlz_worker
  USING (state IN ('done', 'failed') AND finished_at < (now() - '180 days'::interval));
CREATE POLICY admin_read ON ctrlz.acme_orders AS PERMISSIVE FOR SELECT TO ctrlz_admin
  USING (true);
CREATE POLICY admin_queue ON ctrlz.acme_orders AS PERMISSIVE FOR INSERT TO ctrlz_admin
  WITH CHECK (true);

-- acme_challenges: the worker writes and deletes, the hub reads and moves needed and ready_at, the admin sees the shape and never the value.
GRANT SELECT, INSERT, DELETE ON ctrlz.acme_challenges TO ctrlz_worker;
GRANT SELECT ON ctrlz.acme_challenges TO ctrlz_hub;
GRANT UPDATE (needed, ready_at) ON ctrlz.acme_challenges TO ctrlz_hub;
GRANT SELECT (id, order_id, fqdn, needed, ready_at) ON ctrlz.acme_challenges TO ctrlz_admin;

-- acme_challenge_acks: the hub writes, the worker and the admin read.
GRANT SELECT, INSERT ON ctrlz.acme_challenge_acks TO ctrlz_hub;
GRANT UPDATE (acked_at, seen_at) ON ctrlz.acme_challenge_acks TO ctrlz_hub;
GRANT SELECT ON ctrlz.acme_challenge_acks TO ctrlz_worker, ctrlz_admin;

-- certificate_revocations: the admin asks for an active row of the three kinds; the worker records the outcome; the hub and domain-apply read
-- the key of the row and nothing else, to put a row in revocation last (5.5).
GRANT SELECT ON ctrlz.certificate_revocations TO ctrlz_admin, ctrlz_worker;
GRANT INSERT (certificate_id, reason, requested_by) ON ctrlz.certificate_revocations TO ctrlz_admin;
GRANT UPDATE (next_try_at, done_at, error_code) ON ctrlz.certificate_revocations TO ctrlz_worker;
GRANT SELECT (certificate_id) ON ctrlz.certificate_revocations TO ctrlz_hub, ctrlz_domain_apply;
ALTER TABLE ctrlz.certificate_revocations ENABLE ROW LEVEL SECURITY;
CREATE POLICY admin_read ON ctrlz.certificate_revocations AS PERMISSIVE FOR SELECT TO ctrlz_admin
  USING (true);
CREATE POLICY admin_request ON ctrlz.certificate_revocations AS PERMISSIVE FOR INSERT TO ctrlz_admin
  WITH CHECK (EXISTS (SELECT 1 FROM ctrlz.certificates c
    WHERE c.id = certificate_id AND c.state = 'active' AND c.kind IN ('wildcard', 'panel', 'admin')));
CREATE POLICY worker_all ON ctrlz.certificate_revocations AS PERMISSIVE FOR ALL TO ctrlz_worker
  USING (true) WITH CHECK (true);
CREATE POLICY hub_read ON ctrlz.certificate_revocations AS PERMISSIVE FOR SELECT TO ctrlz_hub
  USING (true);
CREATE POLICY domain_apply_read ON ctrlz.certificate_revocations AS PERMISSIVE FOR SELECT TO ctrlz_domain_apply
  USING (true);

-- bundle_requests: the admin asks, the worker answers and deletes what is 30 days old.
GRANT SELECT ON ctrlz.bundle_requests TO ctrlz_admin;
GRANT INSERT (action, class, kind, version, created_by) ON ctrlz.bundle_requests TO ctrlz_admin;
GRANT SELECT, DELETE ON ctrlz.bundle_requests TO ctrlz_worker;
GRANT UPDATE (done_at, result_code) ON ctrlz.bundle_requests TO ctrlz_worker;
ALTER TABLE ctrlz.bundle_requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY worker_all ON ctrlz.bundle_requests AS PERMISSIVE FOR ALL TO ctrlz_worker
  USING (true) WITH CHECK (true);
CREATE POLICY worker_old ON ctrlz.bundle_requests AS RESTRICTIVE FOR DELETE TO ctrlz_worker
  USING (created_at < (now() - '30 days'::interval));
CREATE POLICY admin_read ON ctrlz.bundle_requests AS PERMISSIVE FOR SELECT TO ctrlz_admin
  USING (true);
CREATE POLICY admin_request ON ctrlz.bundle_requests AS PERMISSIVE FOR INSERT TO ctrlz_admin
  WITH CHECK (true);

-- node_bundle_wants: the admin names what a node may fetch, the hub serves by it, the worker keeps what is wanted.
GRANT SELECT, INSERT, UPDATE, DELETE ON ctrlz.node_bundle_wants TO ctrlz_admin;
GRANT SELECT ON ctrlz.node_bundle_wants TO ctrlz_hub, ctrlz_worker;

-- bundle_uploads: the admin writes its own upload, the worker takes it and deletes what is a day old.
GRANT SELECT, DELETE ON ctrlz.bundle_uploads TO ctrlz_admin;
-- Fixed at insert: admin_id, size_bytes, sha256 and created_at (the worker's one-day delete policy trusts the last).
GRANT INSERT (admin_id, size_bytes, sha256) ON ctrlz.bundle_uploads TO ctrlz_admin;
GRANT UPDATE (next_chunk, state, error_code) ON ctrlz.bundle_uploads TO ctrlz_admin;
GRANT SELECT, DELETE ON ctrlz.bundle_uploads TO ctrlz_worker;
GRANT UPDATE (state, error_code) ON ctrlz.bundle_uploads TO ctrlz_worker;
ALTER TABLE ctrlz.bundle_uploads ENABLE ROW LEVEL SECURITY;
CREATE POLICY admin_all ON ctrlz.bundle_uploads AS PERMISSIVE FOR ALL TO ctrlz_admin
  USING (true) WITH CHECK (true);
CREATE POLICY worker_all ON ctrlz.bundle_uploads AS PERMISSIVE FOR ALL TO ctrlz_worker
  USING (true) WITH CHECK (true);
CREATE POLICY worker_old ON ctrlz.bundle_uploads AS RESTRICTIVE FOR DELETE TO ctrlz_worker
  USING (created_at < (now() - '1 day'::interval));

-- 6. Alerts -------------------------------------------------------------------------------------

-- ctrlz_fn.worker_alert_close(kind, key): the worker raises alerts with INSERT only (the built AlertOnce), and ends its own here when the
-- condition is gone, as the hub does with hub_alert_close (0106). It sets resolved_at of the open row of one kind and one params.key, for the
-- worker's kinds of 6.6 and no other. cert_row_refused is the hub's and only an admin's ack ends it, so it is not in the list. No role gains
-- S or U on alerts. ctrlz_auth owns it, as it owns the other two, because it holds the one UPDATE (resolved_at) of the table.
SET ROLE ctrlz_auth;
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.worker_alert_close(p_kind text, p_key text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  -- The ordered shape of every multi-row writer (db-r16-19): one open row of a kind and a key is all there is, but the open-key index is
  -- partial, so the statement names its rows by id, locked in id order.
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_key
      AND s.kind = ANY (ARRAY['update_failed', 'update_stale', 'update_available', 'trust_expiring', 'trust_critical',
                              'cert_renew_failed', 'cert_expiring', 'cert_critical', 'cert_revoke_pending', 'cert_apply_late',
                              'caa_missing', 'acme_waiting_node', 'acme_terms_changed', 'host_firewall']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.worker_alert_close(text, text) FROM PUBLIC;
-- USAGE on ctrlz_fn is the worker's since 0017.
GRANT EXECUTE ON FUNCTION ctrlz_fn.worker_alert_close(text, text) TO ctrlz_worker;

-- node_alert_close gains the four node kinds of 6.6 (the hub raises them from the Heartbeat faults, 7.4): the eight of P4b 11 and these.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.node_alert_close(p_kind text, p_node uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  -- The ordered shape of every multi-row writer (db-r16-19): the open row of a kind and a node is one by
  -- alerts_open_key_uq, but that index is partial, so the statement names its rows by id, locked in id order.
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_node::pg_catalog.text
      AND s.kind = ANY (ARRAY['nft_failed', 'xray_down', 'block_key_missing', 'grants_full', 'xray_stuck',
                              'location_down', 'xray_upgrade_blocked', 'proxy_unreachable',
                              'root_refused', 'root_zone_refused', 'root_stale_isolated', 'host_filter']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd
RESET ROLE;
