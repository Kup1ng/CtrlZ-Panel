-- D82 (docs/specs/p3-endpoints.md 4.6 and 7.5, p4-nodes.md 7.9a, shared-contract.md 5.2b, postgres-schema.md): three addresses per
-- node and Plain DNS claims by link.
--
--  1. nodes and node_enrollments: free_bind_ip and free_advertised_ip (both NULL or both set), the forms and the bind and
--     advertised differences of SC 5.2b; nodes.role_held and its trigger nodes_role_hold.
--  2. node_addresses_retired, its insert trigger and the constraint trigger nodes_address_role (SC 5.2b No role change), filled
--     from the audit rows of removals and edits.
--  3. node_upstreams_no_loop also compares the free addresses.
--  4. free_dns_public() answers the global pair's free_advertised_ip.
--  5. hub_alert_close ends node_address_role and node_outdated_free too.
--  6. Free DNS is switched off (SC 5.2b Mixed versions): the owner turns it on again once both nodes run the D82 build.
--  7. tenants.account_code, endpoints.claim_link_*, ip_claims.auto_delete (owner answer 73).
--  8. The gate (D82_ACK_TENANTS), the old claims released, the relink notices, then the new CHECKs of ip_claims.
--  9. The four new functions and the drops of ip_claim_request, _check, _open_challenge, _take, node_taken_claims and the table
--     ip_proof_challenges. The worker keeps no right on ip_claims: its sweep is ip_claim_sweep.
--
-- Where the spec and an owner answer differ the answer wins: the newest proof wins on a locked profile too (72), and the sweep
-- releases the claims that have auto_delete on after seven days with no query (73), not every claim after thirty.
--
-- The data steps run as ctrlz_auth, which the migrator's FORCE row-level security leaves no other way (0061): it sees every
-- claim and Endpoint through its own policies and writes a tenant's notice under that tenant's setting.
--
-- A new file and not an edit of an applied one (README, Rules).

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- 1. nodes and node_enrollments -----------------------------------------------------------------

ALTER TABLE ctrlz.nodes
  ADD COLUMN free_bind_ip       inet,
  ADD COLUMN free_advertised_ip inet,
  ADD COLUMN role_held          boolean NOT NULL DEFAULT true;
ALTER TABLE ctrlz.node_enrollments
  ADD COLUMN free_bind_ip       inet,
  ADD COLUMN free_advertised_ip inet;

-- The same form as the dns and proxy addresses: the five embedded-IPv4 prefixes refused, and no prefix shorter than the
-- address. Only pg_catalog functions are called, as in 0100.
ALTER TABLE ctrlz.nodes ADD CONSTRAINT nodes_free_advertised_ip_form CHECK (free_advertised_ip IS NULL OR (
  pg_catalog.masklen(free_advertised_ip) = (CASE pg_catalog.family(free_advertised_ip) WHEN 4 THEN 32 ELSE 128 END)
  AND NOT (
    free_advertised_ip <<= '::ffff:0:0/96'::pg_catalog.inet OR free_advertised_ip <<= '64:ff9b::/96'::pg_catalog.inet
    OR free_advertised_ip <<= '::/96'::pg_catalog.inet OR free_advertised_ip <<= '2002::/16'::pg_catalog.inet
    OR free_advertised_ip <<= '2001::/32'::pg_catalog.inet)));
ALTER TABLE ctrlz.nodes ADD CONSTRAINT nodes_free_bind_ip_form CHECK (free_bind_ip IS NULL OR (
  pg_catalog.masklen(free_bind_ip) = (CASE pg_catalog.family(free_bind_ip) WHEN 4 THEN 32 ELSE 128 END)
  AND NOT (
    free_bind_ip <<= '::ffff:0:0/96'::pg_catalog.inet OR free_bind_ip <<= '64:ff9b::/96'::pg_catalog.inet
    OR free_bind_ip <<= '::/96'::pg_catalog.inet OR free_bind_ip <<= '2002::/16'::pg_catalog.inet
    OR free_bind_ip <<= '2001::/32'::pg_catalog.inet)));
ALTER TABLE ctrlz.nodes ADD CONSTRAINT nodes_free_pair CHECK ((free_bind_ip IS NULL) = (free_advertised_ip IS NULL));
-- The node tells a free query from an identified one by the socket the packet arrived on, so two roles on one bind address, or
-- two public addresses that a 1:1 NAT maps to one private one, would mix the two paths (SC 5.2b Bind addresses).
ALTER TABLE ctrlz.nodes ADD CONSTRAINT nodes_free_differs CHECK (
  (free_bind_ip IS NULL OR (free_bind_ip IS DISTINCT FROM dns_bind_ip AND free_bind_ip IS DISTINCT FROM proxy_bind_ip))
  AND (free_advertised_ip IS NULL OR (free_advertised_ip IS DISTINCT FROM dns_advertised_ip
                                      AND free_advertised_ip IS DISTINCT FROM proxy_advertised_ip)));

ALTER TABLE ctrlz.node_enrollments ADD CONSTRAINT node_enrollments_free_advertised_ip_form CHECK (free_advertised_ip IS NULL OR (
  pg_catalog.masklen(free_advertised_ip) = (CASE pg_catalog.family(free_advertised_ip) WHEN 4 THEN 32 ELSE 128 END)
  AND NOT (
    free_advertised_ip <<= '::ffff:0:0/96'::pg_catalog.inet OR free_advertised_ip <<= '64:ff9b::/96'::pg_catalog.inet
    OR free_advertised_ip <<= '::/96'::pg_catalog.inet OR free_advertised_ip <<= '2002::/16'::pg_catalog.inet
    OR free_advertised_ip <<= '2001::/32'::pg_catalog.inet)));
ALTER TABLE ctrlz.node_enrollments ADD CONSTRAINT node_enrollments_free_bind_ip_form CHECK (free_bind_ip IS NULL OR (
  pg_catalog.masklen(free_bind_ip) = (CASE pg_catalog.family(free_bind_ip) WHEN 4 THEN 32 ELSE 128 END)
  AND NOT (
    free_bind_ip <<= '::ffff:0:0/96'::pg_catalog.inet OR free_bind_ip <<= '64:ff9b::/96'::pg_catalog.inet
    OR free_bind_ip <<= '::/96'::pg_catalog.inet OR free_bind_ip <<= '2002::/16'::pg_catalog.inet
    OR free_bind_ip <<= '2001::/32'::pg_catalog.inet)));
ALTER TABLE ctrlz.node_enrollments ADD CONSTRAINT node_enrollments_free_pair CHECK ((free_bind_ip IS NULL) = (free_advertised_ip IS NULL));
ALTER TABLE ctrlz.node_enrollments ADD CONSTRAINT node_enrollments_free_differs CHECK (
  (free_bind_ip IS NULL OR (free_bind_ip IS DISTINCT FROM dns_bind_ip AND free_bind_ip IS DISTINCT FROM proxy_bind_ip))
  AND (free_advertised_ip IS NULL OR (free_advertised_ip IS DISTINCT FROM dns_advertised_ip
                                      AND free_advertised_ip IS DISTINCT FROM proxy_advertised_ip)));

-- The record of an enrolment is frozen as 0100 says, and now holds the free pair too.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz.node_enrollments_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
       (OLD.state = 'issued' AND NEW.state IN ('pending_approval', 'rejected', 'expired'))
    OR (OLD.state = 'pending_approval' AND NEW.state IN ('approved', 'rejected', 'expired'))) THEN
    RAISE EXCEPTION 'an enrolment does not move from % to %', OLD.state, NEW.state
      USING ERRCODE = 'check_violation', CONSTRAINT = 'node_enrollments_frozen';
  END IF;
  IF NEW.state = 'approved' AND NEW.node_id IS NULL THEN
    RAISE EXCEPTION 'an approved enrolment names its node'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'node_enrollments_frozen';
  END IF;
  IF OLD.state = 'issued' AND NEW.state = 'pending_approval' THEN
    IF OLD.csr_der IS NOT NULL OR OLD.spki_sha256 IS NOT NULL OR OLD.dns_bind_ip IS NOT NULL OR OLD.dns_advertised_ip IS NOT NULL
       OR OLD.proxy_bind_ip IS NOT NULL OR OLD.proxy_advertised_ip IS NOT NULL OR OLD.free_bind_ip IS NOT NULL
       OR OLD.free_advertised_ip IS NOT NULL OR OLD.hostname IS NOT NULL
       OR OLD.os_release IS NOT NULL OR OLD.node_version IS NOT NULL OR OLD.enrolled_at IS NOT NULL
       OR OLD.enrolled_from IS NOT NULL OR OLD.key_fingerprint IS NOT NULL OR OLD.cert_der IS NOT NULL THEN
      RAISE EXCEPTION 'the record of an enrolment is written once'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'node_enrollments_frozen';
    END IF;
    IF NEW.csr_der IS NULL OR NEW.spki_sha256 IS NULL OR NEW.key_fingerprint IS NULL OR NEW.dns_bind_ip IS NULL
       OR NEW.dns_advertised_ip IS NULL OR NEW.hostname IS NULL OR NEW.os_release IS NULL OR NEW.node_version IS NULL
       OR NEW.enrolled_at IS NULL OR NEW.enrolled_from IS NULL OR NEW.cert_der IS NOT NULL THEN
      RAISE EXCEPTION 'the first Enroll writes the whole record, and no certificate'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'node_enrollments_frozen';
    END IF;
  ELSIF NEW.csr_der IS DISTINCT FROM OLD.csr_der OR NEW.spki_sha256 IS DISTINCT FROM OLD.spki_sha256
     OR NEW.dns_bind_ip IS DISTINCT FROM OLD.dns_bind_ip OR NEW.dns_advertised_ip IS DISTINCT FROM OLD.dns_advertised_ip
     OR NEW.proxy_bind_ip IS DISTINCT FROM OLD.proxy_bind_ip OR NEW.proxy_advertised_ip IS DISTINCT FROM OLD.proxy_advertised_ip
     OR NEW.free_bind_ip IS DISTINCT FROM OLD.free_bind_ip OR NEW.free_advertised_ip IS DISTINCT FROM OLD.free_advertised_ip
     OR NEW.hostname IS DISTINCT FROM OLD.hostname OR NEW.os_release IS DISTINCT FROM OLD.os_release
     OR NEW.node_version IS DISTINCT FROM OLD.node_version OR NEW.enrolled_at IS DISTINCT FROM OLD.enrolled_at
     OR NEW.enrolled_from IS DISTINCT FROM OLD.enrolled_from OR NEW.key_fingerprint IS DISTINCT FROM OLD.key_fingerprint THEN
    RAISE EXCEPTION 'the record of an enrolment never changes'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'node_enrollments_frozen';
  ELSIF OLD.cert_der IS NOT NULL AND NEW.cert_der IS DISTINCT FROM OLD.cert_der THEN
    RAISE EXCEPTION 'the certificate of an enrolment never changes'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'node_enrollments_frozen';
  ELSIF OLD.cert_der IS NULL AND NEW.cert_der IS NOT NULL AND NEW.state <> 'approved' THEN
    RAISE EXCEPTION 'only an approved enrolment holds a certificate'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'node_enrollments_frozen';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd

-- A change of any of the four addresses holds the node (SC 5.2b Hold, round 5), whichever role runs the UPDATE, so no route
-- that edits an address can forget it. The trigger sets a column its writer holds no UPDATE on: privileges are checked on the
-- statement's own SET list.
-- +goose StatementBegin
CREATE FUNCTION ctrlz.nodes_role_hold() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.dns_bind_ip IS DISTINCT FROM OLD.dns_bind_ip OR NEW.dns_advertised_ip IS DISTINCT FROM OLD.dns_advertised_ip
     OR NEW.free_bind_ip IS DISTINCT FROM OLD.free_bind_ip OR NEW.free_advertised_ip IS DISTINCT FROM OLD.free_advertised_ip THEN
    NEW.role_held := true;
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.nodes_role_hold() FROM PUBLIC;
CREATE TRIGGER nodes_role_hold BEFORE UPDATE OF dns_bind_ip, dns_advertised_ip, free_bind_ip, free_advertised_ip ON ctrlz.nodes
  FOR EACH ROW EXECUTE FUNCTION ctrlz.nodes_role_hold();

-- 2. node_addresses_retired ---------------------------------------------------------------------

-- Every advertised address a node gives up, with the role it had (SC 5.2b No role change). No foreign key to the node: the row
-- may be gone. Never pruned: a few rows per node change.
CREATE TABLE ctrlz.node_addresses_retired (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  address     inet NOT NULL CONSTRAINT node_addresses_retired_host CHECK (
    pg_catalog.masklen(address) = (CASE pg_catalog.family(address) WHEN 4 THEN 32 ELSE 128 END)),
  role        text NOT NULL CONSTRAINT node_addresses_retired_role CHECK (role IN ('dns', 'proxy', 'free')),
  node_id     uuid NOT NULL,
  given_up_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);
CREATE INDEX node_addresses_retired_address_idx ON ctrlz.node_addresses_retired (address);

-- The writer of an address is ctrlz_admin, which holds INSERT on the table as it does on node_spki_retired (0100), so a
-- route cannot forget a row: the trigger writes it in the statement's own transaction.
-- +goose StatementBegin
CREATE FUNCTION ctrlz.nodes_address_retire() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    INSERT INTO ctrlz.node_addresses_retired (address, role, node_id)
    SELECT v.addr, v.role, OLD.id
    FROM (VALUES (OLD.dns_advertised_ip, 'dns'), (OLD.proxy_advertised_ip, 'proxy'), (OLD.free_advertised_ip, 'free')) AS v(addr, role)
    WHERE v.addr IS NOT NULL;
  ELSE
    INSERT INTO ctrlz.node_addresses_retired (address, role, node_id)
    SELECT v.addr, v.role, OLD.id
    FROM (VALUES (OLD.dns_advertised_ip, NEW.dns_advertised_ip, 'dns'),
                 (OLD.proxy_advertised_ip, NEW.proxy_advertised_ip, 'proxy'),
                 (OLD.free_advertised_ip, NEW.free_advertised_ip, 'free')) AS v(addr, new_addr, role)
    WHERE v.addr IS NOT NULL AND v.addr IS DISTINCT FROM v.new_addr;
  END IF;
  RETURN NULL;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.nodes_address_retire() FROM PUBLIC;
CREATE TRIGGER nodes_address_retire_on_update AFTER UPDATE OF dns_advertised_ip, proxy_advertised_ip, free_advertised_ip ON ctrlz.nodes
  FOR EACH ROW EXECUTE FUNCTION ctrlz.nodes_address_retire();
CREATE TRIGGER nodes_address_retire_on_delete AFTER DELETE ON ctrlz.nodes
  FOR EACH ROW EXECUTE FUNCTION ctrlz.nodes_address_retire();

-- An advertised address keeps one role for ever, in this install: it is refused in a role other than the one it holds in another
-- row or in node_addresses_retired. Deferred, so that an address can leave one row and be written in another in one
-- transaction; an update that swaps two roles of one row is caught by the retired row its own trigger wrote.
-- +goose StatementBegin
CREATE FUNCTION ctrlz.nodes_address_role() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT v.role, v.addr
           FROM (VALUES ('dns', NEW.dns_advertised_ip), ('proxy', NEW.proxy_advertised_ip), ('free', NEW.free_advertised_ip)) AS v(role, addr)
           WHERE v.addr IS NOT NULL
  LOOP
    IF EXISTS (SELECT 1 FROM ctrlz.nodes n
               WHERE n.id <> NEW.id
                 AND ((r.role <> 'dns' AND n.dns_advertised_ip = r.addr) OR (r.role <> 'proxy' AND n.proxy_advertised_ip = r.addr)
                      OR (r.role <> 'free' AND n.free_advertised_ip = r.addr)))
       OR EXISTS (SELECT 1 FROM ctrlz.node_addresses_retired x WHERE x.address = r.addr AND x.role <> r.role) THEN
      RAISE EXCEPTION 'an advertised address keeps the role it has had'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'nodes_address_role';
    END IF;
  END LOOP;
  RETURN NULL;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.nodes_address_role() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER nodes_address_role AFTER INSERT OR UPDATE OF dns_advertised_ip, proxy_advertised_ip, free_advertised_ip ON ctrlz.nodes
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ctrlz.nodes_address_role();

-- The addresses that earlier removals and edits gave up are in the audit log, which records the old ones (SC 8a.4). A value that is
-- not an address, or a target that is not a node id, is skipped: the table is a guard and not a record to be exact about.
-- +goose StatementBegin
DO $$
DECLARE
  a record;
  v_addr inet;
  v_node uuid;
  v_role text;
BEGIN
  FOR a IN SELECT l.at, l.target, l.params FROM ctrlz.audit_log l
           WHERE l.action IN ('node.remove', 'node.addresses_change') ORDER BY l.at LOOP
    FOREACH v_role IN ARRAY ARRAY['dns', 'proxy'] LOOP
      BEGIN
        v_addr := (a.params ->> ('old_' || v_role || '_ip'))::pg_catalog.inet;
        v_node := pg_catalog.substr(a.target, 6)::pg_catalog.uuid;
        IF v_addr IS NOT NULL AND pg_catalog.masklen(v_addr) = (CASE pg_catalog.family(v_addr) WHEN 4 THEN 32 ELSE 128 END) THEN
          INSERT INTO ctrlz.node_addresses_retired (address, role, node_id, given_up_at) VALUES (v_addr, v_role, v_node, a.at);
        END IF;
      EXCEPTION WHEN invalid_text_representation OR data_exception THEN
        NULL;
      END;
    END LOOP;
  END LOOP;
END
$$;
-- +goose StatementEnd

-- 3. node_upstreams_no_loop also compares the free addresses ----------------------------------------

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz.node_upstreams_no_loop() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_loop boolean;
BEGIN
  PERFORM ctrlz_fn.node_upstreams_lock();
  IF TG_TABLE_NAME = 'node_upstreams' THEN
    SELECT EXISTS (
      SELECT 1 FROM ctrlz.nodes n
      WHERE n.dns_advertised_ip IN (NEW.bootstrap_ip, CASE WHEN NEW.kind = 'udp' THEN ctrlz.upstream_udp_ip(NEW.address) END)
         OR n.dns_bind_ip IN (NEW.bootstrap_ip, CASE WHEN NEW.kind = 'udp' THEN ctrlz.upstream_udp_ip(NEW.address) END)
         OR n.free_advertised_ip IN (NEW.bootstrap_ip, CASE WHEN NEW.kind = 'udp' THEN ctrlz.upstream_udp_ip(NEW.address) END)
         OR n.free_bind_ip IN (NEW.bootstrap_ip, CASE WHEN NEW.kind = 'udp' THEN ctrlz.upstream_udp_ip(NEW.address) END)
    ) INTO v_loop;
  ELSE
    SELECT EXISTS (
      SELECT 1 FROM ctrlz.node_upstreams u
      WHERE u.bootstrap_ip IN (NEW.dns_advertised_ip, NEW.dns_bind_ip, NEW.free_advertised_ip, NEW.free_bind_ip)
         OR (u.kind = 'udp' AND ctrlz.upstream_udp_ip(u.address) IN (NEW.dns_advertised_ip, NEW.dns_bind_ip,
                                                                    NEW.free_advertised_ip, NEW.free_bind_ip))
    ) INTO v_loop;
  END IF;
  IF v_loop THEN
    RAISE EXCEPTION 'an upstream of a node may not be the address of a node'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'node_upstreams_no_loop';
  END IF;
  RETURN NULL;
END
$$;
-- +goose StatementEnd
DROP TRIGGER node_upstreams_no_loop ON ctrlz.nodes;
CREATE CONSTRAINT TRIGGER node_upstreams_no_loop AFTER INSERT OR UPDATE OF dns_advertised_ip, dns_bind_ip, free_advertised_ip, free_bind_ip ON ctrlz.nodes
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ctrlz.node_upstreams_no_loop();

-- 6. Free DNS is off until both nodes run the D82 build (SC 5.2b Mixed versions). The trigger raises the version, so the compiler
-- writes the off entry and the hub sends FreeDnsOff.
UPDATE ctrlz.free_dns_settings SET enabled = false WHERE enabled;

-- 7. Columns of the claim model ------------------------------------------------------------------

-- The account code of P3 4.6 item 7: six characters of [A-Z2-7] from 30 random bits drawn in SQL, so the migration fills every
-- tenant and an insert needs no code. The byte index starts at 9: bytes 0 to 8 of a uuid hold the version and variant bits.
ALTER TABLE ctrlz.tenants ADD COLUMN account_code text NOT NULL DEFAULT (
  pg_catalog.substr('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 1 + (pg_catalog.get_byte(pg_catalog.uuid_send(pg_catalog.gen_random_uuid()), 9) & 31), 1)
  || pg_catalog.substr('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 1 + (pg_catalog.get_byte(pg_catalog.uuid_send(pg_catalog.gen_random_uuid()), 10) & 31), 1)
  || pg_catalog.substr('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 1 + (pg_catalog.get_byte(pg_catalog.uuid_send(pg_catalog.gen_random_uuid()), 11) & 31), 1)
  || pg_catalog.substr('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 1 + (pg_catalog.get_byte(pg_catalog.uuid_send(pg_catalog.gen_random_uuid()), 12) & 31), 1)
  || pg_catalog.substr('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 1 + (pg_catalog.get_byte(pg_catalog.uuid_send(pg_catalog.gen_random_uuid()), 13) & 31), 1)
  || pg_catalog.substr('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 1 + (pg_catalog.get_byte(pg_catalog.uuid_send(pg_catalog.gen_random_uuid()), 14) & 31), 1))
  CONSTRAINT tenants_account_code_form CHECK (account_code ~ '^[A-Z2-7]{6}$');

-- The claim link (P3 7.5 Stored). All three are NULL or all set; the value is sealed under the keyring domain doh_token.
ALTER TABLE ctrlz.endpoints
  ADD COLUMN claim_link_hash bytea CONSTRAINT endpoints_claim_link_hash_key UNIQUE CHECK (pg_catalog.octet_length(claim_link_hash) = 32),
  ADD COLUMN claim_link_ct   bytea,
  ADD COLUMN claim_link_key  smallint,
  -- When the link was made (GET /endpoints/{id}/claim-link shows it), from the application clock.
  ADD COLUMN claim_link_at   timestamptz;
ALTER TABLE ctrlz.endpoints ADD CONSTRAINT endpoints_claim_link_all_or_none CHECK (
  (claim_link_hash IS NULL) = (claim_link_ct IS NULL) AND (claim_link_hash IS NULL) = (claim_link_key IS NULL)
  AND (claim_link_hash IS NULL) = (claim_link_at IS NULL));

-- Owner answer 73: a toggle beside each address, off by default; the sweep releases an address with it on after seven days with
-- no query.
ALTER TABLE ctrlz.ip_claims ADD COLUMN auto_delete boolean NOT NULL DEFAULT false;

-- The kinds the migration writes for a tenant that is not the transaction's own go through the function and the owner role; no
-- new policy is needed.

-- 8. Grants of the claim model ----------------------------------------------------------------------

GRANT SELECT (legacy_dns, admin_hold, claim_link_hash, claim_link_key) ON ctrlz.endpoints TO ctrlz_auth;
GRANT SELECT (admin_hold, account_code) ON ctrlz.tenants TO ctrlz_auth;
GRANT SELECT (free_advertised_ip) ON ctrlz.nodes TO ctrlz_auth;
-- The tenant reads the link back (GET /endpoints/{id}/claim-link) and writes it on make and rotate, and turns auto_delete on and off.
-- One privilege and one column list each: "SELECT, UPDATE (cols)" would grant SELECT on the whole table, doh_token_hash too.
GRANT SELECT (claim_link_hash, claim_link_ct, claim_link_key, claim_link_at), UPDATE (claim_link_hash, claim_link_ct, claim_link_key, claim_link_at) ON ctrlz.endpoints TO ctrlz_tenant;
GRANT SELECT (account_code) ON ctrlz.tenants TO ctrlz_tenant;
-- ctrlz-admin keys status counts the Endpoints whose link was tagged under each auth_mac line (P3 7.5 Key line); the number is no secret.
GRANT SELECT (claim_link_key) ON ctrlz.endpoints TO ctrlz_admin;
GRANT UPDATE (auto_delete) ON ctrlz.ip_claims TO ctrlz_tenant;
-- ip_claim_sweep deletes released rows after thirty days, so they do not pile up (a press writes one new row and releases one).
GRANT DELETE ON ctrlz.ip_claims TO ctrlz_auth;
-- The worker writes ip_claims through ip_claim_sweep only (D82). It keeps the read of two columns, which the pair-change notice asks
-- (does the tenant hold a claim the nodes serve); the admin ends a claim (suspends it, or deletes a range) and never approves one.
REVOKE ALL ON ctrlz.ip_claims FROM ctrlz_worker;
GRANT SELECT (tenant_id, state) ON ctrlz.ip_claims TO ctrlz_worker;
REVOKE UPDATE (approved_by_admin) ON ctrlz.ip_claims FROM ctrlz_admin;
-- nodes: the admin writes the free pair as it writes the others, and the hub writes the hold.
GRANT SELECT, INSERT ON ctrlz.node_addresses_retired TO ctrlz_admin;
GRANT UPDATE (role_held) ON ctrlz.nodes TO ctrlz_hub;
GRANT INSERT (free_bind_ip, free_advertised_ip) ON ctrlz.nodes TO ctrlz_admin;
GRANT UPDATE (free_bind_ip, free_advertised_ip) ON ctrlz.nodes TO ctrlz_admin;
GRANT UPDATE (free_bind_ip, free_advertised_ip) ON ctrlz.node_enrollments TO ctrlz_hub;

-- 9. The data steps, as ctrlz_auth ------------------------------------------------------------------

SET ROLE ctrlz_auth;

-- The gate (P3 4.6 Migration item 8): a tenant that has an Endpoint with legacy_dns on and loses a claim below, or holds an active
-- DDNS claim, would lose Plain DNS with no word outside the app. The migration stops, naming each tenant, unless every one is in
-- ctrlz.d82_ack_tenants (ctrlz-migrate sets it from D82_ACK_TENANTS).
-- +goose StatementBegin
DO $$
DECLARE
  v_ack  pg_catalog.uuid[];
  v_bad  pg_catalog.uuid[];
  v_text pg_catalog.text := pg_catalog.btrim(COALESCE(pg_catalog.current_setting('ctrlz.d82_ack_tenants', true), ''));
BEGIN
  IF v_text <> '' THEN
    SELECT pg_catalog.array_agg(pg_catalog.btrim(x)::pg_catalog.uuid) INTO v_ack FROM pg_catalog.unnest(pg_catalog.string_to_array(v_text, ',')) AS x;
  END IF;
  SELECT pg_catalog.array_agg(DISTINCT c.tenant_id ORDER BY c.tenant_id) INTO v_bad
  FROM ctrlz.ip_claims c
  JOIN ctrlz.endpoints e ON e.tenant_id = c.tenant_id AND e.id = c.endpoint_id
  WHERE e.legacy_dns
    AND ((c.state IN ('pending_proof', 'grace'))
         OR (c.state = 'active' AND (c.proven_at IS NULL OR pg_catalog.masklen(c.cidr) < 32 OR c.source = 'ddns')))
    AND NOT (c.tenant_id = ANY (COALESCE(v_ack, ARRAY[]::pg_catalog.uuid[])));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'D82 would stop Plain DNS of these tenants with no word outside the app: %. Tell them, then name each id in D82_ACK_TENANTS (ctrlz.d82_ack_tenants) and run the migration again',
      pg_catalog.array_to_string(v_bad, ', ');
  END IF;
END
$$;
-- +goose StatementEnd

-- Item 1 and 8 together, in one pass so the notice names what the release took. A claim of this migration's batch marks the
-- tenant's endpoint_set so the nodes drop it at the next compile.
-- +goose StatementBegin
DO $$
DECLARE
  t record;
  v_batch pg_catalog.uuid := pg_catalog.gen_random_uuid();
  v_addrs pg_catalog.text[];
  v_eps   pg_catalog.uuid[];
  v_more  integer;
BEGIN
  FOR t IN
    SELECT DISTINCT e.tenant_id FROM ctrlz.endpoints e WHERE e.legacy_dns ORDER BY e.tenant_id
  LOOP
    PERFORM pg_catalog.set_config('ctrlz.tenant_id', t.tenant_id::pg_catalog.text, true);
    -- The addresses the release takes and the DDNS ones that stay but are no longer fed.
    SELECT pg_catalog.array_agg(pg_catalog.host(c.cidr) ORDER BY c.id) INTO v_addrs
    FROM ctrlz.ip_claims c
    WHERE c.tenant_id = t.tenant_id AND c.state <> 'released' AND c.state <> 'suspended'
      AND (c.state IN ('pending_proof', 'grace')
           OR (c.state = 'active' AND (c.proven_at IS NULL OR pg_catalog.masklen(c.cidr) < 32 OR c.source = 'ddns')))
      AND c.state <> 'pending_proof';
    v_more := GREATEST(COALESCE(pg_catalog.cardinality(v_addrs), 0) - 20, 0);
    v_addrs := v_addrs[1:20];
    UPDATE ctrlz.ip_claims c SET state = 'released'
    WHERE c.tenant_id = t.tenant_id AND c.state IN ('pending_proof', 'grace')
       OR (c.tenant_id = t.tenant_id AND c.state = 'active' AND (c.proven_at IS NULL OR pg_catalog.masklen(c.cidr) < 32));
    IF FOUND THEN
      INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
      VALUES (t.tenant_id, 'endpoint_set', t.tenant_id, v_batch) ON CONFLICT DO NOTHING;
    END IF;
    -- The Endpoints with Plain DNS on that hold no active claim now.
    SELECT pg_catalog.array_agg(e.id ORDER BY e.id) INTO v_eps
    FROM ctrlz.endpoints e
    WHERE e.tenant_id = t.tenant_id AND e.legacy_dns
      AND NOT EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = e.tenant_id AND c.endpoint_id = e.id AND c.state = 'active');
    INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
    VALUES (t.tenant_id, 'ip_claims_relink', 'warning',
            pg_catalog.jsonb_build_object('key', 'd82',
              'endpoint_ids', COALESCE(pg_catalog.to_jsonb(v_eps), '[]'::pg_catalog.jsonb),
              'addresses', COALESCE(pg_catalog.to_jsonb(v_addrs), '[]'::pg_catalog.jsonb), 'more', v_more))
    ON CONFLICT DO NOTHING;
  END LOOP;
  PERFORM pg_catalog.set_config('ctrlz.tenant_id', '', true);
END
$$;
-- +goose StatementEnd

-- Tenants with no Plain DNS Endpoint lose their old claims quietly: nothing served them to a notice.
UPDATE ctrlz.ip_claims c SET state = 'released'
WHERE c.state IN ('pending_proof', 'grace')
   OR (c.state = 'active' AND (c.proven_at IS NULL OR pg_catalog.masklen(c.cidr) < 32));

RESET ROLE;

-- 10. The CHECKs, once no row breaks them -----------------------------------------------------------

ALTER TABLE ctrlz.ip_claims DROP CONSTRAINT ip_claims_state_check;
ALTER TABLE ctrlz.ip_claims ADD CONSTRAINT ip_claims_state_check CHECK (state IN ('active', 'suspended', 'released'));
ALTER TABLE ctrlz.ip_claims DROP CONSTRAINT ip_claims_proof_method_check;
ALTER TABLE ctrlz.ip_claims ADD CONSTRAINT ip_claims_proof_method_check
  CHECK (proof_method IN ('verify_tcp', 'verify_udp_txt', 'secure_dns', 'link', 'admin'));
ALTER TABLE ctrlz.ip_claims DROP CONSTRAINT ip_claims_source_check;
ALTER TABLE ctrlz.ip_claims ADD CONSTRAINT ip_claims_source_check
  CHECK (source IN ('manual', 'browser', 'secure_dns', 'ddns', 'link', 'admin'));
-- A live claim is proven, and it is a /32, or a range that only an admin makes.
ALTER TABLE ctrlz.ip_claims ADD CONSTRAINT ip_claims_active_proven CHECK (
  state <> 'active' OR (proven_at IS NOT NULL AND (pg_catalog.masklen(cidr) = 32 OR (source = 'admin' AND pg_catalog.masklen(cidr) >= 24))));

-- Every press and every range scans the live rows that overlap an address (active and suspended), and released rows only pile up, so the
-- scan reads an index of the live rows alone. The exclusion constraint above is on active and grace and cannot serve the suspended check.
CREATE INDEX ip_claims_live_cidr_idx ON ctrlz.ip_claims USING gist (cidr inet_ops) WHERE state IN ('active', 'suspended');

-- 11. The functions ------------------------------------------------------------------------------------

SET ROLE ctrlz_auth;

DROP FUNCTION ctrlz_fn.ip_claim_check(cidr);
DROP FUNCTION ctrlz_fn.ip_claim_request(uuid, cidr, text);
DROP FUNCTION ctrlz_fn.ip_claim_open_challenge(uuid);
DROP FUNCTION ctrlz_fn.ip_claim_take(uuid, text, uuid);
DROP FUNCTION ctrlz_fn.node_taken_claims(uuid, bigint);

-- The claim link's lookup (P3 7.5 step 5). The tenant and the Endpoint come from the row; the code is the tenant's own and
-- carries nothing personal.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.auth_claim_link_by_hash(p_hash bytea)
RETURNS TABLE (tenant_id uuid, endpoint_id uuid, tenant_status text, account_code text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
  SELECT e.tenant_id, e.id, t.status, t.account_code
  FROM ctrlz.endpoints e
  JOIN ctrlz.tenants t ON t.id = e.tenant_id
  WHERE e.claim_link_hash = p_hash
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.auth_claim_link_by_hash(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.auth_claim_link_by_hash(bytea) TO ctrlz_tenant;

-- A press of a claim link (P3 4.6, in SQL). The caller holds the tenant's setting and the Endpoint row; this takes the tenant's
-- advisory lock (the key ip_claim_request used), the address lock, then every claim that overlaps the address and the Endpoint's
-- own, in id order. The newest proof wins, locked profile or not (owner answer 72). The notices go from the caller after commit:
-- notifications rank before ip_claims in the lock order (lockrank), so a notice written here would take its lock below one held.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.ip_claim_link(p_endpoint_id uuid, p_addr inet, p_batch_id uuid)
RETURNS TABLE (claim_id uuid, outcome text, moved_claim_id uuid, moved_tenant_id uuid, moved_endpoint_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant  uuid := ctrlz.current_tenant_id();
  v_legacy  boolean;
  v_state   text;
  v_ep_hold boolean;
  v_t_hold  boolean;
  v_h       ctrlz.ip_claims%ROWTYPE;
  v_hid     uuid;
  v_moving  boolean := false;
  v_limit   integer;
  v_count   integer;
  v_free    uuid;
  v_new     uuid;
BEGIN
  IF v_tenant IS NULL THEN
    RETURN;
  END IF;
  IF p_batch_id IS NULL THEN
    RETURN QUERY SELECT NULL::uuid, 'invalid_batch'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;
  SELECT e.legacy_dns, e.admin_state, e.admin_hold INTO v_legacy, v_state, v_ep_hold
  FROM ctrlz.endpoints e WHERE e.tenant_id = v_tenant AND e.id = p_endpoint_id;
  IF NOT FOUND THEN
    RETURN QUERY SELECT NULL::uuid, 'not_found'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;
  IF pg_catalog.family(p_addr) <> 4 THEN
    RETURN QUERY SELECT NULL::uuid, 'unsupported'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;
  IF pg_catalog.masklen(p_addr) <> 32 OR p_addr && ANY (ARRAY[
       '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
       '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4']::inet[]) THEN
    RETURN QUERY SELECT NULL::uuid, 'invalid_address'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;
  IF NOT v_legacy THEN
    RETURN QUERY SELECT NULL::uuid, 'legacy_off'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;
  SELECT t.admin_hold INTO v_t_hold FROM ctrlz.tenants t WHERE t.id = v_tenant;
  IF v_state = 'hard_disabled' OR v_ep_hold OR COALESCE(v_t_hold, false) THEN
    RETURN QUERY SELECT NULL::uuid, 'endpoint_disabled'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.ip_claim_request:' || v_tenant::text, 0));
  -- The address lock: a key of its own text, so it never meets the tenant key above. (The two-key form of the spec needs a grant on a
  -- pg_catalog function that only the bootstrap can give, so the one-key form with a distinct text is used.)
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.ip_claim_addr:' || pg_catalog.host(p_addr), 0));
  PERFORM 1 FROM ctrlz.ip_claims c
  WHERE c.state IN ('active', 'suspended') AND (c.cidr && p_addr OR (c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id))
  ORDER BY c.id
  FOR UPDATE;

  IF EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.state = 'suspended' AND c.cidr && p_addr) THEN
    RETURN QUERY SELECT NULL::uuid, 'suspended'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;

  SELECT * INTO v_h FROM ctrlz.ip_claims c WHERE c.state = 'active' AND c.cidr && p_addr ORDER BY pg_catalog.masklen(c.cidr) DESC LIMIT 1;
  v_hid := v_h.id; -- a plain name, so the writes below are keyed by id = v_*, which the lock-order lint reads
  IF FOUND THEN
    IF v_h.tenant_id = v_tenant AND v_h.endpoint_id = p_endpoint_id THEN
      IF pg_catalog.masklen(v_h.cidr) = 32 THEN
        UPDATE ctrlz.ip_claims c SET proven_at = pg_catalog.now() WHERE c.tenant_id = v_h.tenant_id AND c.id = v_hid;
      END IF;
      RETURN QUERY SELECT v_h.id, 'already_active'::text, NULL::uuid, NULL::uuid, NULL::uuid;
      RETURN;
    ELSIF v_h.source = 'admin' THEN
      RETURN QUERY SELECT NULL::uuid, 'unavailable'::text, NULL::uuid, NULL::uuid, NULL::uuid;
      RETURN;
    END IF;
    v_moving := true;
  END IF;

  -- The limit: a press that adds a claim to the tenant releases one of the Endpoint's quiet claims when the tenant is full. A move
  -- inside one tenant adds none.
  IF NOT (v_moving AND v_h.tenant_id = v_tenant) THEN
    SELECT COALESCE(te.max_ip_claims, p.max_ip_claims) INTO v_limit
    FROM ctrlz.tenants t
    JOIN ctrlz.plans p ON p.id = t.plan_id
    LEFT JOIN ctrlz.tenant_entitlements te ON te.tenant_id = t.id
    WHERE t.id = v_tenant;
    SELECT pg_catalog.count(*) INTO v_count FROM ctrlz.ip_claims c WHERE c.tenant_id = v_tenant AND c.state <> 'released';
    IF v_limit IS NULL OR v_count >= v_limit THEN
      SELECT c.id INTO v_free FROM ctrlz.ip_claims c
      WHERE c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id AND c.state = 'active' AND c.source <> 'admin'
        AND (c.last_seen_at IS NULL OR c.last_seen_at < pg_catalog.now() - interval '3 hours')
      ORDER BY GREATEST(COALESCE(c.last_seen_at, '-infinity'::timestamptz), COALESCE(c.proven_at, '-infinity'::timestamptz)), c.id
      LIMIT 1;
      IF v_limit IS NULL OR v_limit <= 0 OR v_free IS NULL THEN
        RETURN QUERY SELECT NULL::uuid, 'quota_exceeded'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
      END IF;
      UPDATE ctrlz.ip_claims c SET state = 'released' WHERE c.tenant_id = v_tenant AND c.id = v_free;
    END IF;
  END IF;

  IF v_moving THEN
    UPDATE ctrlz.ip_claims c SET state = 'released', displaced_at = pg_catalog.now() WHERE c.tenant_id = v_h.tenant_id AND c.id = v_hid;
  END IF;
  INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source)
  VALUES (v_tenant, p_endpoint_id, pg_catalog.network(p_addr), 'active', 'link', pg_catalog.now(), 'link')
  RETURNING ctrlz.ip_claims.id INTO v_new;
  IF v_moving AND v_h.tenant_id <> v_tenant THEN
    -- The tenant moved from must rebuild its set, or its nodes keep serving the claim the next tenant now holds.
    INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
    VALUES (v_h.tenant_id, 'endpoint_set', v_h.tenant_id, p_batch_id) ON CONFLICT DO NOTHING;
  END IF;
  IF v_moving THEN
    RETURN QUERY SELECT v_new, 'active'::text, v_h.id, v_h.tenant_id, v_h.endpoint_id;
  ELSE
    RETURN QUERY SELECT v_new, 'active'::text, NULL::uuid, NULL::uuid, NULL::uuid;
  END IF;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.ip_claim_link(uuid, inet, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.ip_claim_link(uuid, inet, uuid) TO ctrlz_tenant;

-- The sweep (owner answer 73): an active claim that is not a range, whose owner turned auto_delete on, and that nothing has
-- queried, pressed or touched since the cutoff. updated_at is in the greatest so that turning the toggle on starts the seven days
-- and never releases an address that was quiet before. The cutoff is Unix seconds (check 24: no timestamp argument).
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.ip_claim_sweep(p_cutoff_unix bigint, p_max_rows integer, p_batch_id uuid)
RETURNS TABLE (released integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_cutoff timestamptz := pg_catalog.to_timestamp(p_cutoff_unix);
  v_n      integer;
BEGIN
  IF p_batch_id IS NULL OR p_max_rows IS NULL OR p_max_rows < 1 THEN
    RETURN QUERY SELECT 0;
    RETURN;
  END IF;
  -- Both writes take their rows through the one locking shape of the lock-order rule: id = ANY (ARRAY (SELECT id ... ORDER BY id LIMIT n FOR
  -- UPDATE)), so two runs, or a run and a press, meet the rows in the same order.
  WITH rel AS (
    UPDATE ctrlz.ip_claims c SET state = 'released'
    WHERE c.id = ANY (ARRAY(SELECT x.id FROM ctrlz.ip_claims x
          WHERE x.state = 'active' AND x.auto_delete AND x.source <> 'admin'
            AND GREATEST(COALESCE(x.last_seen_at, '-infinity'::timestamptz), COALESCE(x.proven_at, '-infinity'::timestamptz), x.updated_at) < v_cutoff
          ORDER BY x.id LIMIT p_max_rows FOR NO KEY UPDATE))
      AND c.state = 'active'
    RETURNING c.tenant_id
  ), marks AS (
    INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
    SELECT d.tenant_id, 'endpoint_set', d.tenant_id, p_batch_id FROM (SELECT DISTINCT r.tenant_id FROM rel r) d ORDER BY d.tenant_id
    ON CONFLICT DO NOTHING
    RETURNING 1
  )
  SELECT (SELECT pg_catalog.count(*) FROM rel)::integer INTO v_n;
  -- Released rows are only history (the notices carry the addresses), so those a month older than the cutoff go, in the same bounded batch size.
  DELETE FROM ctrlz.ip_claims c
  WHERE c.id = ANY (ARRAY(SELECT d.id FROM ctrlz.ip_claims d
        WHERE d.state = 'released' AND d.updated_at < v_cutoff - interval '30 days'
        ORDER BY d.id LIMIT p_max_rows FOR NO KEY UPDATE));
  RETURN QUERY SELECT v_n;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.ip_claim_sweep(bigint, integer, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.ip_claim_sweep(bigint, integer, uuid) TO ctrlz_worker;

-- An admin range (P3 4.6 Admin range). No tenant setting: the Endpoint names the tenant.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.ip_claim_admin_add(p_endpoint_id uuid, p_cidr cidr, p_batch_id uuid)
RETURNS TABLE (claim_id uuid, outcome text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant   uuid;
  v_limit    integer;
  v_count    integer;
  v_absorbed integer;
  v_new      uuid;
BEGIN
  IF p_batch_id IS NULL THEN
    RETURN QUERY SELECT NULL::uuid, 'invalid_batch'::text;
    RETURN;
  END IF;
  IF pg_catalog.family(p_cidr) <> 4 THEN
    RETURN QUERY SELECT NULL::uuid, 'unsupported'::text;
    RETURN;
  END IF;
  IF pg_catalog.masklen(p_cidr) NOT BETWEEN 24 AND 32 OR p_cidr && ANY (ARRAY[
       '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
       '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4']::cidr[]) THEN
    RETURN QUERY SELECT NULL::uuid, 'invalid_address'::text;
    RETURN;
  END IF;
  SELECT e.tenant_id INTO v_tenant FROM ctrlz.endpoints e WHERE e.id = p_endpoint_id;
  IF NOT FOUND THEN
    RETURN QUERY SELECT NULL::uuid, 'not_found'::text;
    RETURN;
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.ip_claim_request:' || v_tenant::text, 0));
  PERFORM 1 FROM ctrlz.ip_claims c
  WHERE c.state IN ('active', 'suspended') AND (c.cidr && p_cidr OR (c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id))
  ORDER BY c.id
  FOR UPDATE;
  -- The tenant presses its link from the network before support adds the range: support cannot see who sends from it.
  IF NOT EXISTS (SELECT 1 FROM ctrlz.ip_claims c
                 WHERE c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id AND c.state = 'active' AND c.source = 'link'
                   AND c.cidr <<= p_cidr AND c.proven_at > pg_catalog.now() - interval '24 hours') THEN
    RETURN QUERY SELECT NULL::uuid, 'not_proven'::text;
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM ctrlz.ip_claims c
             WHERE c.state IN ('active', 'suspended') AND c.cidr && p_cidr
               AND NOT (c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id AND c.state = 'active'
                        AND pg_catalog.masklen(c.cidr) = 32 AND c.source <> 'admin')) THEN
    RETURN QUERY SELECT NULL::uuid, 'unavailable'::text;
    RETURN;
  END IF;
  SELECT COALESCE(te.max_ip_claims, p.max_ip_claims) INTO v_limit
  FROM ctrlz.tenants t
  JOIN ctrlz.plans p ON p.id = t.plan_id
  LEFT JOIN ctrlz.tenant_entitlements te ON te.tenant_id = t.id
  WHERE t.id = v_tenant;
  SELECT pg_catalog.count(*) INTO v_count FROM ctrlz.ip_claims c WHERE c.tenant_id = v_tenant AND c.state <> 'released';
  SELECT pg_catalog.count(*) INTO v_absorbed FROM ctrlz.ip_claims c
  WHERE c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id AND c.state = 'active' AND c.cidr <<= p_cidr;
  IF v_limit IS NULL OR v_count - v_absorbed + 1 > v_limit THEN
    RETURN QUERY SELECT NULL::uuid, 'quota_exceeded'::text;
    RETURN;
  END IF;
  UPDATE ctrlz.ip_claims c SET state = 'released'
  WHERE c.id = ANY (ARRAY(SELECT x.id FROM ctrlz.ip_claims x
        WHERE x.tenant_id = v_tenant AND x.endpoint_id = p_endpoint_id AND x.state = 'active' AND x.cidr <<= p_cidr
        ORDER BY x.id FOR NO KEY UPDATE));
  INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source)
  VALUES (v_tenant, p_endpoint_id, p_cidr, 'active', 'admin', pg_catalog.now(), 'admin')
  RETURNING ctrlz.ip_claims.id INTO v_new;
  INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
  VALUES (v_tenant, 'endpoint_set', v_tenant, p_batch_id) ON CONFLICT DO NOTHING;
  RETURN QUERY SELECT v_new, 'active'::text;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.ip_claim_admin_add(uuid, cidr, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.ip_claim_admin_add(uuid, cidr, uuid) TO ctrlz_admin;

-- free_dns_public answers the FREE_IP of the global pair (SC 5.2b Published). The return type changes, so it is made again.
DROP FUNCTION ctrlz_fn.free_dns_public();
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.free_dns_public()
RETURNS TABLE (enabled boolean, primary_free_ip inet, fallback_free_ip inet)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
  SELECT f.enabled,
         (SELECT pn.free_advertised_ip FROM ctrlz.nodes pn WHERE pn.id = gp.primary_node_id AND pn.status = 'active'),
         (SELECT fn.free_advertised_ip FROM ctrlz.nodes fn WHERE fn.id = gp.fallback_node_id AND fn.status = 'active')
  FROM ctrlz.free_dns_settings f
  CROSS JOIN ctrlz.public_settings ps
  LEFT JOIN ctrlz.node_pairs gp ON gp.id = ps.global_pair_id
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.free_dns_public() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.free_dns_public() TO ctrlz_tenant;

-- hub_alert_close also ends the two kinds of D82 (the role check and the version re-check).
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.hub_alert_close(p_kind text, p_key text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_key
      AND s.kind = ANY (ARRAY['node_stream_lost', 'node_clock_skew', 'node_revocation_pending', 'node_cannot_resolve',
                              'failover_withdrawal', 'failover_withdrawal_resolve', 'failover_event_not_committed',
                              'zone_invalid', 'wildcard_unusable', 'nts_leaf_written',
                              'node_address_role', 'node_outdated_free']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd

RESET ROLE;

-- 12. The table of proofs goes with its functions. Its grants and policies go with it. ---------------

DROP TABLE ctrlz.ip_proof_challenges;
