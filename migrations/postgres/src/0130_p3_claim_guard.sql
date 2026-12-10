-- P3 claim guard (PERF-r1-10, p4-nodes 7.6 Order, p3-endpoints 4.6 Node and panel addresses): a claim never holds a node's DNS_IP or FREE_IP.
--
--  1. ctrlz_fn.ip_claim_link answers `node_address` for a press from a node's advertised dns or free address, and
--     ctrlz_fn.ip_claim_admin_add for a range that contains one, whichever tenant asks. Both read the nodes of every tenant, which ctrlz_auth
--     may read already (0100, 0107).
--  2. ctrlz_fn.node_address_lock(inet) and the trigger ctrlz.nodes_address_claimed refuse a node row that takes an advertised dns or free
--     address inside a claim that is not released. The function is the one place where the admin role takes the two advisory keys (only
--     ctrlz_auth may call pg_advisory_xact_lock), the guard key that a range add also takes and the address key of the press (0107), so a
--     press, a range and an address edit never all pass in one interleaving; it also answers whether a claim holds the address, as ctrlz_auth,
--     so the trigger refuses whatever role writes the node.
--
-- What is not here. A claim that already holds a node address before this migration stays (the migrator sees no tenant row under FORCE row
-- level security, and a release is the tenant's or the sweep's); the press and the range add refuse a new one, and the node's side already
-- never identifies it (p4-nodes 7.6). The panel's own address has no stored source in the Panel (the hub host is a name, the node resolves it),
-- so nothing here covers it.
--
-- A new file and not an edit of 0107: 0107 is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;

-- Takes the two advisory keys and then says whether a claim that is not released holds the address. The read is here and not in the trigger
-- because the trigger runs as the role that writes the node: under row level security that role sees only the claims its policy shows, and a
-- role that sees none would let every edit through. This function is owned by ctrlz_auth, whose auth_claims policy sees every tenant, so the
-- answer is the same whoever writes the row. The read is its own statement after the locks (plpgsql): a read in the statement that takes the
-- locks would use the snapshot of before the wait, and would not see the claim that a press committed while this call waited.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.node_address_lock(p_addr inet) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_held boolean;
BEGIN
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.claim_node_guard', 0));
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.ip_claim_addr:' || pg_catalog.host(p_addr), 0));
  SELECT EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.state <> 'released' AND c.cidr >>= p_addr) INTO v_held;
  RETURN v_held;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.node_address_lock(inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.node_address_lock(inet) TO ctrlz_admin;

-- 1. The press and the range add ------------------------------------------------------------

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.ip_claim_link(p_endpoint_id uuid, p_addr inet, p_batch_id uuid)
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
  -- A node's own address is never a claim (P3 4.6 Node and panel addresses): the node's queries to its DNS_IP and FREE_IP would be
  -- identified as the tenant's and dropped by the hop guard. Read after the address lock, which the trigger nodes_address_claimed takes
  -- for the same address before it lets a node take it, so a press and an address edit never both pass. The outcome names no tenant.
  IF EXISTS (SELECT 1 FROM ctrlz.nodes n WHERE n.dns_advertised_ip = p_addr OR n.free_advertised_ip = p_addr) THEN
    RETURN QUERY SELECT NULL::uuid, 'node_address'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;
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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.ip_claim_admin_add(p_endpoint_id uuid, p_cidr cidr, p_batch_id uuid)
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
  -- The guard of node address edits (ctrlz_fn.node_address_lock) is the second lock, after the tenant's, so an edit that waits on it
  -- sees the range this call commits, and this call sees the node address the edit commits.
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('ctrlz.claim_node_guard', 0));
  PERFORM 1 FROM ctrlz.ip_claims c
  WHERE c.state IN ('active', 'suspended') AND (c.cidr && p_cidr OR (c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id))
  ORDER BY c.id
  FOR UPDATE;
  -- A range never holds a node's address (P3 4.6 Node and panel addresses), whoever asks and whatever was pressed.
  IF EXISTS (SELECT 1 FROM ctrlz.nodes n WHERE n.dns_advertised_ip <<= p_cidr OR n.free_advertised_ip <<= p_cidr) THEN
    RETURN QUERY SELECT NULL::uuid, 'node_address'::text;
    RETURN;
  END IF;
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

RESET ROLE;

-- 2. The node side ------------------------------------------------------------

-- The trigger (invoker: the admin role). It reads no claim itself, node_address_lock does as ctrlz_auth, so the guard holds for any role that
-- writes a node. A BEFORE trigger, so the locks are held before
-- the row is written and until the commit. Only a changed address is judged: a node whose address was already inside a claim can still be
-- edited elsewhere, and a claim that holds a node address is a state the press and the range add no longer make. A family mismatch is not
-- an overlap, so an IPv6 address never meets a claim (ip_claims.cidr is IPv4, ip_claims_ipv4).
-- +goose StatementBegin
CREATE FUNCTION ctrlz.nodes_address_claimed() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_old_dns  inet;
  v_old_free inet;
  v_addr     inet;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    v_old_dns := OLD.dns_advertised_ip;
    v_old_free := OLD.free_advertised_ip;
  END IF;
  FOR v_addr IN
    SELECT t.a FROM (VALUES (NEW.dns_advertised_ip, v_old_dns), (NEW.free_advertised_ip, v_old_free)) AS t(a, o)
    WHERE t.a IS NOT NULL AND t.a IS DISTINCT FROM t.o
    ORDER BY t.a
  LOOP
    IF ctrlz_fn.node_address_lock(v_addr) THEN
      RAISE EXCEPTION 'a node address is never inside a claim'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'nodes_address_claimed';
    END IF;
  END LOOP;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.nodes_address_claimed() FROM PUBLIC;
CREATE TRIGGER nodes_address_claimed BEFORE INSERT OR UPDATE OF dns_advertised_ip, free_advertised_ip ON ctrlz.nodes
  FOR EACH ROW EXECUTE FUNCTION ctrlz.nodes_address_claimed();
