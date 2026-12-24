-- ctrlz:expand
-- P3 4.6 (the P3 gate, T-402): a press is no longer refused by a range of an account that is being deleted.
--
-- Why. admin_begin_delete releases only suspended claims and tenant_begin_delete none, so a range support had made stayed active until
-- the purge, at least a day later. ip_claim_link answered `unavailable` to another account that pressed from the same network. The range
-- of an account that has ended and can no longer press must not keep a neighbour out. It is released by the press that meets it, as a
-- pressed /32 already is, and not by the delete: an undone deletion then finds its range unless somebody has proven the address since.
--
-- What. The body of 0130 is repeated whole, because CREATE OR REPLACE replaces it, with one change: an admin claim answers `unavailable`
-- only while its account is not `deleting`. The owner (ctrlz_auth), which already reads tenants.status, the signature, the result and the
-- EXECUTE grant are those of 0130, so there is no REVOKE or GRANT here. A new file and not an edit of 0130: 0130 is published.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;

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
    ELSIF v_h.source = 'admin' AND NOT EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = v_h.tenant_id AND t.status = 'deleting') THEN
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

RESET ROLE;
