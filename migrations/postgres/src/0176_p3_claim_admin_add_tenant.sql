-- ctrlz:expand
-- CLAIMOWN (T-336, D160): ctrlz_fn.ip_claim_admin_add becomes a tenant function.
--
-- Why. 0130 read the limit as COALESCE(te.max_ip_claims, p.max_ip_claims) over a LEFT JOIN of ctrlz.tenant_entitlements, but the function ran
-- with no tenant set, and the only SELECT policy of ctrlz_auth on that table is auth_limits (tenant_id = ctrlz.current_tenant_id(), 0010). The
-- account's own row was never visible, so the plan's value always decided and a user's own limit (T-336) did not count for a range an admin adds.
-- GitHub run 50533216272 of int-29 found it. No Go route calls the function yet (the admin range route is P7), so no user felt it.
--
-- What. The body of 0130 is repeated whole, because CREATE OR REPLACE replaces it, with three changes and nothing else: the tenant is read
-- from the setting, a call with none returns no row before anything is written, and the Endpoint is looked up with that tenant in the
-- predicate, so another account's Endpoint is not_found. The owner (ctrlz_auth), the signature, the result and EXECUTE (ctrlz_admin) are those
-- of 0130, so there is no REVOKE or GRANT here. The P7 route POST /tenants/{id}/endpoints/{eid}/ip-claims calls it inside store.WithTenant of
-- the account {id}, as the admin's other acts on one account do.
--
-- A new file and not an edit of 0130: 0130 is published.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.ip_claim_admin_add(p_endpoint_id uuid, p_cidr cidr, p_batch_id uuid)
RETURNS TABLE (claim_id uuid, outcome text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant   uuid := ctrlz.current_tenant_id();
  v_limit    integer;
  v_count    integer;
  v_absorbed integer;
  v_new      uuid;
BEGIN
  -- No tenant, no act: the function writes for the account whose transaction is open and for no other (CLAIMOWN).
  IF v_tenant IS NULL THEN
    RETURN;
  END IF;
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
  -- The Endpoint must be the account's own: another account's Endpoint is not_found, as it is for the press (ip_claim_link).
  PERFORM 1 FROM ctrlz.endpoints e WHERE e.tenant_id = v_tenant AND e.id = p_endpoint_id;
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
