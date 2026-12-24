-- ctrlz:expand
-- P3 4.6 (the P3 gate, T-402): a range support adds is no longer refused by the claims of an account that is being deleted.
--
-- Why. 0203 lets a press pass the range of a `deleting` account, but a press moves one address. ip_claim_admin_add still answered
-- `unavailable` for a range that overlaps ANY claim of such an account, and neither begin-delete releases an active claim, so the other
-- addresses of the ended account kept the new owner's range out until the purge, at least a day later. A hostile account could link
-- addresses of a neighbour's /24, start its deletion and block that range for the whole grace time.
--
-- What. The body of 0176 is repeated whole with these changes. The active claims of other accounts whose status is `deleting` no longer
-- make the range `unavailable`: they are released in this transaction, in id order, and each account moved from gets its endpoint_set
-- mark. A suspended claim refuses as before, whoever holds it. The result gains the column `released` (what was released, for the
-- notices the caller writes after the commit: notifications rank before ip_claims in the lock order). CREATE OR REPLACE cannot change a
-- result type, so the function is dropped and made again with the same owner and grant; a release that reads only claim_id and outcome
-- works with it unchanged.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;

-- The previous release reads claim_id and outcome by name from this function, which the new one still answers.
-- ctrlz:compatible ctrlz_fn.ip_claim_admin_add
DROP FUNCTION ctrlz_fn.ip_claim_admin_add(uuid, cidr, uuid);

-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.ip_claim_admin_add(p_endpoint_id uuid, p_cidr cidr, p_batch_id uuid)
RETURNS TABLE (claim_id uuid, outcome text, released jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant   uuid := ctrlz.current_tenant_id();
  v_limit    integer;
  v_count    integer;
  v_absorbed integer;
  v_new      uuid;
  v_gone     uuid[];
  v_released jsonb;
BEGIN
  -- No tenant, no act: the function writes for the account whose transaction is open and for no other (CLAIMOWN).
  IF v_tenant IS NULL THEN
    RETURN;
  END IF;
  IF p_batch_id IS NULL THEN
    RETURN QUERY SELECT NULL::uuid, 'invalid_batch'::text, NULL::jsonb;
    RETURN;
  END IF;
  IF pg_catalog.family(p_cidr) <> 4 THEN
    RETURN QUERY SELECT NULL::uuid, 'unsupported'::text, NULL::jsonb;
    RETURN;
  END IF;
  IF pg_catalog.masklen(p_cidr) NOT BETWEEN 24 AND 32 OR p_cidr && ANY (ARRAY[
       '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
       '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4']::cidr[]) THEN
    RETURN QUERY SELECT NULL::uuid, 'invalid_address'::text, NULL::jsonb;
    RETURN;
  END IF;
  -- The Endpoint must be the account's own: another account's Endpoint is not_found, as it is for the press (ip_claim_link).
  PERFORM 1 FROM ctrlz.endpoints e WHERE e.tenant_id = v_tenant AND e.id = p_endpoint_id;
  IF NOT FOUND THEN
    RETURN QUERY SELECT NULL::uuid, 'not_found'::text, NULL::jsonb;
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
    RETURN QUERY SELECT NULL::uuid, 'node_address'::text, NULL::jsonb;
    RETURN;
  END IF;
  -- The tenant presses its link from the network before support adds the range: support cannot see who sends from it.
  IF NOT EXISTS (SELECT 1 FROM ctrlz.ip_claims c
                 WHERE c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id AND c.state = 'active' AND c.source = 'link'
                   AND c.cidr <<= p_cidr AND c.proven_at > pg_catalog.now() - interval '24 hours') THEN
    RETURN QUERY SELECT NULL::uuid, 'not_proven'::text, NULL::jsonb;
    RETURN;
  END IF;
  -- The claims of accounts that are being deleted, read once: what does not refuse the range below is exactly what is released.
  v_gone := ARRAY(SELECT c.id FROM ctrlz.ip_claims c JOIN ctrlz.tenants t ON t.id = c.tenant_id
                  WHERE c.state = 'active' AND c.cidr && p_cidr AND c.tenant_id <> v_tenant AND t.status = 'deleting');
  IF EXISTS (SELECT 1 FROM ctrlz.ip_claims c
             WHERE c.state IN ('active', 'suspended') AND c.cidr && p_cidr AND NOT (c.id = ANY (v_gone))
               AND NOT (c.tenant_id = v_tenant AND c.endpoint_id = p_endpoint_id AND c.state = 'active'
                        AND pg_catalog.masklen(c.cidr) = 32 AND c.source <> 'admin')) THEN
    RETURN QUERY SELECT NULL::uuid, 'unavailable'::text, NULL::jsonb;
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
    RETURN QUERY SELECT NULL::uuid, 'quota_exceeded'::text, NULL::jsonb;
    RETURN;
  END IF;
  UPDATE ctrlz.ip_claims c SET state = 'released'
  WHERE c.id = ANY (ARRAY(SELECT x.id FROM ctrlz.ip_claims x
        WHERE x.tenant_id = v_tenant AND x.endpoint_id = p_endpoint_id AND x.state = 'active' AND x.cidr <<= p_cidr
        ORDER BY x.id FOR NO KEY UPDATE));
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('tenant_id', c.tenant_id, 'claim_id', c.id,
           'endpoint_id', c.endpoint_id, 'cidr', c.cidr) ORDER BY c.id), '[]'::jsonb) INTO v_released
  FROM ctrlz.ip_claims c WHERE c.id = ANY (v_gone);
  UPDATE ctrlz.ip_claims c SET state = 'released', displaced_at = pg_catalog.now()
  WHERE c.id = ANY (ARRAY(SELECT x.id FROM ctrlz.ip_claims x WHERE x.id = ANY (v_gone) ORDER BY x.id FOR NO KEY UPDATE));
  INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source)
  VALUES (v_tenant, p_endpoint_id, p_cidr, 'active', 'admin', pg_catalog.now(), 'admin')
  RETURNING ctrlz.ip_claims.id INTO v_new;
  -- Each account moved from must rebuild its set, or its nodes keep serving what the new range covers. The marks come after
  -- the last row of ip_claims, whose foreign key locks the Endpoint: endpoints rank before policy_outbox in the lock order.
  INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
  SELECT DISTINCT c.tenant_id, 'endpoint_set', c.tenant_id, p_batch_id FROM ctrlz.ip_claims c WHERE c.id = ANY (v_gone)
  ORDER BY c.tenant_id ON CONFLICT DO NOTHING;
  INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
  VALUES (v_tenant, 'endpoint_set', v_tenant, p_batch_id) ON CONFLICT DO NOTHING;
  RETURN QUERY SELECT v_new, 'active'::text, v_released;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.ip_claim_admin_add(uuid, cidr, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.ip_claim_admin_add(uuid, cidr, uuid) TO ctrlz_admin;

RESET ROLE;
