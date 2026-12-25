-- ctrlz:expand
-- P8, review of int-46 (J46-data2-1): the 7 day way back of a deleted account (0211) and the claim sweep of auto_delete (0107).
-- An account that is being deleted compiles to nothing, so its addresses are not queried. The sweep released those claims after seven
-- quiet days and the undo did not bring them back, although the account is to come back as it was (p7-admin-ops 5.11).
--
--  1. ip_claim_sweep leaves the claims of an account that is being deleted.
--  2. admin_undo_delete touches the active auto_delete claims, so their seven days start again at the undo.
-- Both bodies are those of 0107 and 0211 with that one change; the previous release calls both with the same arguments.

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- What the undo reads and writes beyond its grants: which claims the sweep would look at, and their date.
GRANT SELECT (auto_delete), UPDATE (updated_at) ON ctrlz.ip_claims TO ctrlz_scoped;

SET ROLE ctrlz_auth;
-- CREATE on the schema is the schema owner's grant for the length of this file only, as in 0140.
GRANT CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;

-- The sweep of 0107, which now passes by an account that is being deleted.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.ip_claim_sweep(p_cutoff_unix bigint, p_max_rows integer, p_batch_id uuid)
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
            AND NOT EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = x.tenant_id AND t.status = 'deleting')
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

RESET ROLE;

SET ROLE ctrlz_scoped;

-- The undo of 0211, which now starts the seven days of auto_delete again.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.admin_undo_delete() RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_erase  uuid;
  v_by     text;
  v_user   uuid;
  v_notice uuid;
  v_sms    boolean := false;
  v_was_suspended boolean;
  v_was_held      boolean;
  v_held          uuid[];
BEGIN
  IF v_tenant IS NULL THEN
    RETURN 'not_found';
  END IF;
  SELECT a.id, a.requested_by, a.was_suspended, a.was_held, a.held_endpoint_ids INTO v_erase, v_by, v_was_suspended, v_was_held, v_held
    FROM ctrlz.account_erasures a
   WHERE a.tenant_id = v_tenant AND a.undone_at IS NULL AND a.done_at IS NULL AND a.nodes_cleared_at IS NULL AND a.purged_at IS NULL
   ORDER BY a.requested_at DESC LIMIT 1;
  IF v_erase IS NULL THEN
    RETURN CASE WHEN EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = v_tenant) THEN 'not_undoable' ELSE 'not_found' END;
  END IF;
  BEGIN
    -- A hold is only ever set here: one that somebody put on the account while it was ending stays.
    UPDATE ctrlz.tenants t SET status = CASE WHEN v_was_suspended THEN 'suspended' ELSE 'active' END,
           admin_hold = t.admin_hold OR v_was_held, deleted_at = NULL, purge_seq = NULL
     WHERE t.id = v_tenant AND t.status = 'deleting' AND t.deleted_at > pg_catalog.now() - ctrlz.account_grace();
    IF NOT FOUND THEN
      RETURN 'not_undoable';
    END IF;
    INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
    VALUES (v_tenant, 'account_undeleted', 'critical', '{}'::jsonb)
    RETURNING id INTO v_notice;
    INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
    VALUES (v_tenant, NULL, 'account.undelete', NULL, '{}'::jsonb);
    -- The account's number, as admin_begin_delete picks it: only a proved phone is told.
    SELECT u.id INTO v_user FROM ctrlz.users u
     WHERE u.tenant_id = v_tenant AND u.phone_verified_at IS NOT NULL ORDER BY u.id LIMIT 1;
    IF v_user IS NOT NULL THEN
      v_sms := ctrlz_fn.tenant_notice_sms(v_user, v_notice, 5);
    END IF;
    IF v_by = 'user' THEN
      INSERT INTO ctrlz.alerts (severity, kind, params)
      VALUES ('critical', 'user_account_undeleted', pg_catalog.jsonb_build_object('tenant_id', v_tenant, 'sms', v_sms));
    END IF;
    -- The Endpoints the deletion released from their hold; one that is gone since is no row here.
    UPDATE ctrlz.endpoints e SET admin_hold = true
     WHERE e.tenant_id = v_tenant AND e.id = ANY (ARRAY(SELECT x.id FROM ctrlz.endpoints x
         WHERE x.tenant_id = v_tenant AND x.id = ANY (v_held) ORDER BY x.id FOR NO KEY UPDATE));
    -- The seven days of auto_delete start again: while it was ending the account compiled to nothing, so nobody could use its addresses,
    -- and the next sweep would release those that were quiet only for that.
    UPDATE ctrlz.ip_claims c SET updated_at = pg_catalog.now()
     WHERE c.tenant_id = v_tenant AND c.state = 'active' AND c.id = ANY (ARRAY(SELECT x.id FROM ctrlz.ip_claims x
         WHERE x.tenant_id = v_tenant AND x.state = 'active' AND x.auto_delete ORDER BY x.id FOR NO KEY UPDATE));
    -- now() is the start of this transaction, so it can commit after T, when the worker has begun. The two meet on this row, and the
    -- conditions are read again here: a stamp that came in between takes the whole undo back.
    UPDATE ctrlz.account_erasures a SET undone_at = pg_catalog.now()
     WHERE a.id = v_erase AND a.undone_at IS NULL AND a.nodes_cleared_at IS NULL AND a.purged_at IS NULL;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'erasure_begun' USING ERRCODE = 'CZ0U1';
    END IF;
    INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
    VALUES (v_tenant, 'endpoint_set', v_tenant, pg_catalog.uuidv7())
    ON CONFLICT DO NOTHING;
  EXCEPTION WHEN SQLSTATE 'CZ0U1' THEN
    RETURN 'not_undoable';
  END;
  RETURN 'ok';
END
$$;
-- +goose StatementEnd

RESET ROLE;

SET ROLE ctrlz_auth;
-- The grant of this file, taken back.
-- ctrlz:compatible ctrlz_fn
REVOKE CREATE ON SCHEMA ctrlz_fn FROM ctrlz_scoped;
RESET ROLE;
