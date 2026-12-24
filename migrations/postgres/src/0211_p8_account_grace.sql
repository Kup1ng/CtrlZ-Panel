-- ctrlz:expand
-- P8, lane ACCOUNT (docs/specs/p7-admin-ops.md 5.11, owner decision D167 item 5): seven days, and no longer one, between the deletion of
-- an account and its erasure, for every deletion, and an administrator may take back any of them for the whole of that time.
--
--  1. ctrlz.account_grace() is the one place the length is written. It is 168 hours and not '7 days': a day added to a timestamptz follows
--     the time zone of the session and is 23 or 25 hours at a clock change, so the same row would be due at two moments.
--  2. tenants_status_moves, admin_undo_delete and worker_purge_tenant call it. With T = deleted_at + account_grace(), on the database
--     clock: an undo while now() < T, a purge only when now() > T, neither at exactly T. No date is rewritten, so an account that is
--     waiting at the upgrade gets the rest of 168 hours from its own deleted_at.
--  3. worker_purge_tenant_traces is written out again with the same one change: see the block at the end.
--  4. Two triggers hold the line against the worker of the previous release, which still asks in its own SQL whether 24 hours have
--     passed. After an upgrade that is rolled back it would stamp nodes_cleared_at (which ends the undo) and open the purge of the
--     analytics a day after the deletion, inside the grace. The functions cannot see either write; the tables can.
--  5. An administrator's deletion may begin on a suspended account, and it ends the holds. admin_begin_delete writes down what it ended
--     and admin_undo_delete puts it back: taking a deletion back is not a way to lift a sanction (review ACCOUNT-S4-1). A deletion
--     of the previous release, still waiting or already finished, is given the same facts from the audit log (reviews ACCOUNT-S5-1 and
--     ACCJ-S2-2).

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- +goose StatementBegin
CREATE FUNCTION ctrlz.account_grace() RETURNS interval
LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp
AS $$ SELECT interval '168 hours' $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.account_grace() FROM PUBLIC;
-- admin: the support page's dates and a status write that meets the trigger; auth: the purges; scoped: the undo and the trigger it moves
-- through; tenant: the date in the delete dialog; worker: which accounts are due.
GRANT EXECUTE ON FUNCTION ctrlz.account_grace() TO ctrlz_admin, ctrlz_auth, ctrlz_scoped, ctrlz_tenant, ctrlz_worker;

-- What an administrator's deletion found and ended. admin_undo_delete reads these; the user's own deletion starts from an active account
-- with no hold, so the defaults are its truth. A suspended IP claim is released by the deletion and stays released (the address may
-- belong to somebody else by the time of the undo), so only the fact is kept, for the dialog that warns of it.
ALTER TABLE ctrlz.account_erasures
  ADD COLUMN was_suspended       boolean NOT NULL DEFAULT false,
  ADD COLUMN was_held            boolean NOT NULL DEFAULT false,
  ADD COLUMN held_endpoint_ids   uuid[] NOT NULL DEFAULT '{}',
  ADD COLUMN had_suspended_claim boolean NOT NULL DEFAULT false;

-- An administrator's deletion of the previous release ended the same things and wrote none of them on its row, where the defaults would
-- read as "nothing to put back", and it can now be taken back for the rest of 168 hours. The chained audit log of that release still knows
-- them, each act having written its row in its own transaction. The rows are read in the order of the chain (id, since `at` is the clock of
-- the application), before the deletion's own row and after the one of an earlier deletion, which had ended whatever came before it. A
-- suspension that no act of an administrator wrote (a closing-only restore) is not found.
-- A finished erasure needs them too: `restore tenant --undo-erasure` re-makes a purged account and has no other record of its sanctions.
-- Only the newest row of an account is filled, because the newest `tenant.delete` row of the log is that deletion's.
-- ctrlz:compatible account_erasures
-- +goose StatementBegin
DO $do$
BEGIN
  WITH deletions AS (
    SELECT e.id, e.tenant_id::pg_catalog.text AS tenant, 'tenant:' || e.tenant_id::pg_catalog.text AS target,
           (SELECT pg_catalog.max(d.id) FROM ctrlz.audit_log d
             WHERE d.action = 'tenant.delete' AND d.target = 'tenant:' || e.tenant_id::pg_catalog.text) AS deleted
      FROM ctrlz.account_erasures e
     WHERE e.requested_by = 'admin' AND e.undone_at IS NULL
       AND NOT EXISTS (SELECT 1 FROM ctrlz.account_erasures n WHERE n.tenant_id = e.tenant_id AND n.requested_at > e.requested_at)
  ), spans AS (
    SELECT w.id, w.tenant, w.target, w.deleted,
           COALESCE((SELECT pg_catalog.max(p.id) FROM ctrlz.audit_log p
                      WHERE p.action = 'tenant.delete' AND p.target = w.target AND p.id < w.deleted), 0) AS since
      FROM deletions w
  )
  UPDATE ctrlz.account_erasures e SET
    was_suspended = COALESCE(st.action = 'tenant.suspend', false),
    was_held = COALESCE(st.action = 'tenant.suspend' AND (st.params ->> 'stop_dns')::boolean, false),
    held_endpoint_ids = ARRAY(
      SELECT h.endpoint FROM (
        SELECT DISTINCT ON (a.params ->> 'endpoint_id') (a.params ->> 'endpoint_id')::uuid AS endpoint, (a.params ->> 'held')::boolean AS held
          FROM ctrlz.audit_log a
         WHERE a.target = s.target AND a.action = 'endpoint.hold' AND a.id > s.since AND a.id < s.deleted
         ORDER BY a.params ->> 'endpoint_id', a.id DESC) h
       WHERE h.held),
    had_suspended_claim = EXISTS (
      SELECT 1 FROM (
        SELECT DISTINCT ON (a.target) a.action
          FROM ctrlz.audit_log a
         WHERE a.action IN ('claim.suspend', 'claim.lift') AND a.params ->> 'tenant_id' = s.tenant AND a.id > s.since AND a.id < s.deleted
         ORDER BY a.target, a.id DESC) c
       WHERE c.action = 'claim.suspend')
    FROM spans s
    LEFT JOIN LATERAL (
      SELECT a.action, a.params FROM ctrlz.audit_log a
       WHERE a.target = s.target AND a.action IN ('tenant.suspend', 'tenant.activate') AND a.id > s.since AND a.id < s.deleted
       ORDER BY a.id DESC LIMIT 1) st ON true
   WHERE e.id = s.id;
END
$do$;
-- +goose StatementEnd

-- The rules of 0139 with the one length. The function runs with the rights of the caller, so current_user is the role that wrote the
-- UPDATE, and for a statement inside a SECURITY DEFINER function it is the owner of that function.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz.tenants_status_moves() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_super boolean := pg_catalog.current_setting('is_superuser') = 'on';
BEGIN
  IF NEW.status IS NOT DISTINCT FROM OLD.status OR v_super THEN
    RETURN NEW;
  END IF;
  IF OLD.status = 'deleting' THEN
    IF current_user <> 'ctrlz_scoped' OR OLD.deleted_at IS NULL OR OLD.deleted_at <= pg_catalog.now() - ctrlz.account_grace() THEN
      RAISE EXCEPTION 'a tenant leaves deleting only inside its grace, by the account functions'
        USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'tenants_status_moves';
    END IF;
  END IF;
  IF NEW.status = 'deleting' AND current_user <> 'ctrlz_scoped' THEN
    RAISE EXCEPTION 'a tenant begins to end only through the account functions'
      USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'tenants_status_moves';
  END IF;
  IF NEW.status = 'active' THEN
    IF ctrlz.current_tenant_id() IS DISTINCT FROM NEW.id THEN
      RAISE EXCEPTION 'an account is made active in its own tenant context'
        USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'tenants_status_moves';
    END IF;
    IF ctrlz_fn.tenant_phones_unsettled() THEN
      RAISE EXCEPTION 'phone_unsettled'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'tenants_status_moves';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd

-- No purge of an account's analytics is opened inside its grace, by whoever asks: the worker of the previous release after a rollback,
-- or the replay of the erasures at the end of a restore (9.6 step 9), which runs as the superuser and would otherwise purge an account
-- that can still be taken back. The row is skipped and no error is raised: the worker asks again at every run and opens it after T.
-- +goose StatementBegin
CREATE FUNCTION ctrlz.account_purge_waits() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.reason = 'account' THEN
    IF EXISTS (SELECT 1 FROM ctrlz.tenants t
                WHERE t.id = NEW.tenant_id AND t.status = 'deleting'
                  AND (t.deleted_at IS NULL OR t.deleted_at >= pg_catalog.now() - ctrlz.account_grace())) THEN
      RETURN NULL;
    END IF;
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.account_purge_waits() FROM PUBLIC;
-- The previous release lives with it: it asks to purge after a day, gets no row until the grace is over, and asks again.
-- ctrlz:compatible analytics_purges
CREATE TRIGGER account_purge_waits BEFORE INSERT ON ctrlz.analytics_purges
  FOR EACH ROW EXECUTE FUNCTION ctrlz.account_purge_waits();

-- nodes_cleared_at says the erasure has begun, and admin_undo_delete refuses from then on, so nobody writes it inside the grace. Only
-- that column is held back: the rest of the statement stands. A superuser session is left alone, since a restore puts the record back
-- as it was (9.7).
-- +goose StatementBegin
CREATE FUNCTION ctrlz.account_erasure_waits() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD.nodes_cleared_at IS NULL AND NEW.nodes_cleared_at IS NOT NULL AND pg_catalog.current_setting('is_superuser') <> 'on' THEN
    IF EXISTS (SELECT 1 FROM ctrlz.tenants t
                WHERE t.id = NEW.tenant_id AND t.status = 'deleting'
                  AND (t.deleted_at IS NULL OR t.deleted_at >= pg_catalog.now() - ctrlz.account_grace())) THEN
      NEW.nodes_cleared_at := NULL;
    END IF;
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.account_erasure_waits() FROM PUBLIC;
-- The previous release lives with it: its stamp a day after the deletion changes nothing until the grace is over.
-- ctrlz:compatible account_erasures
CREATE TRIGGER account_erasure_waits BEFORE UPDATE OF nodes_cleared_at ON ctrlz.account_erasures
  FOR EACH ROW EXECUTE FUNCTION ctrlz.account_erasure_waits();

SET ROLE ctrlz_auth;
-- CREATE on the schema is the schema owner's grant for the length of this file only, as in 0140.
GRANT CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_scoped;

-- admin_begin_delete: the body of 0140, which now writes down what it ends.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.admin_begin_delete(p_delete_analytics boolean) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_notice uuid;
  v_owner  uuid;
  v_sms    boolean := false;
  v_was_suspended boolean;
  v_was_held      boolean;
  v_held          uuid[];
  v_claims        bigint;
BEGIN
  IF v_tenant IS NULL OR p_delete_analytics IS NULL THEN
    RETURN 'not_found';
  END IF;
  BEGIN
    -- What this act is about to end, read under the lock the UPDATE below takes, so that admin_undo_delete can put it back.
    SELECT t.status = 'suspended', t.admin_hold INTO v_was_suspended, v_was_held FROM ctrlz.tenants t
     WHERE t.id = v_tenant AND t.status IN ('active', 'suspended') FOR NO KEY UPDATE;
    -- From active or suspended, which is the admin's to end. The holds are cleared by this very act (5.5), and the status trigger
    -- lets a move to deleting through because this function is owned by ctrlz_scoped.
    UPDATE ctrlz.tenants t
       SET status = 'deleting', deleted_at = pg_catalog.now(), delete_analytics = p_delete_analytics, purge_seq = NULL, admin_hold = false
     WHERE t.id = v_tenant AND t.status IN ('active', 'suspended');
    IF NOT FOUND THEN
      RETURN CASE WHEN EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = v_tenant) THEN 'tenant_state' ELSE 'not_found' END;
    END IF;

    UPDATE ctrlz.sessions s SET revoked_at = pg_catalog.now()
     WHERE s.tenant_id = v_tenant AND s.revoked_at IS NULL AND s.id = ANY (ARRAY(SELECT x.id FROM ctrlz.sessions x
         WHERE x.tenant_id = v_tenant AND x.revoked_at IS NULL ORDER BY x.id FOR NO KEY UPDATE));
    UPDATE ctrlz.refresh_tokens r SET revoked_at = pg_catalog.now()
     WHERE r.tenant_id = v_tenant AND r.revoked_at IS NULL AND r.id = ANY (ARRAY(SELECT x.id FROM ctrlz.refresh_tokens x
         WHERE x.tenant_id = v_tenant AND x.revoked_at IS NULL ORDER BY x.id FOR NO KEY UPDATE));
    UPDATE ctrlz.api_tokens a SET revoked_at = pg_catalog.now()
     WHERE a.tenant_id = v_tenant AND a.revoked_at IS NULL AND a.id = ANY (ARRAY(SELECT x.id FROM ctrlz.api_tokens x
         WHERE x.tenant_id = v_tenant AND x.revoked_at IS NULL ORDER BY x.id FOR NO KEY UPDATE));

    INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
    VALUES (v_tenant, 'admin_account_delete', 'critical', '{}'::jsonb)
    RETURNING id INTO v_notice;
    INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
    VALUES (v_tenant, NULL, 'account.delete', NULL,
            pg_catalog.jsonb_build_object('requested_by', 'admin', 'keep_analytics', NOT p_delete_analytics));
    -- The account's number: the first user that proved a phone. A message needs no more than that, and none is queued
    -- when nobody did (a missing number or gateway queues nothing and the change stands, AUTH 12.3).
    SELECT u.id INTO v_owner FROM ctrlz.users u
     WHERE u.tenant_id = v_tenant AND u.phone_verified_at IS NOT NULL ORDER BY u.id LIMIT 1;
    IF v_owner IS NOT NULL THEN
      v_sms := ctrlz_fn.tenant_notice_sms(v_owner, v_notice, 5);
    END IF;
    INSERT INTO ctrlz.admin_action_days (day, kind, n)
    VALUES ((pg_catalog.now() AT TIME ZONE 'UTC')::date, 'delete', 1)
    ON CONFLICT (day, kind) DO UPDATE SET n = ctrlz.admin_action_days.n + 1 WHERE ctrlz.admin_action_days.n < 20;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'daily_limit' USING ERRCODE = 'CZ0D1';
    END IF;
    INSERT INTO ctrlz.alerts (severity, kind, params)
    VALUES ('critical', 'account_delete_by_admin', pg_catalog.jsonb_build_object('tenant_id', v_tenant, 'sms', v_sms));

    -- Each table's rows are taken in key order, as every other writer of it takes them.
    SELECT COALESCE(pg_catalog.array_agg(h.id), '{}') INTO v_held FROM (SELECT x.id FROM ctrlz.endpoints x
         WHERE x.tenant_id = v_tenant AND x.admin_hold ORDER BY x.id FOR NO KEY UPDATE) h;
    UPDATE ctrlz.endpoints e SET admin_hold = false
     WHERE e.tenant_id = v_tenant AND e.admin_hold AND e.id = ANY (ARRAY(SELECT x.id FROM ctrlz.endpoints x
         WHERE x.tenant_id = v_tenant AND x.admin_hold ORDER BY x.id FOR NO KEY UPDATE));
    UPDATE ctrlz.ip_claims c SET state = 'released'
     WHERE c.tenant_id = v_tenant AND c.state = 'suspended' AND c.id = ANY (ARRAY(SELECT x.id FROM ctrlz.ip_claims x
         WHERE x.tenant_id = v_tenant AND x.state = 'suspended' ORDER BY x.id FOR NO KEY UPDATE));
    GET DIAGNOSTICS v_claims = ROW_COUNT;
    DELETE FROM ctrlz.setup_share_tokens s
     WHERE s.tenant_id = v_tenant AND s.id = ANY (ARRAY(SELECT x.id FROM ctrlz.setup_share_tokens x
         WHERE x.tenant_id = v_tenant ORDER BY x.id FOR UPDATE));
    DELETE FROM ctrlz.profile_download_tokens d
     WHERE d.tenant_id = v_tenant AND d.id = ANY (ARRAY(SELECT x.id FROM ctrlz.profile_download_tokens x
         WHERE x.tenant_id = v_tenant ORDER BY x.id FOR UPDATE));
    INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, was_suspended, was_held, held_endpoint_ids, had_suspended_claim)
    VALUES (v_tenant, 'admin', NOT p_delete_analytics, v_was_suspended, v_was_held, v_held, v_claims > 0)
    ON CONFLICT DO NOTHING;
    INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
    VALUES (v_tenant, 'endpoint_set', v_tenant, pg_catalog.uuidv7())
    ON CONFLICT DO NOTHING;
    RETURN 'ok';
  EXCEPTION WHEN SQLSTATE 'CZ0D1' THEN
    RETURN 'daily_limit';
  END;
END
$$;
-- +goose StatementEnd

-- admin_undo_delete: every deletion inside its grace, the user's own too (a deletion by mistake has a way back), and only while the
-- erasure has not begun. The grace is judged by tenants.deleted_at alone, the column the purge is judged by.
--
-- An account brought back is news to whoever owns it, and may have no session left to hear it: the notice is a security notice, told
-- by SMS too when a gateway can send. A deletion the user asked for is taken back on somebody's word alone, so every administrator is
-- alerted as well. An account that was suspended when it was ended comes back suspended, and its holds come back with it.
-- 0212 holds the acts that could hand such an account to someone else until its user has signed in again.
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

-- worker_purge_tenant: the body of 0140 with the one length.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.worker_purge_tenant(p_id uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  DELETE FROM ctrlz.tenants t
   WHERE t.id = p_id
     AND t.status = 'deleting'
     AND t.deleted_at < pg_catalog.now() - ctrlz.account_grace()
     AND t.purge_seq IS NOT NULL
     AND NOT t.admin_hold
     AND NOT EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = t.id AND e.admin_hold)
     AND NOT EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = t.id AND c.state = 'suspended')
     AND EXISTS (SELECT 1 FROM ctrlz.account_erasures a WHERE a.tenant_id = t.id AND a.undone_at IS NULL AND a.done_at IS NULL);
  IF FOUND THEN
    RETURN true;
  END IF;
  IF EXISTS (SELECT 1 FROM ctrlz.tenants t
              WHERE t.id = p_id AND t.status = 'deleting'
                AND (t.admin_hold
                     OR EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = t.id AND e.admin_hold)
                     OR EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = t.id AND c.state = 'suspended'))) THEN
    RAISE EXCEPTION 'account_held' USING ERRCODE = 'CZ002';
  END IF;
  RAISE EXCEPTION 'tenant_not_purgeable' USING ERRCODE = 'CZ003';
END
$$;
-- +goose StatementEnd

-- worker_purge_tenant_traces holds the same guard. Its body is written out as 0191 last wrote it, with that one literal replaced by the
-- helper: a statement that edits the live definition at run time is dynamic SQL, which no check of the migrations can read. A test
-- (internal/lint, the traces body) holds the two texts together, so a repair made to the earlier body is not taken back here.
-- CREATE OR REPLACE keeps the owner and the grant. The previous release lives with it: the function only answers "nothing to do" for longer.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.worker_purge_tenant_traces(p_id uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_phones pg_catalog.text[];
  v_registered pg_catalog.text[];
  v_since pg_catalog.timestamptz;
  v_id uuid;
  v_total integer := 0;
  v_n integer;
BEGIN
  -- A tenant that is still there must be ready. A tenant that is gone (the worker runs this once more after the purge) has nothing
  -- live to protect: the rows that still name its id were written in the moment between the first run and the purge's commit
  -- (auth_otp_issue and the ticket writers read the users row, which is visible until then), and no phone is needed to find them.
  -- ctrlz_auth sees every tenants row (auth_lookup), so "gone" is a fact and not the blind spot of a policy.
  IF EXISTS (SELECT 1 FROM ctrlz.tenants g WHERE g.id = p_id)
     AND NOT EXISTS (SELECT 1 FROM ctrlz.tenants t
                  WHERE t.id = p_id AND t.status = 'deleting' AND t.purge_seq IS NOT NULL
                    AND t.deleted_at < pg_catalog.now() - ctrlz.account_grace()
                    AND NOT t.admin_hold
                    AND NOT EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = t.id AND e.admin_hold)
                    AND NOT EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = t.id AND c.state = 'suspended')) THEN
    RETURN -1; -- not 0: the job must not purge an account this run did not look at (3 above)
  END IF;
  SELECT COALESCE(pg_catalog.array_agg(u.phone_e164), ARRAY[]::pg_catalog.text[]) INTO v_phones
    FROM ctrlz.users u WHERE u.tenant_id = p_id;
  -- Read before the loop below deletes the accepted invite. For a tenant that is gone there are no users, no creation time and (the first
  -- run having deleted it) no accepted invite, so the run after the purge deletes no invite by number: a link made for the number since
  -- then is somebody's new one.
  SELECT t.created_at INTO v_since FROM ctrlz.tenants t WHERE t.id = p_id;
  SELECT COALESCE(pg_catalog.array_agg(s.phone_e164), ARRAY[]::pg_catalog.text[]) INTO v_registered
    FROM ctrlz.invites s WHERE s.accepted_tenant_id = p_id;
  -- In rank order: auth_tickets, otp_challenges, invites, sms_outbox; inside a table, in id order.
  FOR v_id IN SELECT s.id FROM ctrlz.auth_tickets s WHERE s.subject_tenant = p_id ORDER BY s.id
  LOOP
    DELETE FROM ctrlz.auth_tickets d WHERE d.id = v_id AND d.subject_tenant = p_id;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    v_total := v_total + v_n;
  END LOOP;
  FOR v_id IN SELECT s.id FROM ctrlz.otp_challenges s WHERE s.tenant_id = p_id OR s.phone_e164 = ANY (v_phones) ORDER BY s.id
  LOOP
    DELETE FROM ctrlz.otp_challenges d WHERE d.id = v_id AND (d.tenant_id = p_id OR d.phone_e164 = ANY (v_phones));
    GET DIAGNOSTICS v_n = ROW_COUNT;
    v_total := v_total + v_n;
  END LOOP;
  FOR v_id IN SELECT s.id FROM ctrlz.invites s
               WHERE s.accepted_tenant_id = p_id
                  OR (s.accepted_tenant_id IS NULL
                      AND (s.phone_e164 = ANY (v_phones)
                           OR (s.phone_e164 = ANY (v_registered)
                               AND (s.used_at IS NOT NULL OR s.revoked_at IS NOT NULL OR s.expires_at <= pg_catalog.now() OR s.created_at <= v_since))))
               ORDER BY s.id
  LOOP
    DELETE FROM ctrlz.invites d
     WHERE d.id = v_id
       AND (d.accepted_tenant_id = p_id
            OR (d.accepted_tenant_id IS NULL
                AND (d.phone_e164 = ANY (v_phones)
                     OR (d.phone_e164 = ANY (v_registered)
                         AND (d.used_at IS NOT NULL OR d.revoked_at IS NOT NULL OR d.expires_at <= pg_catalog.now() OR d.created_at <= v_since)))));
    GET DIAGNOSTICS v_n = ROW_COUNT;
    v_total := v_total + v_n;
  END LOOP;
  FOR v_id IN SELECT s.id FROM ctrlz.sms_outbox s
               WHERE s.phone_e164 = ANY (v_phones)
                  OR s.id IN (SELECT n.id FROM ctrlz.notifications n WHERE n.tenant_id = p_id)
               ORDER BY s.id
  LOOP
    DELETE FROM ctrlz.sms_outbox d
     WHERE d.id = v_id
       AND (d.phone_e164 = ANY (v_phones) OR d.id IN (SELECT n.id FROM ctrlz.notifications n WHERE n.tenant_id = p_id));
    GET DIAGNOSTICS v_n = ROW_COUNT;
    v_total := v_total + v_n;
  END LOOP;
  RETURN v_total;
END
$$;
-- +goose StatementEnd
RESET ROLE;
