-- P5, package T314 (docs/specs/p5-analytics.md 7.4, T-314 review round 1): Delete Account leaves no trace in the global tables that name a
-- tenant or a phone without a foreign key.
--
-- worker_purge_tenant deletes the tenant row and the foreign keys cascade through every table that has a tenant_id. Four global tables
-- name the tenant (or its phone) with no foreign key, on purpose, so the cascade never reached them:
--   invites.accepted_tenant_id   a user who registered through an invite: the row holds the phone and the dead tenant's id until the sweep
--                                90 days past the invite's expiry
--   sms_outbox                   the invite message of that user: a cleartext phone for 30 days after it was queued
--   otp_challenges               a login code stamped for the account or asked for its phone (swept only a day past its creation)
--   auth_tickets.subject_tenant  a ticket of a step-up or login (swept only after its expiry)
-- 7.4 lists the allowed traces and none of these is on the list: the phone and the tenant id of an invite are exactly what Delete Account
-- promises to leave nowhere. (announcements.tenant_id stays: a row an admin wrote that holds a random id and the admin's own text, an
-- allowed trace of 7.4 by its last clause.)
--
-- A second function and not more statements in worker_purge_tenant: the purge's cascade holds locks up to the outbox rank, and these four
-- tables rank below it (auth_tickets 165, otp_challenges 480, invites 485, sms_outbox 490), so a delete after it would take a lock out of
-- order (lockrank, catalog check 21), and a delete before it would put the tenants row (rank 10) last. The function takes them in rank order
-- in a transaction of its own, which the account job runs just before the purge (internal/worker/analytics pgStore.TenantPurge). The
-- phones are read from users here, before the purge removes them, because the outbox ties a message to a person by phone only.
--
-- It refuses to touch anything for a tenant that is not ready for the purge (deleting, a day old, past its sequence): the worker may call
-- it with any id, and a live account's invite or outbox row is not its to remove. A hold does not stop it: an account an admin holds stays
-- 'deleting' and without access, and its invite row is of no use to anybody.
--
-- ctrlz_auth owns it (the grants it needs are the table's own, and the function acts for no one tenant: the worker names the id) and gains
-- DELETE on invites and sms_outbox plus the columns of their WHERE; it already holds S I U D on otp_challenges and auth_tickets. A new file
-- and not an edit of 0108, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

GRANT SELECT (accepted_tenant_id), DELETE ON ctrlz.invites TO ctrlz_auth;
GRANT SELECT (kind, phone_e164), DELETE ON ctrlz.sms_outbox TO ctrlz_auth;

SET ROLE ctrlz_auth;
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.worker_purge_tenant_traces(p_id uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_phones pg_catalog.text[];
  v_total integer := 0;
  v_n integer;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ctrlz.tenants t
                  WHERE t.id = p_id AND t.status = 'deleting' AND t.purge_seq IS NOT NULL
                    AND t.deleted_at < pg_catalog.now() - interval '24 hours') THEN
    RETURN 0;
  END IF;
  SELECT COALESCE(pg_catalog.array_agg(u.phone_e164), ARRAY[]::pg_catalog.text[]) INTO v_phones
    FROM ctrlz.users u WHERE u.tenant_id = p_id;
  -- In rank order: auth_tickets, otp_challenges, invites, sms_outbox.
  DELETE FROM ctrlz.auth_tickets d WHERE d.subject_tenant = p_id;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  v_total := v_total + v_n;
  DELETE FROM ctrlz.otp_challenges d WHERE d.tenant_id = p_id OR d.phone_e164 = ANY (v_phones);
  GET DIAGNOSTICS v_n = ROW_COUNT;
  v_total := v_total + v_n;
  DELETE FROM ctrlz.invites d WHERE d.accepted_tenant_id = p_id;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  v_total := v_total + v_n;
  DELETE FROM ctrlz.sms_outbox d WHERE d.kind = 'invite' AND d.phone_e164 = ANY (v_phones);
  GET DIAGNOSTICS v_n = ROW_COUNT;
  v_total := v_total + v_n;
  RETURN v_total;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.worker_purge_tenant_traces(p_id uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.worker_purge_tenant_traces(p_id uuid) TO ctrlz_worker;
RESET ROLE;
