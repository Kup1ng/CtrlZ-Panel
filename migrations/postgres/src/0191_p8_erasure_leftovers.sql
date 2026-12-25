-- ctrlz:expand
-- P8 (docs/specs/p5-analytics.md 7.4, p7-admin-ops 5.5; review findings ADMIN-API-1 and ADMIN-API-2): what an erased account left behind.
--
--  1. Invites. The traces purge deleted only the invite the account registered through (accepted_tenant_id). An invite that was renewed
--     ("Make a new link" revokes the old row and keeps its number), revoked, left to expire, or still pending when an admin made the
--     account with POST /users kept the number in clear until the sweep, 90 days after its expiry. The function now also deletes by
--     number, and only rows nobody accepted (a row accepted by another account is that account's record and stays):
--       * a number a user of the account holds now: every such row, an open one too. POST /invites and :renew refuse a number that a
--         user holds, so the link was made before the account took the number (a change of phone does not look at invites). It is
--         nobody else's invitation, and after the purge no run knows the number any more.
--       * the number it registered with and has given up (read from the accepted invite): a row that opens nothing (used, revoked or
--         past its end) or that was made before the account was. A link that still opens and was made after the account may be a later
--         invitation of the number, to whoever has it now, and it keeps working.
--  2. Announcements. The worker deletes the announcements addressed to an account in the transaction of its purge (p7-admin-ops 5.5,
--     the policy and the grant of 0139); no code did. That is code, not schema. Here the rows of the accounts that are already purged
--     are deleted. The migration role sees no tenants row (FORCE row level security), so the step runs as ctrlz_auth, which reads every
--     tenant through auth_lookup, under a grant and a policy that exist for the statement and are taken back (as 0165 did).
--
--  3. For a tenant that is present and not ready the function answers -1, no longer 0. The job deletes the traces and purges the
--     tenant in two transactions, and a hold that ends between them would let the purge commit although the traces run did nothing; the
--     numbers go with the users, so no later run could delete by them. On -1 the job rolls that purge back. The previous release does
--     not read the value.
--
-- CREATE OR REPLACE keeps the owner (ctrlz_auth) and the EXECUTE grant of the worker. The two new column grants are the times the rule
-- compares: both are stamps of the database clock, compared with each other and with no clock.

-- +goose Up

SET LOCAL search_path = pg_catalog;

GRANT SELECT (created_at) ON ctrlz.invites TO ctrlz_auth;
GRANT SELECT (created_at) ON ctrlz.tenants TO ctrlz_auth;

SET ROLE ctrlz_auth;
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
                    AND t.deleted_at < pg_catalog.now() - interval '24 hours'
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

-- The announcements of the accounts that are already purged. No reads of them are left: the cascade removed those with the accounts.
GRANT SELECT (audience, tenant_id), DELETE ON ctrlz.announcements TO ctrlz_auth;
CREATE POLICY erasure_backfill ON ctrlz.announcements AS PERMISSIVE FOR ALL TO ctrlz_auth USING (audience = 'tenant');
SET ROLE ctrlz_auth;
-- The previous release has no row of a purged account to read: only an admin's list showed these.
-- ctrlz:compatible announcements
DELETE FROM ctrlz.announcements a
 WHERE a.audience = 'tenant' AND NOT EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = a.tenant_id);
RESET ROLE;
-- The policy and the grant were made above for the one statement.
-- ctrlz:compatible announcements
DROP POLICY erasure_backfill ON ctrlz.announcements;
-- ctrlz:compatible announcements
REVOKE SELECT (audience, tenant_id), DELETE ON ctrlz.announcements FROM ctrlz_auth;
