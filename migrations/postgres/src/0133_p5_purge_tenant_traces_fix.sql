-- P5, package T314 (docs/specs/p5-analytics.md 7.4, T-314 review rounds 2 and 3): the purge of the traces of Delete Account finds the notice
-- SMS rows, keeps its hands off a held account, and reads only the notifications of an ending tenant.
--
-- 0128 was published with the first version of ctrlz_fn.worker_purge_tenant_traces, and a published migration is never edited
-- (applied-migrations-are-frozen), so what review found since is fixed forward here:
--   - The outbox message that names a person is the security notice SMS (kind 'notice'), not the invite message 0128 looked for; the
--     invite kind has not existed since 0062 (D67), so that delete never matched a row. The function finds a notice two ways, because
--     either alone misses one: by the phone of a user of the tenant, and by its id, which is the id of the notification of the tenant
--     (tenant_notice_sms queues the row under it), so a notice sent to a phone the user changed afterwards goes too. The column it reads
--     of sms_outbox is therefore id, not kind (the grant of kind goes).
--   - It does nothing for a held account, with the purge's own hold clauses (worker_purge_tenant, 0108): what only an admin may end, the
--     user does not end by leaving, and an admin who holds an account to investigate it keeps its invite, tickets and codes until the
--     hold ends. The worker runs this before every purge attempt, so a held account is asked again on every run and the purge then
--     raises account_held.
--   - Every table is written one keyed row at a time, in the order of the loop's ORDER BY id, with the predicate repeated in the DELETE
--     (the shape of worker_sweep_sms_deliveries, 0053): ctrlz_auth holds no UPDATE on sms_outbox, so a locking subselect (FOR UPDATE)
--     is not open to it, and one keyed shape serves the four tables.
--
-- Reading the notifications needs a column grant and a SELECT policy for ctrlz_auth, because tenant_isolation shows it none. 0128 (as
-- published) created neither, so both are made here. Permissive policies are ORed, so a policy of USING (true) would let every function
-- owned by ctrlz_auth (the login and registration definers a tenant session calls included) read the notification ids and tenant ids of
-- every tenant. The policy is therefore limited to the tenants that are deleting, the one pattern tenants.auth_purge already uses;
-- ctrlz_auth reads the tenants row through auth_lookup. The grant is two columns, never a tenant's text or params.
--
-- The function also runs once more after the purge has deleted the tenant (T314C-r1-2). The first run and the purge are two
-- transactions, and a login code asked for the phone of the account in between is stamped with the tenant's id (no foreign key, so the
-- cascade leaves it) together with the phone and the caller's address, for a day. For a tenant that no longer exists the function
-- therefore deletes by id alone: the tickets, codes and invites that still name it. It still does nothing for a tenant that is
-- present and not ready.
--
-- CREATE OR REPLACE keeps the owner (ctrlz_auth) and the EXECUTE grant of the worker that 0128 set.

-- +goose Up

SET LOCAL search_path = pg_catalog;

REVOKE SELECT (kind) ON ctrlz.sms_outbox FROM ctrlz_auth;
GRANT SELECT (id) ON ctrlz.sms_outbox TO ctrlz_auth;

GRANT SELECT (tenant_id, id) ON ctrlz.notifications TO ctrlz_auth;
CREATE POLICY auth_purge_notices ON ctrlz.notifications AS PERMISSIVE FOR SELECT TO ctrlz_auth
  USING (EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = notifications.tenant_id AND t.status = 'deleting'));

SET ROLE ctrlz_auth;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.worker_purge_tenant_traces(p_id uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_phones pg_catalog.text[];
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
    RETURN 0;
  END IF;
  SELECT COALESCE(pg_catalog.array_agg(u.phone_e164), ARRAY[]::pg_catalog.text[]) INTO v_phones
    FROM ctrlz.users u WHERE u.tenant_id = p_id;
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
  FOR v_id IN SELECT s.id FROM ctrlz.invites s WHERE s.accepted_tenant_id = p_id ORDER BY s.id
  LOOP
    DELETE FROM ctrlz.invites d WHERE d.id = v_id AND d.accepted_tenant_id = p_id;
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
