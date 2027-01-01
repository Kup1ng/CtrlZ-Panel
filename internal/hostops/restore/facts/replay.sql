-- The replay of 9.7: what a restore may not bring back, put into the restored database in one superuser transaction.
--
-- Not a template: the Go side (replay.go) puts the facts and the flags into the temporary tables `facts` and `p` ahead of this text and
-- ends it with the report. Nothing below is built from data. The triggers of the schema stay on (9.7), but for the last statement of
-- section 14, which sets the credential generation itself.
--
-- Two modes. `p.closing_only` = '1' is a restore for damage done through the panel itself: what ended or narrowed something after the
-- point holds, what opened something does not come back. The replay's rule for each fact is given as normal / closing-only.
-- D148: a claim never ends in pending_proof or grace (migration 0107): the replay makes it `released`, and the tenant proves the
-- address again by pressing the Endpoint's link.
--
-- A restore under --release runs that release's own `migrate`, so this text, which is the newest tool's, meets a schema that may be older than
-- it (9.7: the columns that the schema has, and the run prints what it left out). A table or a column newer than migration 0178, before which
-- no release was in use (10.5), is asked for first and named only inside EXECUTE: PostgreSQL resolves the names of a plain statement before it
-- reads a condition, so a guard in a WHERE protects nothing and the whole transaction would fail (internal/lint holds the rule).

-- flag(), note(), release_stale_claims() and end_sessions() are in ends.sql, which stands before this text.
-- A JSON array of CIDR texts as a cidr[]. The facts keep a list column as a JSON array, and casting its text ('["a"]') to an array type is
-- a malformed array literal, so every list read from a facts row goes through here. Anything that is not a JSON array raises: for an API
-- token the empty list means any address, so a list that was lost or mis-encoded must stop the restore and never widen a token. The caller
-- that may meet an absent key tests it first (x.r ? 'allowed_ips').
CREATE FUNCTION pg_temp.jcidrs(j jsonb) RETURNS cidr[] LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  IF jsonb_typeof(j) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'facts: a list column is not a JSON array';
  END IF;
  RETURN coalesce((SELECT array_agg(e::cidr ORDER BY o) FROM jsonb_array_elements_text(j) WITH ORDINALITY a(e, o)), '{}'::cidr[]);
END $$;

-- A random Endpoint identity (P3 8.1: 26 characters of base32 lower case; the token hash is 32 random bytes).
CREATE FUNCTION pg_temp.rand_resolver() RETURNS text LANGUAGE sql AS $$
  SELECT (SELECT string_agg(substr('abcdefghijklmnopqrstuvwxyz234567', 1 + (get_byte(u, i) & 31), 1), '') FROM (SELECT uuid_send(gen_random_uuid()) u) s, generate_series(0, 12) i)
      || (SELECT string_agg(substr('abcdefghijklmnopqrstuvwxyz234567', 1 + (get_byte(u, i) & 31), 1), '') FROM (SELECT uuid_send(gen_random_uuid()) u) s, generate_series(0, 12) i)
$$;
CREATE FUNCTION pg_temp.rand_hash() RETURNS bytea LANGUAGE sql AS $$ SELECT sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())) $$;

-- The members of object A whose names object B has too. The facts are rows of the newest schema and the restored table may be that of an older
-- release, so a row is compared with its fact over the columns that both have: a column that only one side knows is no difference, and counted
-- as one it would show every row as changed and hide the row that was.
CREATE FUNCTION pg_temp.shared(a jsonb, b jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$ SELECT jsonb_object_agg(key, value) FROM jsonb_each(a) WHERE b ? key $$;

-- put(): the rows of fact FACT go into ctrlz.TBL, written as the facts have them, for the columns that both the facts row and the table
-- have (a column the restored schema added keeps its default; one it dropped is ignored). On a conflict of KEYS the row is updated when
-- UPD, else left. EXTRA is a condition on the facts row x.r. Returns the rows written.
CREATE FUNCTION pg_temp.put(fact text, tbl text, keys text[], upd boolean, extra text DEFAULT 'true') RETURNS bigint LANGUAGE plpgsql AS $f$
DECLARE cols text; sets text; n bigint;
BEGIN
  SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum),
         string_agg(quote_ident(a.attname) || ' = EXCLUDED.' || quote_ident(a.attname), ', ' ORDER BY a.attnum) FILTER (WHERE a.attname <> ALL (keys))
    INTO cols, sets
    FROM pg_attribute a
   WHERE a.attrelid = format('ctrlz.%I', tbl)::regclass AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
     AND EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = fact AND x.r ? a.attname::text);
  IF cols IS NULL THEN RETURN 0; END IF;
  EXECUTE format('INSERT INTO ctrlz.%I (%s) OVERRIDING SYSTEM VALUE SELECT %s FROM pg_temp.facts x, jsonb_populate_record(NULL::ctrlz.%I, x.r) WHERE x.t = %L AND (%s) ON CONFLICT (%s) %s',
                 tbl, cols, cols, tbl, fact, extra, (SELECT string_agg(quote_ident(k), ', ') FROM unnest(keys) k),
                 CASE WHEN upd AND sets IS NOT NULL THEN 'DO UPDATE SET ' || sets ELSE 'DO NOTHING' END);
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END $f$;

-- The newest erasure of each tenant in the facts.
CREATE TEMP TABLE newest_erasure ON COMMIT DROP AS
  SELECT DISTINCT ON (tid) (x.r->>'tenant_id')::uuid AS tid, (x.r->>'purged_at')::timestamptz AS purged_at, (x.r->>'undone_at')::timestamptz AS undone_at
    FROM pg_temp.facts x WHERE x.t = 'account_erasures' ORDER BY (x.r->>'tenant_id')::uuid, (x.r->>'requested_at')::timestamptz DESC;

-- Tenants that the facts know. Everything by id below is limited to them: a row of a tenant that the facts do not know was made after
-- them and has nobody's word to hold it to.
CREATE TEMP TABLE ft ON COMMIT DROP AS
  SELECT (x.r->>'id')::uuid AS id, x.r AS r FROM pg_temp.facts x WHERE x.t = 'tenants' AND EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = (x.r->>'id')::uuid);

-- 1. audit_log rows above the restored head, appended while they follow its hash: a restore cuts no audit row (same in both modes) ----
DO $$
DECLARE head bigint; h bytea; r record; n bigint := 0;
BEGIN
  SELECT id, entry_hash INTO head, h FROM ctrlz.audit_log ORDER BY id DESC LIMIT 1;
  FOR r IN SELECT (jsonb_populate_record(NULL::ctrlz.audit_log, x.r)).* FROM pg_temp.facts x WHERE x.t = 'audit_log' ORDER BY (x.r->>'id')::bigint LOOP
    CONTINUE WHEN head IS NOT NULL AND r.id <= head;
    EXIT WHEN r.prev_hash IS DISTINCT FROM h;
    INSERT INTO ctrlz.audit_log (id, at, admin_id, action, target, params, prev_hash, entry_hash, ip)
      OVERRIDING SYSTEM VALUE VALUES (r.id, r.at, r.admin_id, r.action, r.target, r.params, r.prev_hash, r.entry_hash, r.ip);
    head := r.id; h := r.entry_hash; n := n + 1;
  END LOOP;
  PERFORM pg_temp.note('audit_log', n);
END $$;
SELECT setval(pg_get_serial_sequence('ctrlz.audit_log', 'id'), (SELECT max(id) FROM ctrlz.audit_log)) WHERE EXISTS (SELECT 1 FROM ctrlz.audit_log);

-- 2. Erasures and tenants ------------------------------------------------------------------------------------------------------------
-- An account has one open erasure (account_erasures_open_uq), and the restored database may hold one that the newest one has closed, or one that a
-- timeline left by a later restore made and the newest one does not have. The latter gives way where the facts hold another open one of the
-- same account: the facts' row is the newest word. The closed rows are written first, so that a row closed after the point is closed before a
-- newer open one of its account is written.
DELETE FROM ctrlz.account_erasures a WHERE a.undone_at IS NULL AND a.done_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'account_erasures' AND (x.r->>'id')::uuid = a.id)
  AND EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'account_erasures' AND (x.r->>'tenant_id')::uuid = a.tenant_id
                 AND (x.r->>'undone_at') IS NULL AND (x.r->>'done_at') IS NULL);
-- A row of account_erasures is a whole row; one whose tenant the restored database does not have has no tenant to hold it.
SELECT pg_temp.note('account_erasures_closed', pg_temp.put('account_erasures', 'account_erasures', ARRAY['id'], true,
  $w$((x.r->>'undone_at') IS NOT NULL OR (x.r->>'done_at') IS NOT NULL) AND EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = (x.r->>'tenant_id')::uuid)$w$));
SELECT pg_temp.note('account_erasures', pg_temp.put('account_erasures', 'account_erasures', ARRAY['id'], true,
  $w$(x.r->>'undone_at') IS NULL AND (x.r->>'done_at') IS NULL AND EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = (x.r->>'tenant_id')::uuid)$w$));

-- The rows that name an account whose erasure finished, or its people, and hang on no foreign key, so the DELETE below does not reach them: what
-- worker_purge_tenant_traces and the announcement step of the purge deleted in the newest database, and what the restored one still holds. They
-- are picked first, while the account's users and notifications are there to say which rows are its. Tickets are not among them: section 14
-- deletes every one.
CREATE TEMP TABLE erased ON COMMIT DROP AS
  SELECT e.tid FROM pg_temp.newest_erasure e WHERE e.undone_at IS NULL AND e.purged_at IS NOT NULL;
-- The account's numbers: those its users hold (since is NULL) and the one it registered with (since is when the account was made). As in the
-- function, an invitation to a number the account gave up goes only when it opens nothing or was made before the account, because an open link
-- made later may be a new invitation of that number, to whoever has it now.
CREATE TEMP TABLE erased_numbers ON COMMIT DROP AS
  SELECT u.phone_e164 AS phone, NULL::timestamptz AS since FROM ctrlz.users u WHERE u.tenant_id IN (SELECT tid FROM pg_temp.erased)
  UNION ALL
  SELECT i.phone_e164, t.created_at FROM ctrlz.invites i JOIN ctrlz.tenants t ON t.id = i.accepted_tenant_id WHERE t.id IN (SELECT tid FROM pg_temp.erased);
-- "Opens nothing" is asked of the facts too: section 5 has not yet marked a link that was used or revoked after the point.
WITH inv AS (
  DELETE FROM ctrlz.invites s
   WHERE s.accepted_tenant_id IN (SELECT tid FROM pg_temp.erased)
      OR (s.accepted_tenant_id IS NULL AND EXISTS (SELECT 1 FROM pg_temp.erased_numbers n WHERE n.phone = s.phone_e164
            AND (n.since IS NULL OR s.used_at IS NOT NULL OR s.revoked_at IS NOT NULL OR s.expires_at <= now() OR s.created_at <= n.since
                 OR EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'invites' AND (x.r->>'id')::uuid = s.id
                             AND ((x.r->>'used_at') IS NOT NULL OR (x.r->>'revoked_at') IS NOT NULL)))))
  RETURNING 1),
otp AS (
  DELETE FROM ctrlz.otp_challenges c
   WHERE c.tenant_id IN (SELECT tid FROM pg_temp.erased) OR c.phone_e164 IN (SELECT phone FROM pg_temp.erased_numbers WHERE since IS NULL)
  RETURNING 1),
sms AS (
  DELETE FROM ctrlz.sms_outbox o
   WHERE o.phone_e164 IN (SELECT phone FROM pg_temp.erased_numbers WHERE since IS NULL)
      OR o.id IN (SELECT n.id FROM ctrlz.notifications n WHERE n.tenant_id IN (SELECT tid FROM pg_temp.erased))
  RETURNING 1),
ann AS (
  DELETE FROM ctrlz.announcements a WHERE a.audience = 'tenant' AND a.tenant_id IN (SELECT tid FROM pg_temp.erased) RETURNING 1)
SELECT pg_temp.note('erased_traces', (SELECT count(*) FROM inv) + (SELECT count(*) FROM otp) + (SELECT count(*) FROM sms) + (SELECT count(*) FROM ann));

-- erased and purged: deleted at once (the log restart clears the nodes); same in both modes.
WITH d AS (DELETE FROM ctrlz.tenants t USING pg_temp.newest_erasure e WHERE e.tid = t.id AND e.undone_at IS NULL AND e.purged_at IS NOT NULL RETURNING 1)
SELECT pg_temp.note('tenant_deleted', count(*)) FROM d;
-- The accounts that are erased and not yet purged.
CREATE TEMP TABLE ending ON COMMIT DROP AS
  SELECT e.tid FROM pg_temp.newest_erasure e WHERE e.undone_at IS NULL AND e.purged_at IS NULL AND e.tid IN (SELECT id FROM pg_temp.ft);
-- A waiting change of number (migration 0212) ends with the deletion of its account, in both modes. The trigger that does it in the
-- application does not ask a superuser session, and after a restore to the end of the log there is no restore_state.restored_to to catch the
-- row, so it would move the number after an undo, for a person who had no session in which to see it or to cancel it. A schema without the
-- table has no waiting change.
DO $$
DECLARE n bigint := 0;
BEGIN
  IF to_regclass('ctrlz.admin_phone_changes') IS NOT NULL THEN
    EXECUTE $q$UPDATE ctrlz.admin_phone_changes SET ended_at = now(), outcome = 'cancelled_system'
      WHERE ended_at IS NULL AND tenant_id IN (SELECT tid FROM pg_temp.ending)$q$;
    GET DIAGNOSTICS n = ROW_COUNT;
  END IF;
  PERFORM pg_temp.note('phone_changes_ended', n);
END $$;
-- Whether the schema records on an erasure row what the deletion ended (migration 0211). Where it does not, the accounts that an undo would
-- bring back with less than they had are collected here and named at the end.
CREATE FUNCTION pg_temp.keeps_ended() RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'ctrlz.account_erasures'::regclass AND attname = 'was_suspended' AND NOT attisdropped)
$$;
CREATE TEMP TABLE unmarked (tid uuid PRIMARY KEY) ON COMMIT DROP;
-- --closing-only removes no sanction: what the point holds of such an account is written on its erasure row, where admin_begin_delete writes
-- what it ends, so that the undo brings it back. This stands before the statements that move the status and end the holds.
-- On a schema that cannot record it: the accounts with a sanction at the point (--closing-only), and in both modes those whose deletion the
-- newest database recorded as having ended one, which the put above left out.
DO $$
BEGIN
  IF pg_temp.keeps_ended() THEN
    EXECUTE $q$UPDATE ctrlz.account_erasures a SET
        was_suspended = a.was_suspended OR t.status = 'suspended',
        was_held = a.was_held OR t.admin_hold,
        held_endpoint_ids = a.held_endpoint_ids || ARRAY(SELECT e.id FROM ctrlz.endpoints e
          WHERE e.tenant_id = a.tenant_id AND e.admin_hold AND e.id <> ALL (a.held_endpoint_ids))
      FROM ctrlz.tenants t
     WHERE pg_temp.flag('closing_only') AND t.id = a.tenant_id AND a.tenant_id IN (SELECT tid FROM pg_temp.ending)
       AND a.undone_at IS NULL AND a.done_at IS NULL$q$;
  ELSE
    INSERT INTO pg_temp.unmarked
      SELECT t.id FROM ctrlz.tenants t WHERE t.id IN (SELECT tid FROM pg_temp.ending)
         AND ((pg_temp.flag('closing_only') AND (t.status = 'suspended' OR t.admin_hold
                 OR EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = t.id AND e.admin_hold)))
           OR EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'account_erasures' AND (x.r->>'tenant_id')::uuid = t.id AND (x.r->>'undone_at') IS NULL
                 AND ((x.r->>'was_suspended')::boolean OR (x.r->>'was_held')::boolean OR jsonb_array_length(coalesce(x.r->'held_endpoint_ids', '[]')) > 0)));
  END IF;
END $$;
-- erased, not yet purged: deleting with the facts' deleted_at (the status trigger stamps now(), so the time is set after it).
UPDATE ctrlz.tenants t SET status = 'deleting' FROM pg_temp.newest_erasure e WHERE e.tid = t.id AND e.undone_at IS NULL AND e.purged_at IS NULL AND t.status <> 'deleting';
UPDATE ctrlz.tenants t SET deleted_at = (f.r->>'deleted_at')::timestamptz FROM pg_temp.ft f, pg_temp.newest_erasure e
  WHERE f.id = t.id AND e.tid = t.id AND e.undone_at IS NULL AND e.purged_at IS NULL AND (f.r->>'deleted_at') IS NOT NULL;
-- Such an account and its Endpoints hold what the newest database holds, in both modes. The deletion ended the holds, and one that the point
-- still had would refuse the purge (account_held) at every run, since nothing lifts a hold from an account that is deleting. An Endpoint that
-- the facts do not have holds nothing. The deletion also chose whether the account's statistics go with it (delete_analytics), and the worker
-- opens their purge from this column alone (P5 7.4): the point holds the column's default or the choice of an earlier time, which would purge
-- statistics the deletion keeps, or keep ones it was asked to erase. The statement on status and retention below skips these accounts,
-- so its retention rule is repeated here: an undo inside the grace brings the account back with these periods, and the point may hold
-- longer ones than the person chose before deleting it. A cleanup that is off is NULL, which least() passes over.
UPDATE ctrlz.tenants t SET admin_hold = (f.r->>'admin_hold')::boolean, delete_analytics = (f.r->>'delete_analytics')::boolean,
    raw_retention_days = CASE WHEN pg_temp.flag('closing_only') THEN least(t.raw_retention_days, (f.r->>'raw_retention_days')::int) ELSE (f.r->>'raw_retention_days')::int END,
    aggregate_retention_months = CASE WHEN pg_temp.flag('closing_only') THEN least(t.aggregate_retention_months, (f.r->>'aggregate_retention_months')::int) ELSE (f.r->>'aggregate_retention_months')::int END,
    client_cleanup_days = CASE WHEN pg_temp.flag('closing_only') THEN least(t.client_cleanup_days, (f.r->>'client_cleanup_days')::smallint) ELSE (f.r->>'client_cleanup_days')::smallint END,
    ip_cleanup_days = CASE WHEN pg_temp.flag('closing_only') THEN least(t.ip_cleanup_days, (f.r->>'ip_cleanup_days')::smallint) ELSE (f.r->>'ip_cleanup_days')::smallint END
  FROM pg_temp.ft f WHERE f.id = t.id AND t.id IN (SELECT tid FROM pg_temp.ending);
UPDATE ctrlz.endpoints e SET admin_hold = EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'endpoints'
    AND (x.r->>'tenant_id')::uuid = e.tenant_id AND (x.r->>'id')::uuid = e.id AND (x.r->>'admin_hold')::boolean)
 WHERE e.tenant_id IN (SELECT tid FROM pg_temp.ending);
-- deleting in the restored database, erasure undone in the facts: the facts' status / suspended.
UPDATE ctrlz.tenants t SET status = CASE WHEN pg_temp.flag('closing_only') THEN 'suspended' ELSE f.r->>'status' END
  FROM pg_temp.ft f, pg_temp.newest_erasure e WHERE f.id = t.id AND e.tid = t.id AND e.undone_at IS NOT NULL AND t.status = 'deleting' AND (f.r->>'status') <> 'deleting';
-- status, hold, retention: as the facts say / only a suspension or a hold is set, the stricter retention.
UPDATE ctrlz.tenants t SET
    status = CASE WHEN pg_temp.flag('closing_only') THEN (CASE WHEN f.r->>'status' = 'suspended' AND t.status = 'active' THEN 'suspended' ELSE t.status END) ELSE f.r->>'status' END,
    admin_hold = CASE WHEN pg_temp.flag('closing_only') THEN t.admin_hold OR (f.r->>'admin_hold')::boolean ELSE (f.r->>'admin_hold')::boolean END,
    raw_retention_days = CASE WHEN pg_temp.flag('closing_only') THEN least(t.raw_retention_days, (f.r->>'raw_retention_days')::int) ELSE (f.r->>'raw_retention_days')::int END,
    aggregate_retention_months = CASE WHEN pg_temp.flag('closing_only') THEN least(t.aggregate_retention_months, (f.r->>'aggregate_retention_months')::int) ELSE (f.r->>'aggregate_retention_months')::int END,
    client_cleanup_days = CASE WHEN pg_temp.flag('closing_only') THEN least(t.client_cleanup_days, (f.r->>'client_cleanup_days')::smallint) ELSE (f.r->>'client_cleanup_days')::smallint END,
    ip_cleanup_days = CASE WHEN pg_temp.flag('closing_only') THEN least(t.ip_cleanup_days, (f.r->>'ip_cleanup_days')::smallint) ELSE (f.r->>'ip_cleanup_days')::smallint END,
    delete_analytics = CASE WHEN pg_temp.flag('closing_only') THEN t.delete_analytics OR (f.r->>'delete_analytics')::boolean ELSE (f.r->>'delete_analytics')::boolean END,
    purge_seq = coalesce(greatest(t.purge_seq, (f.r->>'purge_seq')::bigint), t.purge_seq, (f.r->>'purge_seq')::bigint)
  FROM pg_temp.ft f
  WHERE f.id = t.id AND t.status <> 'deleting' AND NOT EXISTS (SELECT 1 FROM pg_temp.newest_erasure e WHERE e.tid = t.id AND e.undone_at IS NULL);
-- A tenant that the restore keeps may not become active while its phones are unsettled (migration 0139); a superuser session is not asked,
-- and the settling is done by `ctrlz restore phone`.

-- 3. Endpoints ---------------------------------------------------------------------------------------------------------------------
CREATE TEMP TABLE fe ON COMMIT DROP AS
  SELECT (x.r->>'tenant_id')::uuid AS tenant_id, (x.r->>'id')::uuid AS id, x.r AS r
    FROM pg_temp.facts x WHERE x.t = 'endpoints' AND (x.r->>'tenant_id')::uuid IN (SELECT id FROM pg_temp.ft);

-- 3a. An Endpoint that the facts do not have: hard_disabled with a random identity, rotated in step 10 (its tenant may turn it on). With
-- --undelete it stays as restored. Both modes.
CREATE TEMP TABLE ep_unknown ON COMMIT DROP AS
  SELECT e.tenant_id, e.id FROM ctrlz.endpoints e
   WHERE e.tenant_id IN (SELECT id FROM pg_temp.ft) AND NOT EXISTS (SELECT 1 FROM pg_temp.fe f WHERE f.tenant_id = e.tenant_id AND f.id = e.id) AND NOT pg_temp.flag('undelete');
UPDATE ctrlz.endpoints e SET admin_state = 'hard_disabled', resolver_id = pg_temp.rand_resolver(), doh_token_hash = CASE WHEN e.doh_token_hash IS NULL THEN NULL ELSE pg_temp.rand_hash() END
  FROM pg_temp.ep_unknown u WHERE u.tenant_id = e.tenant_id AND u.id = e.id;
SELECT pg_temp.note('endpoint_unknown', count(*)) FROM pg_temp.ep_unknown;

-- 3b. An Endpoint whose identity differs. Normal: the facts' identity, so a rotated one stays dead and devices keep the new one. Closing-only:
-- hard_disabled with a random identity. The hash is the identity of a token, so a differing hash is a differing identity.
CREATE TEMP TABLE ep_ident ON COMMIT DROP AS
  SELECT e.tenant_id, e.id, f.r FROM ctrlz.endpoints e JOIN pg_temp.fe f ON f.tenant_id = e.tenant_id AND f.id = e.id
   WHERE e.resolver_id IS DISTINCT FROM f.r->>'resolver_id'
      OR e.doh_token_hash IS DISTINCT FROM (CASE WHEN f.r->>'doh_token_hash' IS NULL THEN NULL ELSE decode(substr(f.r->>'doh_token_hash', 3), 'hex') END);
UPDATE ctrlz.endpoints e SET
    resolver_id = CASE WHEN pg_temp.flag('closing_only') THEN pg_temp.rand_resolver() ELSE i.r->>'resolver_id' END,
    doh_token_ct = CASE WHEN pg_temp.flag('closing_only') THEN e.doh_token_ct ELSE CASE WHEN i.r->>'doh_token_ct' IS NULL THEN NULL ELSE decode(substr(i.r->>'doh_token_ct', 3), 'hex') END END,
    doh_token_hash = CASE WHEN pg_temp.flag('closing_only') THEN (CASE WHEN e.doh_token_hash IS NULL THEN NULL ELSE pg_temp.rand_hash() END)
                          ELSE CASE WHEN i.r->>'doh_token_hash' IS NULL THEN NULL ELSE decode(substr(i.r->>'doh_token_hash', 3), 'hex') END END,
    admin_state = CASE WHEN pg_temp.flag('closing_only') THEN 'hard_disabled' ELSE e.admin_state END
  FROM pg_temp.ep_ident i WHERE i.tenant_id = e.tenant_id AND i.id = e.id;
SELECT pg_temp.note('endpoint_identity', count(*)) FROM pg_temp.ep_ident;

-- 3b2. The claim link of an Endpoint (D82) is a credential of its own: a link that was renewed after the point must not come back, and one
-- that was made after it must not outlive it. Normal: the facts' link (or none). Closing-only: where the link differs it is voided, since a
-- link that is back opens something and the owner presses New link.
UPDATE ctrlz.endpoints e SET
    claim_link_hash = CASE WHEN pg_temp.flag('closing_only') OR f.r->>'claim_link_hash' IS NULL THEN NULL ELSE decode(substr(f.r->>'claim_link_hash', 3), 'hex') END,
    claim_link_ct = CASE WHEN pg_temp.flag('closing_only') OR f.r->>'claim_link_hash' IS NULL THEN NULL ELSE decode(substr(f.r->>'claim_link_ct', 3), 'hex') END,
    claim_link_key = CASE WHEN pg_temp.flag('closing_only') OR f.r->>'claim_link_hash' IS NULL THEN NULL ELSE (f.r->>'claim_link_key')::smallint END,
    claim_link_at = CASE WHEN pg_temp.flag('closing_only') OR f.r->>'claim_link_hash' IS NULL THEN NULL ELSE (f.r->>'claim_link_at')::timestamptz END
  FROM pg_temp.fe f WHERE f.tenant_id = e.tenant_id AND f.id = e.id
   AND e.claim_link_hash IS DISTINCT FROM (CASE WHEN f.r->>'claim_link_hash' IS NULL THEN NULL ELSE decode(substr(f.r->>'claim_link_hash', 3), 'hex') END);

-- 3b3. An Endpoint that the facts do not have (3a, or one kept by --undelete) has no link in the newest database, so none is valid: a tenant that
-- deleted its Endpoint to end a leaked link must not get the link back with the Endpoint. The rotation of step 10 does not clear the link, and
-- the column is a credential of its own (C1-r1-7). Both modes.
UPDATE ctrlz.endpoints e SET claim_link_hash = NULL, claim_link_ct = NULL, claim_link_key = NULL, claim_link_at = NULL
 WHERE e.tenant_id IN (SELECT id FROM pg_temp.ft) AND e.claim_link_hash IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM pg_temp.fe f WHERE f.tenant_id = e.tenant_id AND f.id = e.id);

-- 3c. Status, hold and access columns: as the facts say / a suspension or hold only and the stricter value of each switch.
UPDATE ctrlz.endpoints e SET
    admin_state = CASE WHEN pg_temp.flag('closing_only')
                       THEN (CASE WHEN e.admin_state = 'enabled' AND f.r->>'admin_state' <> 'enabled' THEN f.r->>'admin_state' ELSE e.admin_state END)
                       ELSE f.r->>'admin_state' END,
    admin_hold = CASE WHEN pg_temp.flag('closing_only') THEN e.admin_hold OR (f.r->>'admin_hold')::boolean ELSE (f.r->>'admin_hold')::boolean END,
    legacy_dns = CASE WHEN pg_temp.flag('closing_only') THEN e.legacy_dns AND (f.r->>'legacy_dns')::boolean ELSE (f.r->>'legacy_dns')::boolean END,
    require_authorized_ips = CASE WHEN pg_temp.flag('closing_only') THEN e.require_authorized_ips OR (f.r->>'require_authorized_ips')::boolean ELSE (f.r->>'require_authorized_ips')::boolean END,
    authorize_secure_dns = CASE WHEN pg_temp.flag('closing_only') THEN e.authorize_secure_dns AND (f.r->>'authorize_secure_dns')::boolean ELSE (f.r->>'authorize_secure_dns')::boolean END,
    authorize_ddns = CASE WHEN pg_temp.flag('closing_only') THEN e.authorize_ddns AND (f.r->>'authorize_ddns')::boolean ELSE (f.r->>'authorize_ddns')::boolean END,
    expose_ip = CASE WHEN pg_temp.flag('closing_only') THEN e.expose_ip AND (f.r->>'expose_ip')::boolean ELSE (f.r->>'expose_ip')::boolean END,
    analytics_level = CASE WHEN pg_temp.flag('closing_only')
                           THEN (SELECT l FROM unnest(ARRAY[e.analytics_level, f.r->>'analytics_level']) l ORDER BY array_position(ARRAY['none', 'some', 'full'], l) LIMIT 1)
                           ELSE f.r->>'analytics_level' END
  FROM pg_temp.fe f WHERE f.tenant_id = e.tenant_id AND f.id = e.id;

-- 3d. Authorized addresses and DDNS hosts that the facts do not have are deleted (both modes; with --undelete they stay as restored).
-- An address of a DDNS host follows the host that the newest database names: DDNSHandOver moves addresses from one host to another and then
-- the first one is deleted, and the foreign key (NO ACTION, deferred) refuses the commit while an address still names a deleted host.
UPDATE ctrlz.authorized_ips a SET ddns_host_id = (x.r->>'ddns_host_id')::uuid
  FROM pg_temp.facts x WHERE x.t = 'authorized_ips' AND x.r ? 'ddns_host_id' AND (x.r->>'tenant_id')::uuid = a.tenant_id AND (x.r->>'id')::uuid = a.id
   AND a.ddns_host_id IS DISTINCT FROM (x.r->>'ddns_host_id')::uuid
   AND (x.r->>'ddns_host_id' IS NULL OR EXISTS (SELECT 1 FROM ctrlz.endpoint_ddns_hosts h WHERE h.tenant_id = a.tenant_id AND h.id = (x.r->>'ddns_host_id')::uuid));
-- What still names a host that the last statement of this part deletes goes with it: the newest database holds that address under a host
-- made after the point, which this database does not have, and a dynamic address without its host would stay open for ever.
WITH d AS (DELETE FROM ctrlz.authorized_ips a WHERE a.tenant_id IN (SELECT id FROM pg_temp.ft) AND NOT pg_temp.flag('undelete') AND a.ddns_host_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'endpoint_ddns_hosts' AND (x.r->>'tenant_id')::uuid = a.tenant_id AND (x.r->>'id')::uuid = a.ddns_host_id)
  RETURNING 1)
SELECT pg_temp.note('addresses_without_host', count(*)) FROM d;
DELETE FROM ctrlz.authorized_ips a WHERE a.tenant_id IN (SELECT id FROM pg_temp.ft) AND NOT pg_temp.flag('undelete')
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'authorized_ips' AND (x.r->>'tenant_id')::uuid = a.tenant_id AND (x.r->>'id')::uuid = a.id);
DELETE FROM ctrlz.endpoint_ddns_hosts d WHERE d.tenant_id IN (SELECT id FROM pg_temp.ft) AND NOT pg_temp.flag('undelete')
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'endpoint_ddns_hosts' AND (x.r->>'tenant_id')::uuid = d.tenant_id AND (x.r->>'id')::uuid = d.id);

-- 3e. The level of a client: the facts', a cleared one (NULL) included / the stricter of what the two states would record for the device.
-- A client with no level of its own is recorded at its Endpoint's (3c has already made that one the stricter of the two), so where one side
-- is NULL and the other is looser than the Endpoint, the Endpoint's is the stricter and the client is left with none of its own.
UPDATE ctrlz.clients c SET analytics_level = CASE
    WHEN NOT pg_temp.flag('closing_only') THEN x.r->>'analytics_level'
    WHEN (c.analytics_level IS NULL) <> (x.r->>'analytics_level' IS NULL)
         AND array_position(ARRAY['none', 'some', 'full'], coalesce(c.analytics_level, x.r->>'analytics_level')) > array_position(ARRAY['none', 'some', 'full'], e.analytics_level)
      THEN NULL
    ELSE (SELECT l FROM unnest(ARRAY[c.analytics_level, x.r->>'analytics_level']) l WHERE l IS NOT NULL ORDER BY array_position(ARRAY['none', 'some', 'full'], l) LIMIT 1) END
  FROM pg_temp.facts x, ctrlz.endpoints e WHERE x.t = 'clients' AND x.r ? 'analytics_level' AND (x.r->>'tenant_id')::uuid = c.tenant_id AND (x.r->>'id')::uuid = c.id
   AND e.tenant_id = c.tenant_id AND e.id = c.endpoint_id;

-- 3f. The five lock columns of a profile: as the facts say / a lock is set, none is removed.
UPDATE ctrlz.profiles p SET lock_state = x.r->>'lock_state', lock_message = x.r->>'lock_message', lock_password_hash = x.r->>'lock_password_hash',
    locked_by = (x.r->>'locked_by')::uuid, locked_at = (x.r->>'locked_at')::timestamptz
  FROM pg_temp.facts x WHERE x.t = 'profiles_locks' AND (x.r->>'tenant_id')::uuid = p.tenant_id AND (x.r->>'id')::uuid = p.id
   AND (NOT pg_temp.flag('closing_only') OR (x.r->>'lock_state' = 'locked' AND p.lock_state = 'unlocked'));

-- 4. IP claims (D148: pending_proof and grace no longer exist; the replay makes a claim `released`) ----------------------------------
-- A claim that the facts do not list (they list the ones that are not released) is released, and so is every active claim of a restore with
-- --stale-facts or --closing-only (release_stale_claims, ends.sql). Released first, because live claims may not overlap and the facts' own
-- claims are put back after.
UPDATE ctrlz.ip_claims c SET state = 'released'
 WHERE c.state <> 'released'
   AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'ip_claims' AND (x.r->>'tenant_id')::uuid = c.tenant_id AND (x.r->>'id')::uuid = c.id);
DO $$ BEGIN PERFORM pg_temp.release_stale_claims(); END $$;
SELECT pg_temp.note('claims_released', (SELECT count(*) FROM ctrlz.ip_claims WHERE state = 'released'));
-- A suspension is written before anything is made active: after a restore to a timeline that a later restore left, one claim can be active here
-- and suspended in the facts while another with its address is the reverse, and live claims may not overlap (ip_claims_no_overlap) at any row
-- of the statement below.
UPDATE ctrlz.ip_claims c SET state = 'suspended'
  FROM pg_temp.facts x WHERE x.t = 'ip_claims' AND (x.r->>'tenant_id')::uuid = c.tenant_id AND (x.r->>'id')::uuid = c.id
   AND x.r->>'state' = 'suspended' AND c.state = 'active';
-- Listed as active or suspended: the state columns as the facts say, with --closing-only only a suspension is set. The approval:
-- the facts' / cleared unless both have it.
UPDATE ctrlz.ip_claims c SET
    state = CASE WHEN pg_temp.flag('closing_only') THEN (CASE WHEN x.r->>'state' = 'suspended' THEN 'suspended' ELSE c.state END)
                 WHEN pg_temp.flag('stale') THEN (CASE WHEN x.r->>'state' = 'suspended' THEN 'suspended' ELSE 'released' END)
                 ELSE x.r->>'state' END,
    proof_method = CASE WHEN pg_temp.flag('closing_only') THEN c.proof_method ELSE x.r->>'proof_method' END,
    proven_at = CASE WHEN pg_temp.flag('closing_only') THEN c.proven_at ELSE (x.r->>'proven_at')::timestamptz END,
    displaced_at = CASE WHEN pg_temp.flag('closing_only') THEN c.displaced_at ELSE (x.r->>'displaced_at')::timestamptz END,
    approved_by_admin = CASE WHEN pg_temp.flag('closing_only') THEN c.approved_by_admin AND (x.r->>'approved_by_admin')::boolean ELSE (x.r->>'approved_by_admin')::boolean END
  FROM pg_temp.facts x WHERE x.t = 'ip_claims' AND (x.r->>'tenant_id')::uuid = c.tenant_id AND (x.r->>'id')::uuid = c.id
   AND (c.state <> 'released' OR NOT (pg_temp.flag('closing_only') OR pg_temp.flag('stale')));

-- 5. Invites, announcements, resets, counters (same in both modes) -----------------------------------------------------------------
-- An invitation that the newest database does not have was deleted after the point, and only two things delete one: the purge of an erased
-- account and the sweep of an old expired one. It goes again. Section 2 finds an erased person only through an account that the restored
-- database has; a person who registered after the point has none there, and the invitation would come back open, with their number on the
-- admin's page (T407-admin-S1). Not with --stale-facts: facts older than the restored rows say nothing about one made since.
WITH d AS (DELETE FROM ctrlz.invites i WHERE NOT pg_temp.flag('stale')
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'invites' AND (x.r->>'id')::uuid = i.id) RETURNING 1)
SELECT pg_temp.note('invites_removed', count(*)) FROM d;
UPDATE ctrlz.invites i SET used_at = coalesce(i.used_at, (x.r->>'used_at')::timestamptz), revoked_at = coalesce(i.revoked_at, (x.r->>'revoked_at')::timestamptz)
  FROM pg_temp.facts x WHERE x.t = 'invites' AND (x.r->>'id')::uuid = i.id AND ((x.r->>'used_at') IS NOT NULL OR (x.r->>'revoked_at') IS NOT NULL);
UPDATE ctrlz.announcements a SET cancelled_at = coalesce(a.cancelled_at, (x.r->>'cancelled_at')::timestamptz)
  FROM pg_temp.facts x WHERE x.t = 'announcements' AND (x.r->>'id')::uuid = a.id AND (x.r->>'cancelled_at') IS NOT NULL;
SELECT pg_temp.note('user_resets', pg_temp.put('user_resets', 'user_resets', ARRAY['tenant_id', 'id'], false,
  $w$EXISTS (SELECT 1 FROM ctrlz.users u WHERE u.tenant_id = (x.r->>'tenant_id')::uuid AND u.id = (x.r->>'user_id')::uuid)$w$));
INSERT INTO ctrlz.admin_action_days (day, kind, n) SELECT (x.r->>'day')::date, x.r->>'kind', (x.r->>'n')::int FROM pg_temp.facts x WHERE x.t = 'admin_action_days'
  ON CONFLICT (day, kind) DO UPDATE SET n = greatest(ctrlz.admin_action_days.n, EXCLUDED.n);
-- sms_counters_guard judges a new row before ON CONFLICT is looked at: it starts today, at zero or one. So the missing rows of today are made
-- first and every row is then raised. A row of yesterday that the restored database lacks stays out: its day is over and caps nothing.
INSERT INTO ctrlz.sms_counters (day, scope, key, count, cost) SELECT (x.r->>'day')::date, x.r->>'scope', x.r->>'key', 0, 0 FROM pg_temp.facts x
  WHERE x.t = 'sms_counters' AND (x.r->>'day')::date = (now() AT TIME ZONE 'Asia/Tehran')::date ON CONFLICT (day, scope, key) DO NOTHING;
UPDATE ctrlz.sms_counters c SET count = greatest(c.count, (x.r->>'count')::int), cost = greatest(c.cost, (x.r->>'cost')::numeric)
  FROM pg_temp.facts x WHERE x.t = 'sms_counters' AND c.day = (x.r->>'day')::date AND c.scope = x.r->>'scope' AND c.key = x.r->>'key';

-- 6. Users --------------------------------------------------------------------------------------------------------------------------
-- A user DIFFERS when credential_gen or the phone differs, or the facts hold a passkey or recovery code that the restored database lacks. A TOTP
-- login and a re-sealed seed move no generation, so they are no difference. The phone is asked on its own: two timelines can count the same
-- generation, and a number that stayed behind would meet the one the newest database gave to another account.
CREATE TEMP TABLE u_diff ON COMMIT DROP AS
  SELECT u.tenant_id, u.id, x.r, (x.r->>'credential_gen')::bigint AS fgen, u.credential_gen AS rgen, u.phone_e164 AS rphone
    FROM ctrlz.users u JOIN pg_temp.facts x ON x.t = 'users' AND (x.r->>'tenant_id')::uuid = u.tenant_id AND (x.r->>'id')::uuid = u.id
   WHERE u.credential_gen IS DISTINCT FROM (x.r->>'credential_gen')::bigint
      OR u.phone_e164 IS DISTINCT FROM x.r->>'phone_e164'
      OR EXISTS (SELECT 1 FROM pg_temp.facts w WHERE w.t = 'webauthn_credentials' AND (w.r->>'tenant_id')::uuid = u.tenant_id AND (w.r->>'user_id')::uuid = u.id
                 AND NOT EXISTS (SELECT 1 FROM ctrlz.webauthn_credentials c WHERE c.tenant_id = u.tenant_id AND c.id = (w.r->>'id')::uuid))
      OR EXISTS (SELECT 1 FROM pg_temp.facts w WHERE w.t = 'recovery_codes' AND (w.r->>'tenant_id')::uuid = u.tenant_id AND (w.r->>'user_id')::uuid = u.id
                 AND NOT EXISTS (SELECT 1 FROM ctrlz.recovery_codes c WHERE c.tenant_id = u.tenant_id AND c.id = (w.r->>'id')::uuid));
SELECT pg_temp.note('users_differ', count(*)) FROM pg_temp.u_diff;

-- 6a. Passkeys and recovery codes. A row that the newest database does not have was removed or replaced after the point and does not come back,
-- in either mode and whether the account differs or not: removing one passkey of several moves no credential generation. Normal: the facts' rows
-- come back, a code that was used stays so, sign_count takes the greater value. Closing-only: none is added.
WITH d AS (DELETE FROM ctrlz.webauthn_credentials c USING pg_temp.facts u
 WHERE u.t = 'users' AND (u.r->>'tenant_id')::uuid = c.tenant_id AND (u.r->>'id')::uuid = c.user_id
   AND NOT EXISTS (SELECT 1 FROM pg_temp.facts w WHERE w.t = 'webauthn_credentials' AND (w.r->>'tenant_id')::uuid = c.tenant_id AND (w.r->>'id')::uuid = c.id)
  RETURNING 1)
SELECT pg_temp.note('passkeys_removed', count(*)) FROM d;
WITH d AS (DELETE FROM ctrlz.recovery_codes c USING pg_temp.facts u
 WHERE u.t = 'users' AND (u.r->>'tenant_id')::uuid = c.tenant_id AND (u.r->>'id')::uuid = c.user_id
   AND NOT EXISTS (SELECT 1 FROM pg_temp.facts w WHERE w.t = 'recovery_codes' AND (w.r->>'tenant_id')::uuid = c.tenant_id AND (w.r->>'id')::uuid = c.id)
  RETURNING 1)
SELECT pg_temp.note('recovery_codes_removed', count(*)) FROM d;
SELECT pg_temp.note('passkeys', CASE WHEN pg_temp.flag('closing_only') THEN 0 ELSE pg_temp.put('webauthn_credentials', 'webauthn_credentials', ARRAY['tenant_id', 'id'], false,
  $w$EXISTS (SELECT 1 FROM pg_temp.u_diff d WHERE d.tenant_id = (x.r->>'tenant_id')::uuid AND d.id = (x.r->>'user_id')::uuid)$w$) END);
SELECT pg_temp.note('recovery_codes', CASE WHEN pg_temp.flag('closing_only') THEN 0 ELSE pg_temp.put('recovery_codes', 'recovery_codes', ARRAY['tenant_id', 'id'], false,
  $w$EXISTS (SELECT 1 FROM pg_temp.u_diff d WHERE d.tenant_id = (x.r->>'tenant_id')::uuid AND d.id = (x.r->>'user_id')::uuid)$w$) END);
-- A code that the facts know as used, and a passkey with a greater count, in both modes where the row exists.
UPDATE ctrlz.recovery_codes c SET used_at = coalesce(c.used_at, (w.r->>'used_at')::timestamptz)
  FROM pg_temp.facts w WHERE w.t = 'recovery_codes' AND (w.r->>'tenant_id')::uuid = c.tenant_id AND (w.r->>'id')::uuid = c.id AND (w.r->>'used_at') IS NOT NULL;
UPDATE ctrlz.webauthn_credentials c SET sign_count = greatest(c.sign_count, (w.r->>'sign_count')::bigint)
  FROM pg_temp.facts w WHERE w.t = 'webauthn_credentials' AND (w.r->>'tenant_id')::uuid = c.tenant_id AND (w.r->>'id')::uuid = c.id;

-- 6b. A phone that differs. Normal: a user that is to give up a phone gives it up first (two passes, so two users that swap numbers do not
-- meet on the unique value): the facts' number stays, the old one does not return. Closing-only: the restored number stays and the facts'
-- one goes into restore_phones, which keeps the account suspended until `ctrlz restore phone` settles it.
INSERT INTO ctrlz.restore_phones (tenant_id, user_id, phone_e164)
  SELECT d.tenant_id, d.id, d.r->>'phone_e164' FROM pg_temp.u_diff d WHERE pg_temp.flag('closing_only') AND d.r->>'phone_e164' IS DISTINCT FROM d.rphone
  ON CONFLICT DO NOTHING;
-- A user of an account that the facts do not know (made on a timeline that a later restore left) may hold the number that the newest database
-- gives to another account. The number is that account's now, so this user gives it up as well; the line names the account, which needs a
-- number set by an admin before anyone signs in to it.
WITH taken AS (
  UPDATE ctrlz.users u SET phone_e164 = '+99' || lpad((abs(hashtextextended(u.id::text, 0)) % 1000000000000)::text, 12, '0')
   WHERE NOT pg_temp.flag('closing_only')
     AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'users' AND (x.r->>'tenant_id')::uuid = u.tenant_id AND (x.r->>'id')::uuid = u.id)
     AND EXISTS (SELECT 1 FROM pg_temp.u_diff d WHERE d.r->>'phone_e164' = u.phone_e164 AND d.r->>'phone_e164' IS DISTINCT FROM d.rphone)
  RETURNING u.tenant_id)
SELECT pg_temp.note('phone_taken_over', 1, 'tenant ' || tenant_id || ': the newest database gives its number to another account; set a number for it') FROM taken;
UPDATE ctrlz.users u SET phone_e164 = '+99' || lpad((abs(hashtextextended(u.id::text, 0)) % 1000000000000)::text, 12, '0')
  FROM pg_temp.u_diff d WHERE NOT pg_temp.flag('closing_only') AND d.tenant_id = u.tenant_id AND d.id = u.id AND d.r->>'phone_e164' IS DISTINCT FROM d.rphone;

-- 6c. The credential columns. The triggers stay on; the generation is set in section 14.
UPDATE ctrlz.users u SET
    phone_e164 = CASE WHEN pg_temp.flag('closing_only') THEN u.phone_e164 ELSE d.r->>'phone_e164' END,
    phone_verified_at = CASE WHEN pg_temp.flag('closing_only') THEN u.phone_verified_at ELSE (d.r->>'phone_verified_at')::timestamptz END,
    -- closing-only: the password is removed, and with it the end of a one-time password (the CHECK users_one_time_password holds a password
    -- for every expiry)
    password_hash = CASE WHEN pg_temp.flag('closing_only') THEN NULL ELSE d.r->>'password_hash' END,
    password_changed_at = CASE WHEN pg_temp.flag('closing_only') THEN u.password_changed_at ELSE (d.r->>'password_changed_at')::timestamptz END,
    password_expires_at = CASE WHEN pg_temp.flag('closing_only') THEN NULL ELSE (d.r->>'password_expires_at')::timestamptz END,
    must_reset = CASE WHEN pg_temp.flag('closing_only') THEN u.must_reset ELSE (d.r->>'must_reset')::boolean END,
    -- the facts' TOTP seed and Enforce are taken where they have them; the restored ones stay where they have not (closing-only)
    totp_secret_ct = CASE WHEN pg_temp.flag('closing_only') AND d.r->>'totp_secret_ct' IS NULL THEN u.totp_secret_ct
                          WHEN d.r->>'totp_secret_ct' IS NULL THEN NULL ELSE decode(substr(d.r->>'totp_secret_ct', 3), 'hex') END,
    totp_enabled_at = CASE WHEN pg_temp.flag('closing_only') AND d.r->>'totp_secret_ct' IS NULL THEN u.totp_enabled_at ELSE (d.r->>'totp_enabled_at')::timestamptz END,
    totp_pending_at = CASE WHEN pg_temp.flag('closing_only') AND d.r->>'totp_secret_ct' IS NULL THEN u.totp_pending_at ELSE (d.r->>'totp_pending_at')::timestamptz END,
    totp_last_step = greatest(u.totp_last_step, (d.r->>'totp_last_step')::bigint),
    enforce_passkey = CASE WHEN pg_temp.flag('closing_only') AND NOT (d.r->>'enforce_passkey')::boolean THEN u.enforce_passkey ELSE (d.r->>'enforce_passkey')::boolean END,
    enforce_lift_at = CASE WHEN pg_temp.flag('closing_only') AND NOT (d.r->>'enforce_passkey')::boolean THEN u.enforce_lift_at ELSE (d.r->>'enforce_lift_at')::timestamptz END,
    passkey_review_at = CASE WHEN pg_temp.flag('closing_only') THEN u.passkey_review_at ELSE (d.r->>'passkey_review_at')::timestamptz END
  FROM pg_temp.u_diff d WHERE d.tenant_id = u.tenant_id AND d.id = u.id;
-- A change of number that waited at the point and was applied after it comes back open, since admin_phone_changes is no fact, while the
-- statement above gave the account the new number. Left open, the worker would end it at apply_after as cancelled_system (it was asked
-- before restored_to) and tell the person that the change was cancelled, so they would sign in with the old number. It is ended as
-- applied and dated at the earliest time it can have happened, which is what the 24 hours before an admin reset are counted from.
-- The notice and the account's audit row are written here as worker_phone_change_apply writes them: those of the newest database are no
-- facts and are gone, and they are the only record the person has that an administrator moved the number (J46-trust2-2).
-- --closing-only keeps the restored number, so there the change did not happen.
DO $$
DECLARE n bigint := 0;
BEGIN
  IF NOT pg_temp.flag('closing_only') AND to_regclass('ctrlz.admin_phone_changes') IS NOT NULL THEN
    EXECUTE $q$WITH done AS (
        UPDATE ctrlz.admin_phone_changes c SET ended_at = least(c.apply_after, now()), outcome = 'applied'
          FROM pg_temp.facts x
         WHERE c.ended_at IS NULL AND x.t = 'users' AND (x.r->>'tenant_id')::uuid = c.tenant_id AND (x.r->>'id')::uuid = c.user_id
           AND x.r->>'phone_e164' = c.new_phone_e164
        RETURNING c.tenant_id, c.id, c.user_id),
      told AS (
        INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
        SELECT d.tenant_id, 'admin_phone_changed', 'critical', '{}'::jsonb FROM done d),
      logged AS (
        INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
        SELECT d.tenant_id, NULL, 'phone.admin_change', d.user_id::text, jsonb_build_object('change_id', d.id, 'outcome', 'applied') FROM done d)
      SELECT count(*) FROM done$q$ INTO n;
  END IF;
  PERFORM pg_temp.note('phone_changes_applied', n);
END $$;
-- A user that does not differ still takes the greater TOTP step and sign counts, so a code used after the point cannot be used again.
UPDATE ctrlz.users u SET totp_last_step = greatest(u.totp_last_step, (x.r->>'totp_last_step')::bigint)
  FROM pg_temp.facts x WHERE x.t = 'users' AND (x.r->>'tenant_id')::uuid = u.tenant_id AND (x.r->>'id')::uuid = u.id
   AND NOT EXISTS (SELECT 1 FROM pg_temp.u_diff d WHERE d.tenant_id = u.tenant_id AND d.id = u.id) AND (x.r->>'totp_last_step') IS NOT NULL
   AND u.totp_last_step IS DISTINCT FROM greatest(u.totp_last_step, (x.r->>'totp_last_step')::bigint);
-- Closing-only: the account is suspended with its DNS running until an admin activates it.
UPDATE ctrlz.tenants t SET status = 'suspended' WHERE pg_temp.flag('closing_only') AND t.status = 'active' AND t.id IN (SELECT tenant_id FROM pg_temp.u_diff);
-- An account that is ending is not active, so the statement above passes it by, and an undo reads only its erasure row. The same is written
-- there: the account comes back suspended, and an admin looks at it before activating it (a number that differs waits in restore_phones,
-- which `:activate` refuses until `ctrlz restore phone` settles it). Without this the older number, maybe on a stolen SIM, would sign in.
DO $$
BEGIN
  IF pg_temp.keeps_ended() THEN
    EXECUTE $q$UPDATE ctrlz.account_erasures a SET was_suspended = true
     WHERE pg_temp.flag('closing_only') AND a.undone_at IS NULL AND a.done_at IS NULL
       AND a.tenant_id IN (SELECT tid FROM pg_temp.ending) AND a.tenant_id IN (SELECT tenant_id FROM pg_temp.u_diff)$q$;
  ELSE
    INSERT INTO pg_temp.unmarked
      SELECT tid FROM pg_temp.ending WHERE pg_temp.flag('closing_only') AND tid IN (SELECT tenant_id FROM pg_temp.u_diff)
      ON CONFLICT DO NOTHING;
  END IF;
END $$;
-- The run prints what it left out, one line an account, so that the operator does not take an undo of it for a way back to what it was.
SELECT pg_temp.note('erasure_unmarked', 1, 'tenant ' || tid || ': this release does not record what a deletion ended, so an undo brings the account back active and with no hold; check it and suspend or hold it again after an undo')
  FROM pg_temp.unmarked ORDER BY tid;

-- restore_phones: rows as the facts have them / rows are only added (a tenant with one stays suspended; migration 0139 refuses `active`).
SELECT pg_temp.note('restore_phones', pg_temp.put('restore_phones', 'restore_phones', ARRAY['tenant_id', 'user_id', 'phone_e164'], false,
  $w$EXISTS (SELECT 1 FROM ctrlz.users u WHERE u.tenant_id = (x.r->>'tenant_id')::uuid AND u.id = (x.r->>'user_id')::uuid)$w$));
-- A kept number that the facts no longer have was settled after the point. In a normal replay it goes, or an account the newest database holds as
-- active would have a number that still waits to be settled.
WITH d AS (DELETE FROM ctrlz.restore_phones r WHERE NOT pg_temp.flag('closing_only') AND r.tenant_id IN (SELECT id FROM pg_temp.ft)
   AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'restore_phones' AND (x.r->>'tenant_id')::uuid = r.tenant_id
                     AND (x.r->>'user_id')::uuid = r.user_id AND x.r->>'phone_e164' = r.phone_e164)
  RETURNING 1)
SELECT pg_temp.note('restore_phones_settled', count(*)) FROM d;

-- 7. Admins -------------------------------------------------------------------------------------------------------------------------
-- An admin that differs or that the facts do not have. Normal: the facts' values; an admin they show disabled, or do not have, is disabled.
-- Closing-only: the password becomes an expired one-time one, so only `ctrlz-admin reset-totp` on the console opens the account; disabled as
-- at the left.
CREATE TEMP TABLE a_diff ON COMMIT DROP AS
  SELECT a.id, x.r FROM ctrlz.admin_users a LEFT JOIN pg_temp.facts x ON x.t = 'admin_users' AND (x.r->>'id')::uuid = a.id
   WHERE x.r IS NULL OR a.credential_gen IS DISTINCT FROM (x.r->>'credential_gen')::bigint;
UPDATE ctrlz.admin_users a SET
    disabled_at = CASE WHEN d.r IS NULL OR (d.r->>'disabled_at') IS NOT NULL THEN coalesce(a.disabled_at, (d.r->>'disabled_at')::timestamptz, now()) ELSE a.disabled_at END,
    password_hash = CASE WHEN d.r IS NULL OR pg_temp.flag('closing_only') THEN a.password_hash ELSE d.r->>'password_hash' END,
    password_changed_at = CASE WHEN d.r IS NULL OR pg_temp.flag('closing_only') THEN a.password_changed_at ELSE (d.r->>'password_changed_at')::timestamptz END,
    password_expires_at = CASE WHEN pg_temp.flag('closing_only') THEN now() - interval '1 second' WHEN d.r IS NULL THEN a.password_expires_at ELSE (d.r->>'password_expires_at')::timestamptz END,
    must_change_password = CASE WHEN pg_temp.flag('closing_only') THEN true WHEN d.r IS NULL THEN a.must_change_password ELSE (d.r->>'must_change_password')::boolean END,
    totp_secret_ct = CASE WHEN d.r IS NULL OR pg_temp.flag('closing_only') THEN a.totp_secret_ct WHEN d.r->>'totp_secret_ct' IS NULL THEN NULL ELSE decode(substr(d.r->>'totp_secret_ct', 3), 'hex') END,
    totp_enabled_at = CASE WHEN d.r IS NULL OR pg_temp.flag('closing_only') THEN a.totp_enabled_at ELSE (d.r->>'totp_enabled_at')::timestamptz END,
    totp_last_step = greatest(a.totp_last_step, (d.r->>'totp_last_step')::bigint)
  FROM pg_temp.a_diff d WHERE d.id = a.id;
SELECT pg_temp.note('admins_differ', count(*)) FROM pg_temp.a_diff;
-- An admin that the facts show disabled but the restored row does not differ in generation stays disabled too.
UPDATE ctrlz.admin_users a SET disabled_at = coalesce(a.disabled_at, (x.r->>'disabled_at')::timestamptz)
  FROM pg_temp.facts x WHERE x.t = 'admin_users' AND (x.r->>'id')::uuid = a.id AND (x.r->>'disabled_at') IS NOT NULL AND a.disabled_at IS NULL;
-- No admin is made by the replay, so a facts row that names an admin made after the point is written without the name, as the schema itself
-- does when an admin is deleted (ON DELETE SET NULL on each of these keys). It stands before sections 9, 10 and 12, which write the rows.
WITH u AS (
  UPDATE pg_temp.facts x SET r = jsonb_set(x.r, ARRAY[m.col], 'null')
    FROM (VALUES ('node_bundle_wants', 'created_by'), ('certificate_revocations', 'requested_by'), ('acme_accounts', 'accepted_by'),
                 ('catalog_revisions_rejected', 'decided_by'), ('catalog_overrides_lists', 'created_by'),
                 ('catalog_overrides_service', 'created_by'), ('catalog_overrides_domains', 'created_by')) m(f, col)
   WHERE x.t = m.f AND x.r->>m.col IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ctrlz.admin_users a WHERE a.id = (x.r->>m.col)::uuid)
  RETURNING 1)
SELECT pg_temp.note('admin_unknown', count(*), 'rows name an admin that this database does not have: they are kept without the name') FROM u HAVING count(*) > 0;

-- 8. API tokens and links ---------------------------------------------------------------------------------------------------------
-- A token, share link or download link that is not live in the facts is revoked or deleted (both modes).
UPDATE ctrlz.api_tokens t SET revoked_at = now() WHERE t.revoked_at IS NULL AND t.tenant_id IN (SELECT id FROM pg_temp.ft)
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'api_tokens' AND (x.r->>'tenant_id')::uuid = t.tenant_id AND (x.r->>'id')::uuid = t.id);
UPDATE ctrlz.setup_share_tokens t SET revoked_at = now() WHERE t.revoked_at IS NULL AND t.tenant_id IN (SELECT id FROM pg_temp.ft)
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'setup_share_tokens' AND (x.r->>'tenant_id')::uuid = t.tenant_id AND (x.r->>'id')::uuid = t.id);
DELETE FROM ctrlz.profile_download_tokens t WHERE t.tenant_id IN (SELECT id FROM pg_temp.ft)
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'profile_download_tokens' AND (x.r->>'tenant_id')::uuid = t.tenant_id AND (x.r->>'id')::uuid = t.id);
-- A link that stays live keeps the greater use count of the two: an older count would let it be opened more often than it was meant to be.
UPDATE ctrlz.setup_share_tokens t SET uses = greatest(t.uses, (x.r->>'uses')::int)
  FROM pg_temp.facts x WHERE x.t = 'setup_share_tokens' AND x.r ? 'uses' AND (x.r->>'tenant_id')::uuid = t.tenant_id AND (x.r->>'id')::uuid = t.id;
UPDATE ctrlz.profile_download_tokens t SET uses = greatest(t.uses, (x.r->>'uses')::int)
  FROM pg_temp.facts x WHERE x.t = 'profile_download_tokens' AND x.r ? 'uses' AND (x.r->>'tenant_id')::uuid = t.tenant_id AND (x.r->>'id')::uuid = t.id;
-- allowed_ips and expires_at of a live token: the facts' / the earlier end and the entries that both lists have (an empty list stands for all);
-- a token with none left is revoked. A facts row without the key keeps the restored list (it is not an empty list, which would be any address).
UPDATE ctrlz.api_tokens t SET
    allowed_ips = CASE WHEN NOT x.r ? 'allowed_ips' THEN t.allowed_ips
                       WHEN pg_temp.flag('closing_only')
                       THEN (CASE WHEN cardinality(t.allowed_ips) = 0 THEN pg_temp.jcidrs(x.r->'allowed_ips')
                                  WHEN cardinality(pg_temp.jcidrs(x.r->'allowed_ips')) = 0 THEN t.allowed_ips
                                  ELSE coalesce((SELECT array_agg(a) FROM unnest(t.allowed_ips) a WHERE a = ANY (pg_temp.jcidrs(x.r->'allowed_ips'))), '{}'::cidr[]) END)
                       ELSE pg_temp.jcidrs(x.r->'allowed_ips') END,
    expires_at = CASE WHEN pg_temp.flag('closing_only') THEN least(t.expires_at, (x.r->>'expires_at')::timestamptz) ELSE (x.r->>'expires_at')::timestamptz END
  FROM pg_temp.facts x WHERE x.t = 'api_tokens' AND (x.r->>'tenant_id')::uuid = t.tenant_id AND (x.r->>'id')::uuid = t.id AND t.revoked_at IS NULL;
UPDATE ctrlz.api_tokens t SET revoked_at = now()
 WHERE pg_temp.flag('closing_only') AND t.revoked_at IS NULL AND cardinality(t.allowed_ips) = 0
   AND EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'api_tokens' AND (x.r->>'tenant_id')::uuid = t.tenant_id AND (x.r->>'id')::uuid = t.id AND CASE WHEN x.r ? 'allowed_ips' THEN cardinality(pg_temp.jcidrs(x.r->'allowed_ips')) > 0 ELSE false END
               AND t.allowed_ips = '{}');

-- 9. Machines (nodes, pairs, upstreams, rules, retired SPKIs, bundles, wants) --------------------------------------------------------
-- Normal: rows as the facts have them, nodes enrolled after the point included, because the machines, their addresses and who owns them
-- are real. Closing-only: a revoked or removed node, a hold and proxy_blocked hold; every other difference is printed and the operator
-- types `facts` or `restored` for all of them (p.machines_answer).
CREATE TEMP TABLE m_diff ON COMMIT DROP AS
  SELECT coalesce(n.id, (x.r->>'id')::uuid) AS id, n.status AS rstatus, x.r->>'status' AS fstatus
    FROM ctrlz.nodes n FULL JOIN (SELECT r FROM pg_temp.facts WHERE t = 'nodes') x ON (x.r->>'id')::uuid = n.id
   WHERE n.id IS NULL OR x.r IS NULL
      OR pg_temp.shared(to_jsonb(n), x.r) - ARRAY['updated_at', 'last_heartbeat_at', 'applied_seq', 'version_info', 'cert_serial', 'prev_cert_serial']
         IS DISTINCT FROM pg_temp.shared(x.r, to_jsonb(n)) - ARRAY['updated_at', 'last_heartbeat_at', 'applied_seq', 'version_info', 'cert_serial', 'prev_cert_serial'];
SELECT pg_temp.note('machines_differ', count(*)) FROM pg_temp.m_diff;
-- The set of machines that the replay writes: all in normal mode, the closing ones in closing-only, and after a typed `facts` all.
CREATE FUNCTION pg_temp.machines_all() RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT NOT pg_temp.flag('closing_only') OR coalesce((SELECT v = 'facts' FROM pg_temp.p WHERE k = 'machines_answer'), false) $$;

-- A node `pending` here and `revoked` in the facts goes through `active` in two updates: nodes_revoked_terminal allows no other way.
UPDATE ctrlz.nodes n SET status = 'active' FROM pg_temp.facts x
 WHERE x.t = 'nodes' AND (x.r->>'id')::uuid = n.id AND n.status = 'pending' AND x.r->>'status' = 'revoked';
-- Rows that the facts do not have go before any row is written. There are four node slots, and a node enrolled after the point may hold the one of
-- a node removed after it, so writing it first would meet nodes.slot and fail the whole replay. A pair that names a node that goes, goes with it
-- (and is written again below when the facts have it under the same id), and the global pair lets go of it first.
CREATE TEMP TABLE pair_gone ON COMMIT DROP AS
  SELECT p.id FROM ctrlz.node_pairs p WHERE pg_temp.machines_all()
     AND (NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'node_pairs' AND (x.r->>'id')::uuid = p.id)
       OR NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'nodes' AND (x.r->>'id')::uuid = p.primary_node_id)
       OR NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'nodes' AND (x.r->>'id')::uuid = p.fallback_node_id));
UPDATE ctrlz.public_settings SET global_pair_id = NULL WHERE global_pair_id IN (SELECT id FROM pg_temp.pair_gone);
DELETE FROM ctrlz.node_pairs WHERE id IN (SELECT id FROM pg_temp.pair_gone);
DELETE FROM ctrlz.node_upstreams u WHERE pg_temp.machines_all() AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'node_upstreams' AND (x.r->>'id')::uuid = u.id);
DELETE FROM ctrlz.node_resolver_rules u WHERE pg_temp.machines_all() AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'node_resolver_rules' AND (x.r->>'id')::uuid = u.id);
-- A node that the facts lack is removed; its SPKI goes into node_spki_retired by the trigger node_spki_retire_on_delete.
DELETE FROM ctrlz.nodes n WHERE pg_temp.machines_all() AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'nodes' AND (x.r->>'id')::uuid = n.id);
-- A restore to a timeline that a later restore left can meet a node that is further on than the newest database has it: the status moves only
-- from pending to active to revoked (nodes_revoked_terminal) and xray_rev only forward (nodes_xray_rev_forward), so the facts' row is raised to
-- what the restored one holds. A node that was approved or revoked only on the left timeline ends revoked: the newest database does not hold
-- that approval, and no key of the node is trusted on the strength of it.
WITH u AS (
  UPDATE pg_temp.facts x SET r = jsonb_set(x.r, '{status}', '"revoked"')
    FROM ctrlz.nodes n
   WHERE pg_temp.machines_all() AND x.t = 'nodes' AND (x.r->>'id')::uuid = n.id AND x.r->>'status' <> 'revoked'
     AND (n.status = 'revoked' OR (n.status = 'active' AND x.r->>'status' = 'pending'))
  RETURNING n.id)
SELECT pg_temp.note('node_kept_revoked', 1, 'node ' || id || ': approved or revoked only on a timeline that a later restore left, so it is revoked; enroll it again if it is yours') FROM u;
UPDATE pg_temp.facts x SET r = jsonb_set(x.r, '{xray_rev}', to_jsonb(n.xray_rev))
  FROM ctrlz.nodes n WHERE pg_temp.machines_all() AND x.t = 'nodes' AND (x.r->>'id')::uuid = n.id AND n.xray_rev > (x.r->>'xray_rev')::bigint;
SELECT pg_temp.note('nodes', CASE WHEN pg_temp.machines_all() THEN pg_temp.put('nodes', 'nodes', ARRAY['id'], true) ELSE 0 END);
-- Closing-only without `facts`: a revoked node, a hold and proxy_blocked.
UPDATE ctrlz.nodes n SET status = CASE WHEN x.r->>'status' = 'revoked' AND n.status <> 'revoked' THEN 'revoked' ELSE n.status END,
    dns_hold = n.dns_hold OR (x.r->>'dns_hold')::boolean, role_held = n.role_held OR (x.r->>'role_held')::boolean, proxy_blocked = n.proxy_blocked OR (x.r->>'proxy_blocked')::boolean
  FROM pg_temp.facts x WHERE pg_temp.flag('closing_only') AND NOT pg_temp.machines_all() AND x.t = 'nodes' AND (x.r->>'id')::uuid = n.id;
-- Closing-only without `facts`: a node that the facts lack was removed after the point. A removal ended something, so it holds whatever the
-- typed answer is (C1-r1-5): the node is revoked and not deleted, since a pair and the global pair still name it and a revoked node stays in the
-- pair tables with an empty key; the trigger node_spki_retire_on_revoke puts its key into node_spki_retired. Without this the row comes back
-- `active` and the NULL serials below let any certificate with its key in. A pending node goes through `active` first (nodes_revoked_terminal).
UPDATE ctrlz.nodes n SET status = 'active'
 WHERE pg_temp.flag('closing_only') AND NOT pg_temp.machines_all() AND n.status = 'pending'
   AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'nodes' AND (x.r->>'id')::uuid = n.id);
WITH r AS (UPDATE ctrlz.nodes n SET status = 'revoked'
 WHERE pg_temp.flag('closing_only') AND NOT pg_temp.machines_all() AND n.status = 'active'
   AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'nodes' AND (x.r->>'id')::uuid = n.id) RETURNING 1)
SELECT pg_temp.note('node_removed_stays_revoked', count(*)) FROM r;
SELECT pg_temp.note('pairs', CASE WHEN pg_temp.machines_all() THEN pg_temp.put('node_pairs', 'node_pairs', ARRAY['id'], true) ELSE 0 END);
UPDATE ctrlz.public_settings s SET global_pair_id = (x.r->>'global_pair_id')::uuid
  FROM pg_temp.facts x WHERE pg_temp.machines_all() AND x.t = 'public_settings' AND s.global_pair_id IS DISTINCT FROM (x.r->>'global_pair_id')::uuid;
-- A location made after the point is not in this database and is no fact. Its upstream is written without it, which is what the schema does with a
-- location that is deleted (ON DELETE SET NULL): the node then asks that resolver directly.
WITH u AS (UPDATE pg_temp.facts x SET r = jsonb_set(x.r, '{via_location_id}', 'null')
   WHERE pg_temp.machines_all() AND x.t = 'node_upstreams' AND x.r->>'via_location_id' IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM ctrlz.locations l WHERE l.id = (x.r->>'via_location_id')::uuid)
  RETURNING 1)
SELECT pg_temp.note('upstream_without_location', count(*), 'a resolver went through a location that this database does not have: it is asked directly until the location is made and chosen again')
  FROM u HAVING count(*) > 0;
-- One upstream holds a place (UNIQUE node_id, group_name, position) and the rows are written one at a time, so two that changed places after the point
-- would meet. The rows leave their places first, as the application's own write does.
UPDATE ctrlz.node_upstreams SET position = position + 100000 WHERE pg_temp.machines_all();
SELECT pg_temp.note('upstreams', CASE WHEN pg_temp.machines_all() THEN pg_temp.put('node_upstreams', 'node_upstreams', ARRAY['id'], true) ELSE 0 END);
SELECT pg_temp.note('resolver_rules', CASE WHEN pg_temp.machines_all() THEN pg_temp.put('node_resolver_rules', 'node_resolver_rules', ARRAY['id'], true) ELSE 0 END);
SELECT pg_temp.note('spki_retired', pg_temp.put('node_spki_retired', 'node_spki_retired', ARRAY['spki_sha256'], false));
-- A kind has one active and one previous version, and a version one row (two unique indexes and a constraint), so a bundle activated or uploaded
-- again after the point would meet the restored rows. A restored row of a version that the facts hold under another id goes, and the others leave
-- `active` and `previous` before the facts' rows are written.
DELETE FROM ctrlz.bundles b WHERE EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'bundles' AND x.r->>'kind' = b.kind
    AND x.r->>'version' = b.version::text AND (x.r->>'id')::uuid <> b.id);
UPDATE ctrlz.bundles SET state = 'staged' WHERE state IN ('active', 'previous') AND EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'bundles');
SELECT pg_temp.note('bundles', pg_temp.put('bundles', 'bundles', ARRAY['id'], true));
-- A pin that was cleared after the point goes. One of a node that this database does not have (enrolled after the point, in a closing-only run
-- that was not told `facts`) has no node to hold it.
DELETE FROM ctrlz.node_bundle_wants w WHERE NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'node_bundle_wants'
    AND (x.r->>'node_id')::uuid = w.node_id AND x.r->>'kind' = w.kind);
SELECT pg_temp.note('bundle_wants', pg_temp.put('node_bundle_wants', 'node_bundle_wants', ARRAY['node_id', 'kind'], true,
  $w$EXISTS (SELECT 1 FROM ctrlz.nodes n WHERE n.id = (x.r->>'node_id')::uuid)$w$));
-- A pair or an address that differed is queued for the compiler; so is a change of the set of nodes (P4b 6.3). The log restart of 9.8 rebuilds
-- every tenant anyway; these keep the jobs of the pair and location machinery in step.
INSERT INTO ctrlz.admin_jobs (kind, params, state) SELECT 'pair_change', '{}', 'queued' WHERE EXISTS (SELECT 1 FROM pg_temp.m_diff) ON CONFLICT DO NOTHING;
INSERT INTO ctrlz.admin_jobs (kind, params, state) SELECT 'locations_changed', '{}', 'queued' WHERE EXISTS (SELECT 1 FROM pg_temp.m_diff) ON CONFLICT DO NOTHING;
-- An advertised address keeps the role it has had (nodes_address_role, checked at the commit), and the restored database may remember a role
-- that the newest one never gave: a timeline that a later restore left, or the address of a node deleted above. The newest nodes are the
-- machines as they are, so what contradicts them is forgotten.
WITH d AS (
  DELETE FROM ctrlz.node_addresses_retired r
   WHERE pg_temp.machines_all() AND EXISTS (SELECT 1 FROM pg_temp.facts x,
           LATERAL (VALUES ('dns', x.r->>'dns_advertised_ip'), ('proxy', x.r->>'proxy_advertised_ip'), ('free', x.r->>'free_advertised_ip')) v(role, addr)
           WHERE x.t = 'nodes' AND v.addr::inet = r.address AND v.role <> r.role)
  RETURNING 1)
SELECT pg_temp.note('address_roles_forgotten', count(*)) FROM d;
-- Step 8 of 9.6: the serials of the restored moment would lock out every node that renewed since (P4 4.4): NULL, so the hub renews, not refuses.
UPDATE ctrlz.nodes SET cert_serial = NULL, prev_cert_serial = NULL WHERE status = 'active';

-- 10. Certificates, domain, ACME, switches ---------------------------------------------------------------------------------------------
-- Every certificate row is first retired (one active row an issue_slot, P6 3.2 item 5), then written as the facts have them; a row they do
-- not have stays retired, so a key replaced after a compromise does not come back and the one in use is not lost.
UPDATE ctrlz.certificates SET state = 'retired' WHERE state IN ('active', 'pending');
SELECT pg_temp.note('certificates', pg_temp.put('certificates', 'certificates', ARRAY['id'], true));
SELECT pg_temp.note('certificate_revocations', pg_temp.put('certificate_revocations', 'certificate_revocations', ARRAY['certificate_id'], true,
  $w$EXISTS (SELECT 1 FROM ctrlz.certificates c WHERE c.id = (x.r->>'certificate_id')::uuid)$w$));
-- Domain and WebAuthn: the facts' / printed with one typed `facts` or `restored`; domain_change is queued when the zone differed.
CREATE TEMP TABLE dom_diff ON COMMIT DROP AS
  SELECT 1 AS one FROM ctrlz.domain_settings d, pg_temp.facts x WHERE x.t = 'domain_settings' AND d.dns_zone IS DISTINCT FROM x.r->>'dns_zone';
SELECT pg_temp.note('domain_zone_differs', count(*)) FROM pg_temp.dom_diff;
SELECT pg_temp.note('domain_settings', CASE WHEN pg_temp.flag('closing_only') AND coalesce((SELECT v <> 'facts' FROM pg_temp.p WHERE k = 'domain_answer'), true) THEN 0
                                           ELSE pg_temp.put('domain_settings', 'domain_settings', ARRAY['singleton'], true) END);
SELECT pg_temp.note('webauthn_config', CASE WHEN pg_temp.flag('closing_only') AND coalesce((SELECT v <> 'facts' FROM pg_temp.p WHERE k = 'domain_answer'), true) THEN 0
                                           ELSE pg_temp.put('webauthn_config', 'webauthn_config', ARRAY['singleton'], true) END);
INSERT INTO ctrlz.admin_jobs (kind, params, state) SELECT 'domain_change', '{}', 'queued' WHERE EXISTS (SELECT 1 FROM pg_temp.dom_diff) ON CONFLICT DO NOTHING;
-- ACME accounts as the facts have them (a deactivation asked for or done holds); closing-only: a `ready` row that differs gets
-- deactivate_requested_at. Which rows differed is read before the facts' rows are written, and the request is written after them: the facts' row
-- has none, and writing it would take the request away again.
CREATE TEMP TABLE acme_diff ON COMMIT DROP AS
  SELECT a.ca FROM ctrlz.acme_accounts a JOIN pg_temp.facts x ON x.t = 'acme_accounts' AND x.r->>'ca' = a.ca
   WHERE pg_temp.flag('closing_only') AND a.state = 'ready' AND (x.r->>'kid_url' IS DISTINCT FROM a.kid_url OR x.r->>'state' IS DISTINCT FROM a.state);
SELECT pg_temp.note('acme_accounts', pg_temp.put('acme_accounts', 'acme_accounts', ARRAY['ca'], true));
UPDATE ctrlz.acme_accounts SET deactivate_requested_at = coalesce(deactivate_requested_at, now()) WHERE ca IN (SELECT ca FROM pg_temp.acme_diff);
-- Switches: the more closed of the two values (both modes).
UPDATE ctrlz.acme_settings s SET enabled = s.enabled AND (x.r->>'enabled')::boolean, auto_panel = s.auto_panel AND (x.r->>'auto_panel')::boolean, auto_admin = s.auto_admin AND (x.r->>'auto_admin')::boolean
  FROM pg_temp.facts x WHERE x.t = 'acme_settings';
UPDATE ctrlz.catalog_sources s SET enabled = s.enabled AND (x.r->>'enabled')::boolean FROM pg_temp.facts x WHERE x.t = 'catalog_sources' AND x.r->>'id' = s.id AND s.id <> 'base';
UPDATE ctrlz.update_status s SET enabled = s.enabled AND (x.r->>'enabled')::boolean FROM pg_temp.facts x WHERE x.t = 'update_status' AND x.r->>'class' = s.class;
-- Free DNS switch and cap, registration mode: the owner's newest word / the more closed of the two.
UPDATE ctrlz.free_dns_settings s SET enabled = CASE WHEN pg_temp.flag('closing_only') THEN s.enabled AND (x.r->>'enabled')::boolean ELSE (x.r->>'enabled')::boolean END,
    qps = CASE WHEN pg_temp.flag('closing_only') THEN least(s.qps, (x.r->>'qps')::int) ELSE (x.r->>'qps')::int END
  FROM pg_temp.facts x WHERE x.t = 'free_dns_settings';
UPDATE ctrlz.system_settings s SET registration_mode = CASE WHEN pg_temp.flag('closing_only')
      THEN (SELECT m FROM unnest(ARRAY[s.registration_mode, x.r->>'registration_mode']) m ORDER BY array_position(ARRAY['closed', 'invite', 'open'], m) NULLS LAST LIMIT 1)
      ELSE x.r->>'registration_mode' END
  FROM pg_temp.facts x WHERE x.t = 'system_settings';
-- The SMS caps: the facts' / the lower caps.
UPDATE ctrlz.system_settings s SET
    otp_cap_phone = CASE WHEN pg_temp.flag('closing_only') THEN least(s.otp_cap_phone, (x.r->>'otp_cap_phone')::int) ELSE (x.r->>'otp_cap_phone')::int END,
    otp_cap_phone_net = CASE WHEN pg_temp.flag('closing_only') THEN least(s.otp_cap_phone_net, (x.r->>'otp_cap_phone_net')::int) ELSE (x.r->>'otp_cap_phone_net')::int END,
    otp_cap_ip = CASE WHEN pg_temp.flag('closing_only') THEN least(s.otp_cap_ip, (x.r->>'otp_cap_ip')::int) ELSE (x.r->>'otp_cap_ip')::int END,
    otp_cap_net24 = CASE WHEN pg_temp.flag('closing_only') THEN least(s.otp_cap_net24, (x.r->>'otp_cap_net24')::int) ELSE (x.r->>'otp_cap_net24')::int END,
    otp_cap_phone_trusted = CASE WHEN pg_temp.flag('closing_only') THEN least(s.otp_cap_phone_trusted, (x.r->>'otp_cap_phone_trusted')::int) ELSE (x.r->>'otp_cap_phone_trusted')::int END,
    otp_cap_net48 = CASE WHEN pg_temp.flag('closing_only') THEN least(s.otp_cap_net48, (x.r->>'otp_cap_net48')::int) ELSE (x.r->>'otp_cap_net48')::int END,
    otp_cap_global = CASE WHEN pg_temp.flag('closing_only') THEN least(s.otp_cap_global, (x.r->>'otp_cap_global')::int) ELSE (x.r->>'otp_cap_global')::int END,
    sms_outbox_cap_daily = CASE WHEN pg_temp.flag('closing_only') THEN least(s.sms_outbox_cap_daily, (x.r->>'sms_outbox_cap_daily')::int) ELSE (x.r->>'sms_outbox_cap_daily')::int END,
    -- the stricter of a wait is the longer one, of the soft limit the lower one; a cost cap that is off is NULL, which least() passes over
    otp_cooldown_s = CASE WHEN pg_temp.flag('closing_only') THEN greatest(s.otp_cooldown_s, (x.r->>'otp_cooldown_s')::int) ELSE (x.r->>'otp_cooldown_s')::int END,
    otp_soft_pct = CASE WHEN pg_temp.flag('closing_only') THEN least(s.otp_soft_pct, (x.r->>'otp_soft_pct')::int) ELSE (x.r->>'otp_soft_pct')::int END,
    sms_cost_cap_daily = CASE WHEN pg_temp.flag('closing_only') THEN least(s.sms_cost_cap_daily, (x.r->>'sms_cost_cap_daily')::numeric) ELSE (x.r->>'sms_cost_cap_daily')::numeric END
  FROM pg_temp.facts x WHERE x.t = 'system_settings';

-- 11. SMS gateways and templates -------------------------------------------------------------------------------------------------------
-- As the facts say, so an account that was taken over carries no code again. Closing-only: a gateway whose credentials or role differ
-- becomes disabled and loses its pending pair until an admin sets the routing or enters credentials the console confirms.
-- A provider has one gateway (sms_gateways_provider_uq), and one made again on the newest timeline has another id. Its credentials are sealed to
-- that id, so the restored row cannot take them and goes, with its templates and queue, before the facts' row is written. Closing-only writes
-- no gateway, and there the other id is a difference like any other: the restored gateway is disabled.
DELETE FROM ctrlz.sms_gateways g WHERE NOT pg_temp.flag('closing_only')
  AND EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'sms_gateways' AND x.r->>'provider' = g.provider AND (x.r->>'id')::uuid <> g.id);
CREATE TEMP TABLE gw_diff ON COMMIT DROP AS
  SELECT g.id FROM ctrlz.sms_gateways g JOIN pg_temp.facts x ON x.t = 'sms_gateways' AND x.r->>'provider' = g.provider
   WHERE (x.r->>'id')::uuid <> g.id
      OR g.credentials_ct IS DISTINCT FROM (CASE WHEN x.r->>'credentials_ct' IS NULL THEN NULL ELSE decode(substr(x.r->>'credentials_ct', 3), 'hex') END)
      OR g.role IS DISTINCT FROM x.r->>'role';
SELECT pg_temp.note('gateways_differ', count(*)) FROM pg_temp.gw_diff;
-- One gateway holds a role (sms_gateways_role_uq) and the rows are written one at a time, so two that changed roles after the point would meet.
UPDATE ctrlz.sms_gateways SET role = 'disabled' WHERE NOT pg_temp.flag('closing_only') AND role <> 'disabled'
  AND EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'sms_gateways');
SELECT pg_temp.note('sms_gateways', CASE WHEN pg_temp.flag('closing_only') THEN 0 ELSE pg_temp.put('sms_gateways', 'sms_gateways', ARRAY['id'], true) END);
UPDATE ctrlz.sms_gateways g SET role = 'disabled', credentials_pending_ct = NULL, pending_hint = NULL FROM pg_temp.gw_diff d WHERE pg_temp.flag('closing_only') AND d.id = g.id;
SELECT pg_temp.note('sms_templates', pg_temp.put('sms_provider_templates', 'sms_provider_templates', ARRAY['gateway_id', 'key', 'locale'], true,
  $w$EXISTS (SELECT 1 FROM ctrlz.sms_gateways g WHERE g.id = (x.r->>'gateway_id')::uuid)$w$));

-- 12. Catalogue: rejected revisions, lists ----------------------------------------------------------------------------------------------
-- A rejected revision: the restored row of that source and hash becomes rejected, or the row is inserted. The sources whose accepted revision is
-- rejected so are noted first.
CREATE TEMP TABLE rev_lost ON COMMIT DROP AS
  SELECT c.source_id FROM ctrlz.catalog_revisions c JOIN pg_temp.facts x ON x.t = 'catalog_revisions_rejected'
     AND c.source_id = x.r->>'source_id' AND c.sha256 = decode(substr(x.r->>'sha256', 3), 'hex')
   WHERE c.state = 'accepted';
UPDATE ctrlz.catalog_revisions c SET state = 'rejected' FROM pg_temp.facts x
 WHERE x.t = 'catalog_revisions_rejected' AND c.source_id = x.r->>'source_id' AND c.sha256 = decode(substr(x.r->>'sha256', 3), 'hex') AND c.state <> 'rejected';
INSERT INTO ctrlz.catalog_revisions (id, source_id, sha256, upstream_version, upstream_time, bytes, counts, origin, state, reasons, sample, licence_text, body, fetched_at, decided_by, decided_at)
  SELECT (r).* FROM (SELECT jsonb_populate_record(NULL::ctrlz.catalog_revisions, x.r) AS r FROM pg_temp.facts x WHERE x.t = 'catalog_revisions_rejected') s
   WHERE NOT EXISTS (SELECT 1 FROM ctrlz.catalog_revisions c WHERE c.source_id = (s.r).source_id AND c.sha256 = (s.r).sha256)
     AND EXISTS (SELECT 1 FROM ctrlz.catalog_sources o WHERE o.id = (s.r).source_id);
-- Where the rejected one was the accepted one, the source's newest `previous` revision takes its place, as a restore of the catalogue does it
-- (P6 6.5; 10.1 for geoip, whose three rows are made active with it, so only a revision that still has them counts). Without one the source goes
-- off. The base cannot go off (catalog_sources_base_enabled): it has no accepted revision until an import or a person gives it one.
CREATE TEMP TABLE rev_back ON COMMIT DROP AS
  SELECT DISTINCT ON (c.source_id) c.source_id, c.id FROM ctrlz.catalog_revisions c
   WHERE c.source_id IN (SELECT source_id FROM pg_temp.rev_lost) AND c.state = 'previous'
     AND (c.source_id <> 'dbip' OR (SELECT count(DISTINCT g.kind) FROM ctrlz.geoip_versions g WHERE g.revision_id = c.id) = 3)
   ORDER BY c.source_id, c.fetched_at DESC, c.id DESC;
UPDATE ctrlz.catalog_revisions c SET state = 'accepted' FROM pg_temp.rev_back b WHERE b.id = c.id;
UPDATE ctrlz.geoip_versions SET active = false WHERE active AND EXISTS (SELECT 1 FROM pg_temp.rev_back WHERE source_id = 'dbip');
UPDATE ctrlz.geoip_versions g SET active = true WHERE g.id IN (
  SELECT DISTINCT ON (v.kind) v.id FROM ctrlz.geoip_versions v JOIN pg_temp.rev_back b ON b.source_id = 'dbip' AND v.revision_id = b.id
   ORDER BY v.kind, v.created_at DESC, v.id DESC);
UPDATE ctrlz.catalog_sources s SET enabled = false
 WHERE s.id IN (SELECT source_id FROM pg_temp.rev_lost) AND s.id <> 'base' AND s.id NOT IN (SELECT source_id FROM pg_temp.rev_back);
SELECT pg_temp.note('revisions_back', count(*)) FROM pg_temp.rev_back;
-- The overrides of the three lists and of the Iranian services: inserted when lacking; a `remove` override of a list target that the facts
-- lack is deleted. A base row that the restored database lacks comes back as an `add` override with the note `restore`.
-- The `remove` goes before the inserts: an `add` of the same name that the facts have would meet it under (target, key) and be lost with it.
DELETE FROM ctrlz.catalog_overrides o WHERE o.target IN ('no_redirect', 'protected', 'infra_denylist') AND o.op = 'remove'
  AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'catalog_overrides_lists' AND x.r->>'target' = o.target AND x.r->>'key' = o.key AND x.r->>'op' = 'remove');
-- --closing-only opens nothing: a name taken off one of the three lists after the point stays on it (the insert below leaves the removal out)
-- and is named for the operator. A removal that the point already had is in the restored rows and stays.
SELECT pg_temp.note('list_removal_left_out', 1, s.target || ' ' || s.key || ': removed after the point, and kept on the list by --closing-only')
  FROM (SELECT x.r->>'target' AS target, x.r->>'key' AS key FROM pg_temp.facts x WHERE x.t = 'catalog_overrides_lists' AND x.r->>'op' = 'remove') s
 WHERE pg_temp.flag('closing_only') AND NOT EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = s.target AND o.key = s.key AND o.op = 'remove');
INSERT INTO ctrlz.catalog_overrides (id, target, key, op, value, note, created_by, created_at)
  SELECT (r).id, (r).target, (r).key, (r).op, (r).value, (r).note, (r).created_by, (r).created_at
    FROM (SELECT jsonb_populate_record(NULL::ctrlz.catalog_overrides, x.r) AS r FROM pg_temp.facts x WHERE x.t IN ('catalog_overrides_lists', 'catalog_overrides_service', 'catalog_overrides_domains')
             AND NOT (pg_temp.flag('closing_only') AND x.t = 'catalog_overrides_lists' AND x.r->>'op' = 'remove')) s
  ON CONFLICT (target, key) DO UPDATE SET op = EXCLUDED.op, value = EXCLUDED.value WHERE ctrlz.catalog_overrides.target IN ('service', 'service_domain');
INSERT INTO ctrlz.catalog_overrides (target, key, op, note)
  SELECT m.target, x.r->>'pattern', 'add', 'restore' FROM pg_temp.facts x JOIN (VALUES ('base_protected', 'protected'), ('base_infra_denylist', 'infra_denylist'), ('base_no_redirect', 'no_redirect')) m(f, target) ON m.f = x.t
  ON CONFLICT (target, key) DO NOTHING;

-- 13. Xray configs ----------------------------------------------------------------------------------------------------------------------
-- A config that is disabled in the facts or not in them, or whose fragment differs: enabled = false; normal also takes the facts' fragment.
-- Closing-only: enabled = false in both cases. One that the facts do not have was deleted after the point. locations_changed is queued.
CREATE TEMP TABLE xr_diff ON COMMIT DROP AS
  SELECT c.id, x.r FROM ctrlz.node_location_configs c LEFT JOIN pg_temp.facts x ON x.t = 'node_location_configs' AND (x.r->>'id')::uuid = c.id
   WHERE x.r IS NULL OR c.enabled IS DISTINCT FROM (x.r->>'enabled')::boolean OR c.fragment IS DISTINCT FROM (x.r->'fragment');
UPDATE ctrlz.node_location_configs c SET enabled = false,
    fragment = CASE WHEN pg_temp.flag('closing_only') OR d.r IS NULL THEN c.fragment ELSE d.r->'fragment' END
  FROM pg_temp.xr_diff d WHERE d.id = c.id AND (c.enabled OR (NOT pg_temp.flag('closing_only') AND d.r IS NOT NULL));
INSERT INTO ctrlz.admin_jobs (kind, params, state) SELECT 'locations_changed', '{}', 'queued' WHERE EXISTS (SELECT 1 FROM pg_temp.xr_diff) ON CONFLICT DO NOTHING;

-- 14. Open work ends; floors and purges; sessions ---------------------------------------------------------------------------------------------
-- The work that was open at the point is ended in the table's own word, so no old SMS, order or request runs. admin_jobs and policy_outbox
-- run, because they follow the state.
UPDATE ctrlz.sms_outbox SET state = 'failed', last_error = 'restore' WHERE state = 'pending';
UPDATE ctrlz.batch_jobs SET state = 'failed', error = '{"code": "restore"}' WHERE state IN ('queued', 'running');
UPDATE ctrlz.filter_preview_jobs SET status = 'failed', error = 'restore' WHERE status IN ('queued', 'running');
DELETE FROM ctrlz.job_outbox;
UPDATE ctrlz.acme_orders SET state = 'failed', error_code = 'restore', finished_at = now() WHERE state IN ('queued', 'presenting', 'validating', 'waiting_node');
UPDATE ctrlz.bundle_requests SET done_at = now(), result_code = 'restore' WHERE done_at IS NULL;
UPDATE ctrlz.bundle_uploads SET state = 'failed', error_code = 'restore' WHERE state IN ('open', 'received');
UPDATE ctrlz.catalog_requests SET state = 'failed', error = 'restore', finished_at = now() WHERE state IN ('queued', 'running');
UPDATE ctrlz.node_dns_requests SET state = 'expired', decided_at = now() WHERE state = 'pending';
UPDATE ctrlz.node_enrollments SET state = 'expired' WHERE state IN ('issued', 'pending_approval');
-- The rebuild of section 12 is the replay's own work and is queued after the open requests of the point have ended.
INSERT INTO ctrlz.catalog_requests (kind, params, params_sha256, state)
  SELECT 'rebuild', '{}', sha256('{}'::bytea), 'queued' WHERE (EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t LIKE 'catalog_overrides%' OR x.t LIKE 'base_%') OR EXISTS (SELECT 1 FROM pg_temp.rev_lost))
   AND NOT EXISTS (SELECT 1 FROM ctrlz.catalog_requests WHERE kind = 'rebuild' AND state IN ('queued', 'running'));
-- Floors: a later floor is written; purges as the facts have them (same in both modes).
-- An open purge of the restored database that the facts do not have by id but do have as an open one of the same key (tenant, Endpoint, scope,
-- reason) is the same request in an older form: the newest database finished and deleted it, and a later request raised a new one. Only one
-- open row may exist per key (analytics_purges_open_uq), so the older row goes and the facts' row, which is later, takes its place. The older
-- row's cuts are kept in purge_fold and raised onto the facts' row below: the restored ClickHouse may still hold rows that only the older
-- row's before_ts covers (a retention purge after a retention increase has the smaller cut in the later row).
-- The condition has no tenant filter, and the put below has none either: a purge row is the record that ClickHouse rows must go, and it outlives
-- its tenant (migration 0108 has no foreign key), so a purge of a tenant that the restored database does not have is kept as the facts have it.
CREATE TEMP TABLE purge_fold ON COMMIT DROP AS
  WITH d AS (
    DELETE FROM ctrlz.analytics_purges o
     WHERE o.masked_at IS NULL
       AND NOT EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'analytics_purges' AND (x.r->>'tenant_id')::uuid = o.tenant_id AND (x.r->>'id')::uuid = o.id)
       AND EXISTS (SELECT 1 FROM pg_temp.facts x WHERE x.t = 'analytics_purges' AND (x.r->>'tenant_id')::uuid = o.tenant_id
                     AND (x.r->>'endpoint_id')::uuid IS NOT DISTINCT FROM o.endpoint_id AND x.r->>'scope' = o.scope AND x.r->>'reason' = o.reason
                     AND (x.r->>'masked_at') IS NULL)
    RETURNING o.tenant_id, o.endpoint_id, o.scope, o.reason, o.before_ts, o.redo_until)
  SELECT * FROM d;
-- A floor is one for its key (tenant, Endpoint, scope), and its id changes when the daily sweep deletes it and a later Clear raises it again. So
-- the key is what it is met on; the row takes the facts' id, and the trigger of the table keeps the greater cleared_at.
SELECT pg_temp.note('read_floors', pg_temp.put('analytics_read_floors', 'analytics_read_floors', ARRAY['tenant_id', 'endpoint_id', 'scope'], true,
  $w$EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = (x.r->>'tenant_id')::uuid)$w$));
-- A restored purge that is open may be masked in the facts, with a newer open one of its key (analytics_purges_open_uq): the masked rows are
-- written first.
SELECT pg_temp.note('purges_closed', pg_temp.put('analytics_purges', 'analytics_purges', ARRAY['tenant_id', 'id'], true, $w$(x.r->>'masked_at') IS NOT NULL$w$));
SELECT pg_temp.note('purges', pg_temp.put('analytics_purges', 'analytics_purges', ARRAY['tenant_id', 'id'], true, $w$(x.r->>'masked_at') IS NULL$w$));
-- The folded row's cuts only grow (as qPurgeRaise does within one open row): GREATEST ignores a NULL redo_until.
UPDATE ctrlz.analytics_purges p SET before_ts = greatest(p.before_ts, f.before_ts), redo_until = greatest(p.redo_until, f.redo_until)
  FROM pg_temp.purge_fold f
 WHERE p.masked_at IS NULL AND p.tenant_id = f.tenant_id AND p.endpoint_id IS NOT DISTINCT FROM f.endpoint_id AND p.scope = f.scope AND p.reason = f.reason;
-- Any of the above, or --to, or a flag: every session, refresh token, ticket and OTP of users and admins ends (ends.sql).
DO $$ BEGIN PERFORM pg_temp.end_sessions(); END $$;

-- 15. The generation of every user and admin that differed: the greater of the two plus 1, so no device marker or stamp of either state
-- holds (AUTH 16.1b). The trigger credential_gen_bump is off for this statement alone.
ALTER TABLE ctrlz.users DISABLE TRIGGER credential_gen_bump;
UPDATE ctrlz.users u SET credential_gen = greatest(d.fgen, d.rgen) + 1 FROM pg_temp.u_diff d WHERE d.tenant_id = u.tenant_id AND d.id = u.id;
ALTER TABLE ctrlz.users ENABLE TRIGGER credential_gen_bump;
ALTER TABLE ctrlz.admin_users DISABLE TRIGGER credential_gen_bump;
UPDATE ctrlz.admin_users a SET credential_gen = greatest(coalesce((d.r->>'credential_gen')::bigint, 0), a.credential_gen) + 1 FROM pg_temp.a_diff d WHERE d.id = a.id;
ALTER TABLE ctrlz.admin_users ENABLE TRIGGER credential_gen_bump;

-- The Endpoints that the replay gave a random identity: rotated in step 10 (`ctrlz rotate-endpoint`, 9.9).
INSERT INTO pg_temp.rotate SELECT tenant_id, id FROM pg_temp.ep_unknown UNION SELECT tenant_id, id FROM pg_temp.ep_ident WHERE pg_temp.flag('closing_only');
