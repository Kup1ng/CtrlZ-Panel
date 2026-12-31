-- ctrlz:expand
-- P8, lane ACCOUNT (docs/specs/p7-admin-ops.md 5.12, owner decision D167 item 6): an administrator changes the number of a user who
-- lost the SIM. Whoever sets the number of an account can then take its login codes and Forgot Password, so this is built as the
-- best way for an attacker to take an account: the change waits 72 hours on the database clock, the person sees it in every session
-- and can stop it, and nothing moves the date.
--
--  1. admin_phone_changes: one row per request. No login role writes it; the functions below, owned by ctrlz_scoped, are the only
--     writers, and none of them holds UPDATE on requested_at or apply_after.
--  2. The notice SMS, the functions (request, cancel by an administrator, by the person and by the system, and the change itself),
--     the trigger that ends a waiting change when the account stops being active.
--  3. admin_user_reset, admin_reissue_one_time_password and auth_phone_change_complete again: a reset ends the person's sessions,
--     and with them the way to Cancel, so none is made while a change waits; a change the person makes ends the administrator's.
--     Their alert user_reset_by_admin names the account (tenant_id), so that another administrator opens it from the banner: a reset
--     acts at once, with no wait to stop it in (S46r4-3).

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- 1. The table ------------------------------------------------------------------------------------------------------------------

CREATE TABLE ctrlz.admin_phone_changes (
  tenant_id      uuid NOT NULL REFERENCES ctrlz.tenants (id) ON DELETE CASCADE,
  id             uuid NOT NULL,
  user_id        uuid NOT NULL,
  new_phone_e164 text NOT NULL CONSTRAINT admin_phone_changes_phone_form CHECK (new_phone_e164 ~ '^\+[1-9][0-9]{7,14}$'),
  requested_at   timestamptz NOT NULL DEFAULT pg_catalog.now(),
  apply_after    timestamptz NOT NULL,
  ended_at       timestamptz,
  outcome        text CONSTRAINT admin_phone_changes_outcome_check
                 CHECK (outcome IN ('applied', 'cancelled_user', 'cancelled_admin', 'cancelled_system', 'unavailable')),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ctrlz.users (tenant_id, id) ON DELETE CASCADE,
  -- The wait, held by the row itself: no code and no role can write a shorter one.
  CONSTRAINT admin_phone_changes_wait CHECK (apply_after >= requested_at + interval '72 hours'),
  CONSTRAINT admin_phone_changes_end CHECK ((ended_at IS NULL) = (outcome IS NULL))
);
-- One change waits for a user at a time: a second request cannot start a shorter or a later wait beside the first.
CREATE UNIQUE INDEX admin_phone_changes_open_idx ON ctrlz.admin_phone_changes (tenant_id, user_id) WHERE ended_at IS NULL;
CREATE INDEX admin_phone_changes_user_idx ON ctrlz.admin_phone_changes (tenant_id, user_id, ended_at);
{{rls "ctrlz.admin_phone_changes"}}
GRANT SELECT, INSERT ON ctrlz.admin_phone_changes TO ctrlz_scoped;
-- The two columns of an end, and no more: not the date, so no function of ctrlz_scoped moves the wait either.
GRANT UPDATE (ended_at, outcome) ON ctrlz.admin_phone_changes TO ctrlz_scoped;
GRANT SELECT ON ctrlz.admin_phone_changes TO ctrlz_tenant, ctrlz_admin;
-- The worker finds what is due and removes what ended long ago. It reads neither the number nor whose change it is, so a worker process
-- that was taken over cannot list who is about to change number; the apply function reads both as ctrlz_scoped.
GRANT SELECT (tenant_id, id, apply_after, ended_at), DELETE ON ctrlz.admin_phone_changes TO ctrlz_worker;
CREATE POLICY worker_old ON ctrlz.admin_phone_changes AS RESTRICTIVE FOR DELETE TO ctrlz_worker
  USING (ended_at < pg_catalog.now() - interval '30 days');

-- 2. The notice SMS --------------------------------------------------------------------------------------------------------------
-- One billed part (AUTH 9.4): 63 UCS-2 units in Persian. Persian is the only language sent (D167 item 16); the English row is kept
-- so the template table holds both languages of every key.

-- The previous release queues none of the new key, and the list only grows.
-- ctrlz:compatible sms_outbox
ALTER TABLE ctrlz.sms_outbox DROP CONSTRAINT sms_outbox_notice_bare;
-- ctrlz:compatible sms_outbox
ALTER TABLE ctrlz.sms_outbox ADD CONSTRAINT sms_outbox_notice_bare CHECK (kind <> 'notice'
  OR (params_ct IS NULL AND gateway_id IS NULL
      AND template_key IN ('notice_passkey', 'notice_recovery', 'notice_admin_reset', 'notice_admin_delete', 'notice_phone_change')));

-- A new key, which the previous release never names.
-- ctrlz:compatible sms_templates
INSERT INTO ctrlz.sms_templates (key, locale, body) VALUES
  ('notice_phone_change', 'fa', 'درخواست تغییر شماره Ctrl Z ثبت شد. شما نبودید؟ در پنل لغو کنید.'),
  ('notice_phone_change', 'en', 'Ctrl Z: a change of your number was requested. Not you? Cancel it in the panel.')
ON CONFLICT (key, locale) DO NOTHING;

-- What the functions read and write beyond the table above. A message is queued only when a gateway can send one, the passkeys go to
-- review after a change (AUTH 7.7), and a change asked for before the point of a restore is not applied.
GRANT SELECT (role, unusable_now) ON ctrlz.sms_gateways TO ctrlz_scoped;
GRANT UPDATE (passkey_review_at) ON ctrlz.users TO ctrlz_scoped;
GRANT SELECT (restored_to) ON ctrlz.restore_state TO ctrlz_scoped;

-- 3. The functions ---------------------------------------------------------------------------------------------------------------

SET ROLE ctrlz_auth;
-- CREATE on the schema is the schema owner's grant for the length of this file only, as in 0140.
GRANT CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_scoped;

-- Ends the waiting changes of the tenant of the call, of one user or (NULL) of all, because the system took the decision: the account
-- stopped being active, or the person changed the number with both codes. The record and the notice are written here, so no way to
-- this end is silent.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_phone_change_end_system(p_user_id uuid)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_n      integer := 0;
  v_id     uuid;
  v_user   uuid;
BEGIN
  IF v_tenant IS NULL THEN
    RETURN 0;
  END IF;
  -- The loop's query selects the key it sorts by and nothing else, so the rows are locked in key order (the catalog check on definer writes).
  FOR v_id IN SELECT c.id FROM ctrlz.admin_phone_changes c
               WHERE c.tenant_id = v_tenant AND c.ended_at IS NULL AND (p_user_id IS NULL OR c.user_id = p_user_id)
               ORDER BY c.id FOR NO KEY UPDATE
  LOOP
    UPDATE ctrlz.admin_phone_changes c SET ended_at = pg_catalog.now(), outcome = 'cancelled_system'
     WHERE c.tenant_id = v_tenant AND c.id = v_id
    RETURNING c.user_id INTO v_user;
    INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
    VALUES (v_tenant, 'admin_phone_change_ended', 'warning', pg_catalog.jsonb_build_object('by', 'system'));
    INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
    VALUES (v_tenant, NULL, 'phone.admin_cancel', v_user::text, pg_catalog.jsonb_build_object('change_id', v_id, 'by', 'system'));
    v_n := v_n + 1;
  END LOOP;
  RETURN v_n;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.admin_phone_change_end_system(uuid) FROM PUBLIC;
-- The suspend route moves the status as ctrlz_admin, so the trigger calls this as ctrlz_admin there.
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_phone_change_end_system(uuid) TO ctrlz_admin;

-- The request. Every refusal raises inside the block, so the row inserted first goes with it: the row comes before the user lock
-- because of the lock order, and a reset that runs at the same moment either sees the row or is seen here.
-- The tenant row is locked first, so two requests take turns and a suspension cannot slip between the check and the row.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_phone_change_request(p_user_id uuid, p_new_phone text)
RETURNS TABLE (outcome text, change_id uuid, asked_at timestamptz, due_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant   uuid := ctrlz.current_tenant_id();
  v_status   text;
  v_id       uuid := pg_catalog.uuidv7();
  v_at       timestamptz := pg_catalog.now();
  v_due      timestamptz := pg_catalog.now() + interval '72 hours';
  v_outcome  text;
  v_inserted boolean := false;
  v_phone    text;
  v_state    text;
  v_sign_in  boolean;
  v_notice   uuid;
  v_n        bigint;
BEGIN
  IF v_tenant IS NULL OR p_user_id IS NULL OR p_new_phone IS NULL THEN
    RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  SELECT t.status INTO v_status FROM ctrlz.tenants t WHERE t.id = v_tenant FOR NO KEY UPDATE;
  IF NOT FOUND OR NOT EXISTS (SELECT 1 FROM ctrlz.users u WHERE u.tenant_id = v_tenant AND u.id = p_user_id) THEN
    RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;
  -- A suspended person cannot sign in to refuse.
  IF v_status <> 'active' THEN
    RETURN QUERY SELECT 'tenant_state'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
    RETURN;
  END IF;

  BEGIN
    INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
    VALUES (v_tenant, v_id, p_user_id, p_new_phone, v_at, v_due)
    ON CONFLICT (tenant_id, user_id) WHERE ended_at IS NULL DO NOTHING;
    v_inserted := FOUND;
    SELECT u.phone_e164, ctrlz.credential_state(u.must_reset, u.password_expires_at, false),
           EXISTS (SELECT 1 FROM ctrlz.account_erasures a
                   WHERE a.tenant_id = u.tenant_id AND a.undone_at IS NOT NULL
                     AND CASE WHEN u.last_login_at IS NULL THEN a.requested_by = 'user' ELSE a.undone_at > u.last_login_at END)
      INTO v_phone, v_state, v_sign_in
      FROM ctrlz.users u
     WHERE u.tenant_id = v_tenant AND u.id = p_user_id
       FOR NO KEY UPDATE;
    v_outcome := CASE
      WHEN v_phone = p_new_phone THEN 'same_phone'
      -- A change already waits: it is cancelled first, and a new one starts a new 72 hours.
      WHEN NOT v_inserted THEN 'pending'
      -- A password an admin issued, live or expired: the person may not hold a way in to refuse with.
      WHEN v_state IN ('one_time_live', 'one_time_expired') THEN 'one_time'
      -- The account was brought back and its user has not been seen since: whoever asked support to bring it back must not be able
      -- to move it to another number (5.11).
      WHEN v_sign_in THEN 'sign_in_needed'
      WHEN EXISTS (SELECT 1 FROM ctrlz.user_resets x
                    WHERE x.tenant_id = v_tenant AND x.user_id = p_user_id AND x.at > pg_catalog.now() - interval '24 hours')
        OR EXISTS (SELECT 1 FROM ctrlz.admin_phone_changes c
                    WHERE c.tenant_id = v_tenant AND c.user_id = p_user_id AND c.outcome IN ('applied', 'cancelled_user')
                      AND c.ended_at > pg_catalog.now() - interval '24 hours') THEN 'too_soon'
    END;
    IF v_outcome IS NOT NULL THEN
      RAISE EXCEPTION 'refused' USING ERRCODE = 'CZ0P1';
    END IF;

    INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
    VALUES (v_tenant, 'admin_phone_change_requested', 'critical', '{}'::jsonb)
    RETURNING id INTO v_notice;
    INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
    VALUES (v_tenant, NULL, 'phone.admin_request', p_user_id::text, pg_catalog.jsonb_build_object('change_id', v_id));
    -- The message goes to the number that is about to lose the account, also when nobody ever verified it (5.12): the one exception to
    -- "only a verified phone is told". It is queued only when a gateway can send it, and at most 5 times a day.
    SELECT pg_catalog.count(*) INTO v_n
      FROM ctrlz.notifications n
     WHERE n.tenant_id = v_tenant AND n.kind = 'admin_phone_change_requested' AND n.created_at > pg_catalog.now() - interval '24 hours';
    IF NOT ctrlz.cap_reached(v_n - 1, 5)
       AND EXISTS (SELECT 1 FROM ctrlz.sms_gateways g WHERE g.role IN ('primary', 'fallback') AND NOT g.unusable_now) THEN
      INSERT INTO ctrlz.sms_outbox (id, kind, phone_e164, template_key, locale)
      VALUES (v_notice, 'notice', v_phone, 'notice_phone_change', 'fa')
      ON CONFLICT DO NOTHING;
    END IF;
    -- The 50 acts a day of 5.3, one count with the resets.
    INSERT INTO ctrlz.admin_action_days (day, kind, n)
    VALUES ((pg_catalog.now() AT TIME ZONE 'UTC')::date, 'reset', 1)
    ON CONFLICT (day, kind) DO UPDATE SET n = ctrlz.admin_action_days.n + 1 WHERE ctrlz.admin_action_days.n < 50;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'daily_limit' USING ERRCODE = 'CZ0D1';
    END IF;
    -- Always critical: every other administrator should look at a change of number.
    INSERT INTO ctrlz.alerts (severity, kind, params)
    VALUES ('critical', 'user_phone_change_by_admin', pg_catalog.jsonb_build_object('user_id', p_user_id, 'change_id', v_id));

    RETURN QUERY SELECT 'ok'::text, v_id, v_at, v_due;
  EXCEPTION
    WHEN SQLSTATE 'CZ0P1' THEN
      RETURN QUERY SELECT v_outcome, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
    WHEN SQLSTATE 'CZ0D1' THEN
      RETURN QUERY SELECT 'daily_limit'::text, NULL::uuid, NULL::timestamptz, NULL::timestamptz;
  END;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.admin_phone_change_request(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_phone_change_request(uuid, text) TO ctrlz_admin;

-- Any administrator stops a waiting change: stopping is the safe direction, so nothing else is asked of them.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_phone_change_cancel(p_user_id uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_id     uuid;
BEGIN
  IF v_tenant IS NULL OR p_user_id IS NULL THEN
    RETURN NULL;
  END IF;
  SELECT c.id INTO v_id FROM ctrlz.admin_phone_changes c
   WHERE c.tenant_id = v_tenant AND c.user_id = p_user_id AND c.ended_at IS NULL
     FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  UPDATE ctrlz.admin_phone_changes c SET ended_at = pg_catalog.now(), outcome = 'cancelled_admin'
   WHERE c.tenant_id = v_tenant AND c.id = v_id;
  INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
  VALUES (v_tenant, 'admin_phone_change_ended', 'warning', pg_catalog.jsonb_build_object('by', 'admin'));
  INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
  VALUES (v_tenant, NULL, 'phone.admin_cancel', p_user_id::text, pg_catalog.jsonb_build_object('change_id', v_id, 'by', 'admin'));
  RETURN v_id;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.admin_phone_change_cancel(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_phone_change_cancel(uuid) TO ctrlz_admin;

-- The person stops a waiting change. The route writes the audit row (with the address it came from) and the notice.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.tenant_phone_change_cancel(p_user_id uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_id     uuid;
BEGIN
  IF v_tenant IS NULL OR p_user_id IS NULL THEN
    RETURN NULL;
  END IF;
  SELECT c.id INTO v_id FROM ctrlz.admin_phone_changes c
   WHERE c.tenant_id = v_tenant AND c.user_id = p_user_id AND c.ended_at IS NULL
     FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  UPDATE ctrlz.admin_phone_changes c SET ended_at = pg_catalog.now(), outcome = 'cancelled_user'
   WHERE c.tenant_id = v_tenant AND c.id = v_id;
  RETURN v_id;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.tenant_phone_change_cancel(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.tenant_phone_change_cancel(uuid) TO ctrlz_tenant;

-- The change itself, one waiting row a call. The function decides on the database clock, whatever the caller thinks is due, and this
-- UPDATE of the number is the moment the old one stops: every login and second factor reads the row. Then every session and token of
-- the user ends, since none of them made the change, and the passkeys go to review (AUTH 3.7, 7.7). A worker that is down makes the
-- change late, never early. p_now is the application's time and is read for one thing: enforce_lift_at is on the application clock
-- (clocks.yaml), so whether the user's Enforce is still in force is judged against it, as on the person's own change of number.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.worker_phone_change_apply(p_id uuid, p_now timestamptz)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant   uuid := ctrlz.current_tenant_id();
  v_status   text;
  v_user     uuid;
  v_phone    text;
  v_asked    timestamptz;
  v_due      timestamptz;
  v_restored timestamptz;
  v_outcome  text := 'applied';
  v_rp       text;
  v_enforced boolean;
BEGIN
  IF v_tenant IS NULL OR p_id IS NULL OR p_now IS NULL THEN
    RETURN 'not_found';
  END IF;
  SELECT t.status INTO v_status FROM ctrlz.tenants t WHERE t.id = v_tenant FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RETURN 'not_found';
  END IF;
  SELECT c.user_id, c.new_phone_e164, c.requested_at, c.apply_after INTO v_user, v_phone, v_asked, v_due
    FROM ctrlz.admin_phone_changes c
   WHERE c.tenant_id = v_tenant AND c.id = p_id AND c.ended_at IS NULL
     FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RETURN 'not_found';
  END IF;
  IF v_due > pg_catalog.now() THEN
    RETURN 'not_due';
  END IF;
  -- A row from before the point of a restore may have been cancelled after it, and the restore brought it back open. That is the restore of
  -- the whole server alone: `ctrlz restore tenant` never copies this table (tenant.Never), so a row that waits after it is the live one,
  -- which the person has been seeing, and its notice ends nothing.
  SELECT s.restored_to INTO v_restored FROM ctrlz.restore_state s;
  -- A deletion ends every waiting change (section 4), so a row asked for before its account was brought back is one that a superuser
  -- session left open, past the trigger: the replay of a restore. The person had no session in which to see it.
  IF v_status <> 'active' OR (v_restored IS NOT NULL AND v_asked <= v_restored)
     OR EXISTS (SELECT 1 FROM ctrlz.account_erasures a WHERE a.tenant_id = v_tenant AND a.undone_at > v_asked) THEN
    v_outcome := 'cancelled_system';
  END IF;
  PERFORM 1 FROM ctrlz.users u WHERE u.tenant_id = v_tenant AND u.id = v_user FOR NO KEY UPDATE;

  IF v_outcome = 'applied' THEN
    -- Nobody has proved the new number yet: the first code sent to it does.
    BEGIN
      UPDATE ctrlz.users u SET phone_e164 = v_phone, phone_verified_at = NULL
       WHERE u.tenant_id = v_tenant AND u.id = v_user;
    EXCEPTION WHEN unique_violation THEN
      -- Another account took the number during the wait. The old one stays.
      v_outcome := 'unavailable';
    END;
  END IF;
  UPDATE ctrlz.admin_phone_changes c SET ended_at = pg_catalog.now(), outcome = v_outcome
   WHERE c.tenant_id = v_tenant AND c.id = p_id;

  IF v_outcome = 'applied' THEN
    PERFORM ctrlz_fn.auth_tickets_revoke(v_user);
    PERFORM ctrlz_fn.admin_revoke_user_sessions(v_user);
    PERFORM ctrlz_fn.admin_revoke_user_tokens(v_user);
    -- AUTH 7.7: a passkey added by whoever held the account before is for the owner to look at. The switch that turns passkeys off is
    -- not read here (ctrlz_scoped holds no SELECT on it): the flag only asks for a look, and turning passkeys off and on again would
    -- otherwise skip it. Enforce in force keeps the flag off, as on the person's own change.
    SELECT w.rp_id INTO v_rp FROM ctrlz.webauthn_config w;
    -- A statement of its own: it names a column of the application clock, so it must read no database clock (catalog check 24).
    SELECT EXISTS (SELECT 1 FROM ctrlz.users u
                    WHERE u.tenant_id = v_tenant AND u.id = v_user AND u.enforce_passkey
                      AND (u.enforce_lift_at IS NULL OR u.enforce_lift_at > p_now)) INTO v_enforced;
    IF v_rp IS NOT NULL AND NOT v_enforced
       AND EXISTS (SELECT 1 FROM ctrlz.webauthn_credentials k
                    WHERE k.tenant_id = v_tenant AND k.user_id = v_user AND k.stale_at IS NULL AND k.rp_id = v_rp) THEN
      UPDATE ctrlz.users u SET passkey_review_at = pg_catalog.now() WHERE u.tenant_id = v_tenant AND u.id = v_user;
      INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
      VALUES (v_tenant, 'passkey_review', 'warning', '{}'::jsonb);
    END IF;
    INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
    VALUES (v_tenant, 'admin_phone_changed', 'critical', '{}'::jsonb);
  ELSE
    INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
    VALUES (v_tenant, 'admin_phone_change_ended', 'warning', pg_catalog.jsonb_build_object('by', 'system'));
  END IF;
  INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
  VALUES (v_tenant, NULL,
          CASE v_outcome WHEN 'cancelled_system' THEN 'phone.admin_cancel' ELSE 'phone.admin_change' END, v_user::text,
          CASE v_outcome WHEN 'cancelled_system' THEN pg_catalog.jsonb_build_object('change_id', p_id, 'by', 'system')
               ELSE pg_catalog.jsonb_build_object('change_id', p_id, 'outcome', v_outcome) END);
  -- The admin log is a chain only the admin role writes, so the end of a change is told to the administrators by an alert.
  IF v_outcome <> 'cancelled_system' THEN
    INSERT INTO ctrlz.alerts (severity, kind, params)
    VALUES (CASE v_outcome WHEN 'applied' THEN 'warning' ELSE 'critical' END, 'user_phone_changed',
            pg_catalog.jsonb_build_object('user_id', v_user, 'change_id', p_id, 'outcome', v_outcome));
  END IF;
  RETURN v_outcome;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.worker_phone_change_apply(uuid, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.worker_phone_change_apply(uuid, timestamptz) TO ctrlz_worker;

-- The three below are their latest bodies (0142, 0140, 0061) with the rules of a waiting change added.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.admin_user_reset(p_user_id uuid, p_kind text, p_password_hash text)
RETURNS TABLE (outcome text, retry_at timestamptz, expires_at timestamptz, revoked_sessions integer, revoked_tokens integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant   uuid := ctrlz.current_tenant_id();
  r          record;
  v_last     timestamptz;
  v_expires  timestamptz;
  v_sessions integer := 0;
  v_tokens   integer := 0;
  v_notice   uuid;
  v_sms      boolean;
  v_asked    boolean;
  v_has_pk   boolean;
  v_has_totp boolean;
BEGIN
  IF v_tenant IS NULL OR p_user_id IS NULL OR p_kind IS NULL OR p_kind NOT IN ('password', 'totp', 'passkeys')
     OR (p_kind = 'password' AND (p_password_hash IS NULL OR p_password_hash = '')) THEN
    RETURN QUERY SELECT 'not_found'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
    RETURN;
  END IF;

  BEGIN
    -- 1. The user, locked. The tenant row is read without a lock: a status that moves to deleting at this moment is the
    -- delete's business, and its own function ends the sessions this one writes.
    SELECT ctrlz.credential_state(u.must_reset, u.password_expires_at, false) AS st,
           u.password_hash IS NOT NULL AS has_password,
           (u.totp_enabled_at IS NOT NULL OR u.totp_secret_ct IS NOT NULL OR u.totp_pending_at IS NOT NULL) AS has_totp,
           u.totp_enabled_at IS NOT NULL AS totp_on,
           u.enforce_passkey AS enforce, u.password_expires_at AS pw_expires, t.status AS status,
           EXISTS (SELECT 1 FROM ctrlz.account_erasures a
                   WHERE a.tenant_id = u.tenant_id AND a.undone_at IS NOT NULL
                     AND CASE WHEN u.last_login_at IS NULL THEN a.requested_by = 'user' ELSE a.undone_at > u.last_login_at END) AS sign_in_needed
      INTO r
      FROM ctrlz.users u JOIN ctrlz.tenants t ON t.id = u.tenant_id
     WHERE u.tenant_id = v_tenant AND u.id = p_user_id
       FOR NO KEY UPDATE OF u;
    IF NOT FOUND OR r.status = 'deleting' THEN
      RETURN QUERY SELECT 'not_found'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
      RETURN;
    END IF;
    v_has_pk := EXISTS (SELECT 1 FROM ctrlz.webauthn_credentials w WHERE w.tenant_id = v_tenant AND w.user_id = p_user_id);
    v_has_totp := r.has_totp;

    -- An account that was brought back keeps every way in as it was until its user has signed in once (p7-admin-ops 5.11): the
    -- person who asked for it back may not be its owner, and a reset is the other half of taking it.
    IF r.sign_in_needed THEN
      RETURN QUERY SELECT 'sign_in_needed'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
      RETURN;
    END IF;

    -- A change of number that waits (p7-admin-ops 5.12): a reset ends the person's sessions, and with them the way to Cancel, so none
    -- is made while one waits, nor inside the day after one was applied. retry_at is a day after its end.
    SELECT pg_catalog.max(CASE WHEN c.ended_at IS NULL THEN c.apply_after ELSE c.ended_at END) INTO v_last
      FROM ctrlz.admin_phone_changes c
     WHERE c.tenant_id = v_tenant AND c.user_id = p_user_id
       AND (c.ended_at IS NULL OR (c.outcome = 'applied' AND c.ended_at > pg_catalog.now() - interval '24 hours'));
    IF v_last IS NOT NULL THEN
      RETURN QUERY SELECT 'too_soon'::text, v_last + interval '24 hours', NULL::timestamptz, 0, 0;
      RETURN;
    END IF;

    -- 2. A second factor and a password of one account are not both taken inside a day. The count of the day is below.
    SELECT pg_catalog.max(x.at) INTO v_last
      FROM ctrlz.user_resets x
     WHERE x.tenant_id = v_tenant AND x.user_id = p_user_id AND x.kind <> p_kind
       AND x.at > pg_catalog.now() - interval '24 hours';
    IF v_last IS NOT NULL THEN
      RETURN QUERY SELECT 'too_soon'::text, v_last + interval '24 hours', NULL::timestamptz, 0, 0;
      RETURN;
    END IF;
    -- A password an admin issued lives 72 hours, longer than the day above, and it is still an admin's password after it has ended:
    -- it stays in the row until the user replaces it (forgot password, or a re-issue). Taking the second factor away while the row
    -- holds it would leave a password the admin knows as the only thing between the account and a re-issue (AUTH 10.7), whether it is
    -- live (P7B1-r1-8) or expired (P7B1-r2-1: reset TOTP after the 72 hours, re-issue after the day, sign in with the new password
    -- alone). So a TOTP or passkeys reset waits for the user to replace the password: too_soon, with the end of the password, while
    -- it is live, and use_forgot_password once it has ended, which is the way the user clears the state.
    IF p_kind IN ('totp', 'passkeys') AND r.st = 'one_time_live' THEN
      RETURN QUERY SELECT 'too_soon'::text, r.pw_expires, NULL::timestamptz, 0, 0;
      RETURN;
    END IF;
    IF p_kind IN ('totp', 'passkeys') AND r.st = 'one_time_expired' THEN
      RETURN QUERY SELECT 'use_forgot_password'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
      RETURN;
    END IF;

    -- 3. What this kind may do for this user.
    IF p_kind = 'password' THEN
      -- Only TOTP counts as "the login asks for more than the password". Enforce and passkeys depend on the webauthn switch and the RP ID,
      -- which an admin can change after this call; a password set here for such a user would then alone open the account (P7B1-r1-2).
      v_asked := r.totp_on;
      IF r.st IN ('one_time_live', 'one_time_expired') THEN
        -- AUTH 10.7's route takes exactly an admin-issued password of a user with no second factor of any kind. With TOTP on, the login
        -- still asks for it, so a new password goes through; with some other factor and no TOTP, the user takes forgot password.
        IF NOT v_asked THEN
          IF NOT v_has_totp AND NOT r.enforce AND NOT v_has_pk THEN
            RETURN QUERY SELECT 'use_reissue'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
          ELSE
            RETURN QUERY SELECT 'use_forgot_password'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
          END IF;
          RETURN;
        END IF;
      ELSIF NOT v_asked THEN
        -- A password of the user's own, or none, is replaced only when the login asks for more than the password.
        RETURN QUERY SELECT 'use_forgot_password'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
        RETURN;
      END IF;
    ELSIF p_kind = 'totp' THEN
      IF NOT v_has_totp THEN
        RETURN QUERY SELECT 'nothing_to_reset'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
        RETURN;
      END IF;
    ELSIF NOT v_has_pk AND NOT r.enforce THEN
      RETURN QUERY SELECT 'nothing_to_reset'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
      RETURN;
    END IF;

    -- 4. The change, in rank order: the user, the recovery codes, the open tickets (before a passkey goes, since the built order
    -- takes auth_tickets first), the passkeys, the sessions and refresh tokens, the API tokens.
    IF p_kind = 'password' THEN
      UPDATE ctrlz.users u
         SET password_hash = p_password_hash, password_expires_at = pg_catalog.now() + interval '72 hours', must_reset = true
       WHERE u.tenant_id = v_tenant AND u.id = p_user_id
      RETURNING u.password_expires_at INTO v_expires;
    ELSIF p_kind = 'totp' THEN
      UPDATE ctrlz.users u
         SET totp_secret_ct = NULL, totp_enabled_at = NULL, totp_last_step = NULL, totp_pending_at = NULL
       WHERE u.tenant_id = v_tenant AND u.id = p_user_id;
    ELSE
      UPDATE ctrlz.users u SET enforce_passkey = false, enforce_lift_at = NULL
       WHERE u.tenant_id = v_tenant AND u.id = p_user_id;
    END IF;
    IF p_kind = 'totp' THEN
      -- The rows go in key order, as every writer of the table takes them (catalog check on definer writes).
      DELETE FROM ctrlz.recovery_codes c
       WHERE c.tenant_id = v_tenant AND c.id = ANY (ARRAY(SELECT x.id FROM ctrlz.recovery_codes x
           WHERE x.tenant_id = v_tenant AND x.user_id = p_user_id ORDER BY x.id FOR UPDATE));
    END IF;
    PERFORM ctrlz_fn.auth_tickets_revoke(p_user_id);
    IF p_kind = 'passkeys' THEN
      DELETE FROM ctrlz.webauthn_credentials w
       WHERE w.tenant_id = v_tenant AND w.id = ANY (ARRAY(SELECT x.id FROM ctrlz.webauthn_credentials x
           WHERE x.tenant_id = v_tenant AND x.user_id = p_user_id ORDER BY x.id FOR UPDATE));
    END IF;
    v_sessions := ctrlz_fn.admin_revoke_user_sessions(p_user_id);
    v_tokens := ctrlz_fn.admin_revoke_user_tokens(p_user_id);

    -- 5. The notice, the audit row and the message, then the day count (the limit of 50 raises and the handler answers), the alert,
    -- and the row the 24-hour rule reads.
    INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
    VALUES (v_tenant, CASE p_kind WHEN 'password' THEN 'admin_password_reset' WHEN 'totp' THEN 'admin_totp_reset' ELSE 'admin_passkeys_reset' END,
            'critical', '{}'::jsonb)
    RETURNING id INTO v_notice;
    INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
    VALUES (v_tenant, NULL, 'admin.reset', p_user_id::text, pg_catalog.jsonb_build_object('kind', p_kind));
    v_sms := ctrlz_fn.tenant_notice_sms(p_user_id, v_notice, 5);
    INSERT INTO ctrlz.admin_action_days (day, kind, n)
    VALUES ((pg_catalog.now() AT TIME ZONE 'UTC')::date, 'reset', 1)
    ON CONFLICT (day, kind) DO UPDATE SET n = ctrlz.admin_action_days.n + 1 WHERE ctrlz.admin_action_days.n < 50;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'daily_limit' USING ERRCODE = 'CZ0D1';
    END IF;
    INSERT INTO ctrlz.alerts (severity, kind, params)
    VALUES (CASE WHEN v_sms THEN 'warning' ELSE 'critical' END, 'user_reset_by_admin',
            pg_catalog.jsonb_build_object('tenant_id', v_tenant, 'user_id', p_user_id, 'kind', p_kind));
    INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind) VALUES (v_tenant, p_user_id, p_kind);

    RETURN QUERY SELECT 'ok'::text, NULL::timestamptz, v_expires, v_sessions, v_tokens;
  EXCEPTION WHEN SQLSTATE 'CZ0D1' THEN
    RETURN QUERY SELECT 'daily_limit'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
  END;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.admin_reissue_one_time_password(p_user_id uuid, p_password_hash text)
RETURNS TABLE (outcome text, was_expired boolean, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant  uuid := ctrlz.current_tenant_id();
  v_expires timestamptz;
  v_notice  uuid;
  v_sms     boolean := false;
  r         record;
BEGIN
  IF v_tenant IS NULL OR p_user_id IS NULL OR p_password_hash IS NULL OR p_password_hash = '' THEN
    RETURN QUERY SELECT 'not_found'::text, false, NULL::timestamptz;
    RETURN;
  END IF;

  BEGIN
    SELECT ctrlz.credential_state(u.must_reset, u.password_expires_at, false) AS st,
           (u.totp_enabled_at IS NULL AND NOT u.enforce_passkey
            AND NOT EXISTS (SELECT 1 FROM ctrlz.webauthn_credentials w
                            WHERE w.tenant_id = u.tenant_id AND w.user_id = u.id)) AS no_second_factor,
           u.last_login_at IS NOT NULL AS has_logged_in,
           -- The same hold as in admin_user_reset (p7-admin-ops 5.11).
           EXISTS (SELECT 1 FROM ctrlz.account_erasures a
                   WHERE a.tenant_id = u.tenant_id AND a.undone_at IS NOT NULL
                     AND CASE WHEN u.last_login_at IS NULL THEN a.requested_by = 'user' ELSE a.undone_at > u.last_login_at END) AS sign_in_needed,
           -- A TOTP or passkeys reset made after the user's last own password change: the second factor went while the password in
           -- the row was not the user's own, which is the way to an account that the one password alone opens (P7B1-r2-1). 5.3 step 3
           -- stops a reset from being made in that state; this is the same rule, asked again where the re-issue would make it matter.
           EXISTS (SELECT 1 FROM ctrlz.user_resets x
                    WHERE x.tenant_id = u.tenant_id AND x.user_id = u.id AND x.kind IN ('totp', 'passkeys')
                      AND (u.password_changed_at IS NULL OR x.at > u.password_changed_at)) AS factor_reset_since,
           t.status AS status
      INTO r
      FROM ctrlz.users u JOIN ctrlz.tenants t ON t.id = u.tenant_id
     WHERE u.tenant_id = v_tenant AND u.id = p_user_id
       FOR NO KEY UPDATE OF u;
    IF NOT FOUND OR r.status = 'deleting' THEN
      RETURN QUERY SELECT 'not_found'::text, false, NULL::timestamptz;
      RETURN;
    END IF;
    IF r.sign_in_needed THEN
      RETURN QUERY SELECT 'sign_in_needed'::text, false, NULL::timestamptz;
      RETURN;
    END IF;
    IF r.st NOT IN ('one_time_live', 'one_time_expired') OR NOT r.no_second_factor THEN
      RETURN QUERY SELECT 'not_one_time'::text, false, NULL::timestamptz;
      RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM ctrlz.user_resets x
                WHERE x.tenant_id = v_tenant AND x.user_id = p_user_id AND x.kind <> 'password'
                  AND x.at > pg_catalog.now() - interval '24 hours') THEN
      RETURN QUERY SELECT 'too_soon'::text, false, NULL::timestamptz;
      RETURN;
    END IF;
    -- The same day around a change of number as admin_user_reset (p7-admin-ops 5.12).
    IF EXISTS (SELECT 1 FROM ctrlz.admin_phone_changes c
                WHERE c.tenant_id = v_tenant AND c.user_id = p_user_id
                  AND (c.ended_at IS NULL OR (c.outcome = 'applied' AND c.ended_at > pg_catalog.now() - interval '24 hours'))) THEN
      RETURN QUERY SELECT 'too_soon'::text, false, NULL::timestamptz;
      RETURN;
    END IF;
    IF r.factor_reset_since THEN
      RETURN QUERY SELECT 'not_one_time'::text, false, NULL::timestamptz;
      RETURN;
    END IF;

    UPDATE ctrlz.users u
       SET password_hash = p_password_hash,
           password_expires_at = pg_catalog.now() + interval '72 hours',
           must_reset = true
     WHERE u.tenant_id = v_tenant AND u.id = p_user_id
    RETURNING u.password_expires_at INTO v_expires;

    IF r.has_logged_in THEN
      INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
      VALUES (v_tenant, 'admin_password_reset', 'critical', '{}'::jsonb)
      RETURNING id INTO v_notice;
    END IF;
    INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
    VALUES (v_tenant, NULL, 'admin.reset', p_user_id::text, pg_catalog.jsonb_build_object('kind', 'password'));
    IF r.has_logged_in THEN
      v_sms := ctrlz_fn.tenant_notice_sms(p_user_id, v_notice, 5);
    END IF;
    INSERT INTO ctrlz.admin_action_days (day, kind, n)
    VALUES ((pg_catalog.now() AT TIME ZONE 'UTC')::date, 'reset', 1)
    ON CONFLICT (day, kind) DO UPDATE SET n = ctrlz.admin_action_days.n + 1 WHERE ctrlz.admin_action_days.n < 50;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'daily_limit' USING ERRCODE = 'CZ0D1';
    END IF;
    IF r.has_logged_in THEN
      INSERT INTO ctrlz.alerts (severity, kind, params)
      VALUES (CASE WHEN v_sms THEN 'warning' ELSE 'critical' END, 'user_reset_by_admin',
              pg_catalog.jsonb_build_object('tenant_id', v_tenant, 'user_id', p_user_id, 'kind', 'password'));
    END IF;
    INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind) VALUES (v_tenant, p_user_id, 'password');

    RETURN QUERY SELECT 'ok'::text, r.st = 'one_time_expired', v_expires;
  EXCEPTION WHEN SQLSTATE 'CZ0D1' THEN
    RETURN QUERY SELECT 'daily_limit'::text, false, NULL::timestamptz;
  END;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.auth_phone_change_complete(p_request_id uuid)
 RETURNS TABLE(outcome text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_user   uuid;
  r        record;
  v_old    text;
BEGIN
  IF v_tenant IS NULL THEN
    RETURN;
  END IF;

  -- Whose request it is, without a lock: the user row comes first in the lock
  -- order, and its id is only known from here.
  SELECT p.user_id INTO v_user
  FROM ctrlz.phone_change_requests p
  WHERE p.tenant_id = v_tenant AND p.id = p_request_id;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'invalid'::text;
    RETURN;
  END IF;

  -- An administrator's waiting change of this number (p7-admin-ops 5.12) ends with the person's own. The locks come in the order of
  -- the ranks: the tenant, that change, then the user. The tenant row also keeps this call and an administrator's request apart.
  PERFORM 1 FROM ctrlz.tenants t WHERE t.id = v_tenant FOR NO KEY UPDATE;
  PERFORM 1 FROM ctrlz.admin_phone_changes c
   WHERE c.tenant_id = v_tenant AND c.user_id = v_user AND c.ended_at IS NULL
   ORDER BY c.id FOR NO KEY UPDATE;

  SELECT u.phone_e164 INTO v_old
  FROM ctrlz.users u
  WHERE u.tenant_id = v_tenant AND u.id = v_user
  FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'invalid'::text;
    RETURN;
  END IF;

  SELECT p.new_phone_e164, p.old_otp_id, p.new_otp_id, p.expires_at, p.completed_at, p.created_at
  INTO r
  FROM ctrlz.phone_change_requests p
  WHERE p.tenant_id = v_tenant AND p.id = p_request_id
  FOR UPDATE;
  IF NOT FOUND OR r.completed_at IS NOT NULL OR r.expires_at <= pg_catalog.now() THEN
    RETURN QUERY SELECT 'invalid'::text;
    RETURN;
  END IF;

  PERFORM 1 FROM ctrlz.otp_challenges o
  WHERE o.id = r.old_otp_id AND o.phone_e164 = v_old AND o.purpose = 'phone_old'
    AND o.consumed_at >= r.created_at AND o.consumed_at > pg_catalog.now() - interval '10 minutes';
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'invalid'::text;
    RETURN;
  END IF;
  PERFORM 1 FROM ctrlz.otp_challenges o
  WHERE o.id = r.new_otp_id AND o.phone_e164 = r.new_phone_e164 AND o.purpose = 'phone_new'
    AND o.consumed_at >= r.created_at AND o.consumed_at > pg_catalog.now() - interval '10 minutes';
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'invalid'::text;
    RETURN;
  END IF;

  BEGIN
    UPDATE ctrlz.users u SET phone_e164 = r.new_phone_e164, phone_verified_at = pg_catalog.now()
    WHERE u.tenant_id = v_tenant AND u.id = v_user;
    UPDATE ctrlz.phone_change_requests p SET completed_at = pg_catalog.now()
    WHERE p.tenant_id = v_tenant AND p.id = p_request_id;
  EXCEPTION WHEN unique_violation THEN
    -- The number belongs to someone else. Only a person who holds that SIM
    -- gets this far, so the outcome may say so.
    RETURN QUERY SELECT 'unavailable'::text;
    RETURN;
  END;

  -- The person proved both numbers: a change of the one they just left has nothing to do.
  PERFORM ctrlz_fn.admin_phone_change_end_system(v_user);

  RETURN QUERY SELECT 'ok'::text;
END
$function$;
-- +goose StatementEnd

RESET ROLE;

-- 4. Leaving the active state ends what waits ------------------------------------------------------------------------------------
-- A person of a suspended or deleted account cannot sign in to cancel, so no change waits it out. As a trigger, no route that moves
-- the status can forget it. The end is written for the tenant of the call, so a status moved outside its own scope is refused.
-- A superuser session has no tenant context and is not asked, as in tenants_status_moves (0139).
-- +goose StatementBegin
CREATE FUNCTION ctrlz.tenants_ends_phone_changes() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD.status = 'active' AND NEW.status <> 'active' AND pg_catalog.current_setting('is_superuser') <> 'on' THEN
    IF ctrlz.current_tenant_id() IS DISTINCT FROM NEW.id THEN
      RAISE EXCEPTION 'an account leaves the active state in its own tenant context'
        USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'tenants_ends_phone_changes';
    END IF;
    PERFORM ctrlz_fn.admin_phone_change_end_system(NULL);
  END IF;
  RETURN NULL;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz.tenants_ends_phone_changes() FROM PUBLIC;
-- ctrlz:compatible tenants
CREATE TRIGGER tenants_ends_phone_changes AFTER UPDATE OF status ON ctrlz.tenants
  FOR EACH ROW EXECUTE FUNCTION ctrlz.tenants_ends_phone_changes();

SET ROLE ctrlz_auth;
-- ctrlz:compatible ctrlz_fn
REVOKE CREATE ON SCHEMA ctrlz_fn FROM ctrlz_scoped;
RESET ROLE;
