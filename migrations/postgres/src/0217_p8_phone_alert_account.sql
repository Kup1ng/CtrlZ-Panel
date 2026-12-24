-- ctrlz:expand
-- P8, review of int-46 (J46-trust3-5): the two admin alerts about a change of number did not say whose account it is, so the banner had no
-- link and another administrator had to find the account in the audit log while the 72 hours ran. Both now carry the tenant_id that the
-- alerts of a deletion carry. The number is in neither.
-- Both bodies are those of 0212 with that one change; the previous release calls both with the same arguments.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;
-- CREATE on the schema is the schema owner's grant for the length of this file only, as in 0140.
GRANT CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_scoped;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.admin_phone_change_request(p_user_id uuid, p_new_phone text)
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
    VALUES ('critical', 'user_phone_change_by_admin', pg_catalog.jsonb_build_object('tenant_id', v_tenant, 'user_id', p_user_id, 'change_id', v_id));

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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.worker_phone_change_apply(p_id uuid, p_now timestamptz)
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
            pg_catalog.jsonb_build_object('tenant_id', v_tenant, 'user_id', v_user, 'change_id', p_id, 'outcome', v_outcome));
  END IF;
  RETURN v_outcome;
END
$$;
-- +goose StatementEnd

RESET ROLE;

SET ROLE ctrlz_auth;
-- ctrlz:compatible ctrlz_fn
REVOKE CREATE ON SCHEMA ctrlz_fn FROM ctrlz_scoped;
RESET ROLE;
