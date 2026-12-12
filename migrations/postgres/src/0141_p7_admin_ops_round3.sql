-- ctrlz:expand
-- P7, package B1, round 3 (docs/specs/p7-admin-ops.md 3 item 7, 5.3 step 3): two fixes on 0139 and 0140, which were published and are
-- never edited (applied-migrations-are-frozen), so they come as a migration.
--
--  1. The key-ordered deletes of admin_user_reset (recovery_codes) and admin_begin_delete (setup_share_tokens, profile_download_tokens)
--     lock their rows with FOR UPDATE, and Postgres asks UPDATE on at least one column of a table for any row lock, whether or not a row
--     matches. ctrlz_scoped held SELECT and DELETE there, so every TOTP reset and every account deletion raised 42501 (P7B1-r3-1, r3-2).
--     It gets UPDATE on created_at of the three tables: a column of the "free" kind of guarded.yaml that no function writes, so the grant
--     adds the lock and nothing else.
--  2. admin_user_reset asked "does the login ask for more than the password" with any passkey row of the user, while the login asks only
--     when passkeys are on, an RP ID is set and a credential of that RP ID is not stale. ctrlz_scoped reads webauthn_config.enabled for it
--     (it already reads rp_id), and the function is replaced with that one change (P7B1-r3-3). CREATE OR REPLACE keeps the owner and the
--     EXECUTE grant of ctrlz_admin.

-- +goose Up

GRANT UPDATE (created_at) ON ctrlz.recovery_codes, ctrlz.setup_share_tokens, ctrlz.profile_download_tokens TO ctrlz_scoped;
GRANT SELECT (enabled) ON ctrlz.webauthn_config TO ctrlz_scoped;

SET ROLE ctrlz_auth;
-- CREATE on the schema is the schema owner's grant for the length of this file only, as in 0140.
GRANT CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_scoped;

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
  v_live_pk  boolean;
  v_has_totp boolean;
  v_no_lift  boolean;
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
           u.enforce_passkey AS enforce, u.password_expires_at AS pw_expires, t.status AS status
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
    -- Whether the login would ask for a passkey, which is what the rule of step 3 means: passkeys switched on, an RP ID set, and a
    -- credential of the user that is not stale and belongs to that RP ID (internal/auth/login: PasskeyEnabled, RPID, PasskeyLiveCount).
    -- A credential that is stale, of another RP ID, or behind a switch that is off asks for nothing, so Enforce does not count then
    -- (P7B1-r3-3: with the switch off, a password set here would alone open an account whose row says Enforce).
    SELECT EXISTS (SELECT 1 FROM ctrlz.webauthn_credentials w, ctrlz.webauthn_config c
                    WHERE w.tenant_id = v_tenant AND w.user_id = p_user_id AND w.stale_at IS NULL
                      AND c.enabled AND c.rp_id <> '' AND w.rp_id = c.rp_id)
      INTO v_live_pk;
    -- enforce_lift_at is on the application clock (clocks.yaml) and the statement above reads the database clock through
    -- credential_state, so the column is read here, on its own, under the lock that statement took. Only whether it is set matters.
    SELECT u.enforce_lift_at IS NULL INTO v_no_lift FROM ctrlz.users u WHERE u.tenant_id = v_tenant AND u.id = p_user_id;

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
      v_asked := r.totp_on OR (r.enforce AND v_live_pk AND v_no_lift);
      IF r.st IN ('one_time_live', 'one_time_expired') THEN
        -- AUTH 10.7's route takes exactly an admin-issued password of a user with no second factor of any kind.
        IF NOT v_has_totp AND NOT r.enforce AND NOT v_has_pk THEN
          RETURN QUERY SELECT 'use_reissue'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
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
            pg_catalog.jsonb_build_object('user_id', p_user_id, 'kind', p_kind));
    INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind) VALUES (v_tenant, p_user_id, p_kind);

    RETURN QUERY SELECT 'ok'::text, NULL::timestamptz, v_expires, v_sessions, v_tokens;
  EXCEPTION WHEN SQLSTATE 'CZ0D1' THEN
    RETURN QUERY SELECT 'daily_limit'::text, NULL::timestamptz, NULL::timestamptz, 0, 0;
  END;
END
$$;
-- +goose StatementEnd

RESET ROLE;

SET ROLE ctrlz_auth;
REVOKE CREATE ON SCHEMA ctrlz_fn FROM ctrlz_scoped;
RESET ROLE;
