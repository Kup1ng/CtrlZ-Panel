-- ctrlz:expand
-- P7, package B1 (docs/specs/p7-admin-ops.md 3 items 1, 6, 7, 8, 9, 15, 18, 19): the functions on the tables of 0139.
--
--  1. ctrlz_fn.tenant_phones_unsettled(), the read of restore_phones that the trigger tenants_status_moves asks.
--  2. tenant_plan() returns the plan's description; announcements_for_tenant() returns the new columns and the plan's rows.
--  3. endpoint_pair_ips() hands out an address only while both nodes of the pair are active (item 18).
--  4. tenant_notice_sms() knows the four admin kinds (item 19).
--  5. admin_user_reset, admin_reissue_one_time_password (replaced), admin_revoke_user_tokens, admin_tenant_usage (items 6, 7).
--  6. admin_begin_delete, admin_undo_delete, and tenant_begin_delete and worker_purge_tenant with account_erasures (items 7, 8).
--  7. admin_set_node_target, owned by ctrlz_auth because nodes is a global table (item 15).
--
-- The lock order of a user action is the built one: tenants, users, recovery_codes, auth_tickets, webauthn_credentials, sessions,
-- refresh_tokens, api_tokens, notifications, tenant_audit_log, sms_outbox, admin_action_days (the rank of sms_counters), alerts, then
-- the configuration band (user_resets, account_erasures, endpoints, ip_claims and the link tables), the outbox, and audit_log last,
-- which is the route's. A function that has a daily limit takes it after everything that can refuse for another reason, and does
-- the whole body inside one block with an exception handler, so a limit met late undoes what the function did before it.

-- +goose Up

SET ROLE ctrlz_auth;
-- ctrlz_scoped owns the functions that act for one tenant. It keeps USAGE on ctrlz_fn for good (a function of its own calls
-- auth_tickets_revoke and tenant_notice_sms); CREATE is the schema owner's grant for the length of this file only.
GRANT USAGE, CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_scoped;

-- 1. The read the status trigger asks. ----------------------------------------------------------------------------------------
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.tenant_phones_unsettled() RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT EXISTS (SELECT 1 FROM ctrlz.restore_phones p WHERE p.tenant_id = ctrlz.current_tenant_id()) $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.tenant_phones_unsettled() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.tenant_phones_unsettled() TO ctrlz_admin;

-- 2. tenant_plan and announcements_for_tenant ---------------------------------------------------------------------------------
DROP FUNCTION ctrlz_fn.tenant_plan();
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.tenant_plan()
RETURNS TABLE (plan_id uuid, name text, max_profiles integer, max_endpoints integer, max_clients_per_endpoint integer,
               max_authorized_ips integer, max_api_tokens integer, max_rules_per_request integer,
               max_rules_per_profile integer, max_wildcards_per_profile integer, max_realtime_sessions integer,
               max_publishes_per_hour integer, max_ip_claims integer, description text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
  -- The effective limits: the tenant's own value where it has one, the plan's otherwise (as built in 0074). The description is
  -- the plan's and is not a limit.
  SELECT p.id, p.name,
         COALESCE(te.max_profiles, p.max_profiles), COALESCE(te.max_endpoints, p.max_endpoints),
         COALESCE(te.max_clients_per_endpoint, p.max_clients_per_endpoint), COALESCE(te.max_authorized_ips, p.max_authorized_ips),
         COALESCE(te.max_api_tokens, p.max_api_tokens), COALESCE(te.max_rules_per_request, p.max_rules_per_request),
         COALESCE(te.max_rules_per_profile, p.max_rules_per_profile), COALESCE(te.max_wildcards_per_profile, p.max_wildcards_per_profile),
         COALESCE(te.max_realtime_sessions, p.max_realtime_sessions), COALESCE(te.max_publishes_per_hour, p.max_publishes_per_hour),
         COALESCE(te.max_ip_claims, p.max_ip_claims), p.description
  FROM ctrlz.tenants t
  JOIN ctrlz.plans p ON p.id = t.plan_id
  LEFT JOIN ctrlz.tenant_entitlements te ON te.tenant_id = t.id
  WHERE t.id = ctrlz.current_tenant_id()
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.tenant_plan() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.tenant_plan() TO ctrlz_tenant, ctrlz_worker;

DROP FUNCTION ctrlz_fn.announcements_for_tenant();
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.announcements_for_tenant()
RETURNS TABLE (id uuid, audience text, body text, starts_at timestamptz, ends_at timestamptz,
               title text, title_en text, body_en text, severity text, banner boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
  SELECT a.id, a.audience, a.body, a.starts_at, a.ends_at, a.title, a.title_en, a.body_en, a.severity, a.banner
  FROM ctrlz.announcements a
  WHERE ctrlz.current_tenant_id() IS NOT NULL
    -- One line, so that the test that rewrites the function without its tenant predicate cuts exactly this text.
    AND (a.audience = 'all' OR a.tenant_id = ctrlz.current_tenant_id() OR (a.audience = 'plan' AND a.plan_id = ctrlz.tenant_plan_id()))
    AND a.cancelled_at IS NULL
    AND a.starts_at <= pg_catalog.now()
    AND (a.ends_at IS NULL OR a.ends_at > pg_catalog.now())
  ORDER BY a.starts_at DESC, a.id
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.announcements_for_tenant() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.announcements_for_tenant() TO ctrlz_tenant;

-- 3. endpoint_pair_ips (item 18) ----------------------------------------------------------------------------------------------
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.endpoint_pair_ips()
RETURNS TABLE (endpoint_id uuid, primary_dns_ip inet, fallback_dns_ip inet)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
  -- A revoked or retired node's address may be given to another operator one day, so an Endpoint is handed out only while both
  -- nodes of its pair are active; P3's view is then not ready, exactly as for an Endpoint with no pair.
  SELECT e.id, pn.dns_advertised_ip, fn.dns_advertised_ip
  FROM ctrlz.endpoints e
  CROSS JOIN ctrlz.public_settings ps
  LEFT JOIN ctrlz.node_pairs gp ON gp.id = ps.global_pair_id
  JOIN ctrlz.nodes pn ON pn.id = COALESCE(e.pair_override_node_a, gp.primary_node_id) AND pn.status = 'active'
  JOIN ctrlz.nodes fn ON fn.id = COALESCE(e.pair_override_node_b, gp.fallback_node_id) AND fn.status = 'active'
  WHERE e.tenant_id = ctrlz.current_tenant_id()
$$;
-- +goose StatementEnd

-- 4. tenant_notice_sms (item 19) ----------------------------------------------------------------------------------------------
-- The body of 0064 with the four kinds of an administrator's act. The count that bounds the messages is, for these, the notices of
-- the same kind that the tenant already holds from the last 24 hours (the audit row of an admin act names no user), and the notice
-- is already written, so it is one of the rows counted, as for the two built kinds.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.tenant_notice_sms(p_user_id uuid, p_notice_id uuid, p_cap integer)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant   uuid := ctrlz.current_tenant_id();
  v_template text;
  v_kind     text;
  v_phone    text;
  v_locale   text;
  v_n        bigint;
BEGIN
  IF v_tenant IS NULL OR p_user_id IS NULL OR p_notice_id IS NULL OR p_cap IS NULL THEN
    RETURN false;
  END IF;

  -- The kind of the notice names the template; any other kind of notice has no SMS.
  SELECT CASE n.kind WHEN 'passkey_added' THEN 'notice_passkey'
                     WHEN 'recovery_codes_regenerated' THEN 'notice_recovery'
                     WHEN 'admin_password_reset' THEN 'notice_admin_reset'
                     WHEN 'admin_totp_reset' THEN 'notice_admin_reset'
                     WHEN 'admin_passkeys_reset' THEN 'notice_admin_reset'
                     WHEN 'admin_account_delete' THEN 'notice_admin_delete' END,
         n.kind
    INTO v_template, v_kind
    FROM ctrlz.notifications n
   WHERE n.tenant_id = v_tenant AND n.id = p_notice_id;
  IF v_template IS NULL THEN
    RETURN false;
  END IF;

  -- Only a phone the account proved is told.
  SELECT u.phone_e164, u.locale INTO v_phone, v_locale
    FROM ctrlz.users u
   WHERE u.tenant_id = v_tenant AND u.id = p_user_id AND u.phone_verified_at IS NOT NULL;
  IF NOT FOUND THEN
    RETURN false;
  END IF;

  IF v_template IN ('notice_passkey', 'notice_recovery') THEN
    SELECT pg_catalog.count(*) INTO v_n
      FROM ctrlz.tenant_audit_log a
     WHERE a.tenant_id = v_tenant AND a.user_id = p_user_id
       AND a.action = CASE v_template WHEN 'notice_passkey' THEN 'passkey.add' ELSE 'recovery.regenerate' END
       AND a.at > pg_catalog.now() - interval '24 hours';
  ELSE
    SELECT pg_catalog.count(*) INTO v_n
      FROM ctrlz.notifications n
     WHERE n.tenant_id = v_tenant AND n.kind = v_kind
       AND n.created_at > pg_catalog.now() - interval '24 hours';
  END IF;
  IF ctrlz.cap_reached(v_n - 1, p_cap) THEN
    RETURN false;
  END IF;

  INSERT INTO ctrlz.sms_outbox (id, kind, phone_e164, template_key, locale)
  VALUES (p_notice_id, 'notice', v_phone, v_template, v_locale)
  ON CONFLICT DO NOTHING;
  RETURN FOUND;
END
$$;
-- +goose StatementEnd

-- 5. Users: reset, re-issue, tokens, usage ---------------------------------------------------------------------------------------

-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_revoke_user_tokens(p_user_id uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_n      integer;
BEGIN
  IF v_tenant IS NULL OR p_user_id IS NULL THEN
    RETURN 0;
  END IF;
  -- The ids are locked in id order in a statement of their own, as the sessions are, so two revocations meet in one order.
  -- (The subselect is laid out in its own way: the mutant of the sessions function in 0055 matches that function's text, and a
  -- second copy of the same lines here would make the registry read it as superseded.)
  UPDATE ctrlz.api_tokens a SET revoked_at = pg_catalog.now()
   WHERE a.tenant_id = v_tenant AND a.revoked_at IS NULL
     AND a.id = ANY (ARRAY(SELECT x.id FROM ctrlz.api_tokens x
                            WHERE x.tenant_id = v_tenant AND x.user_id = p_user_id AND x.revoked_at IS NULL
                            ORDER BY x.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.admin_revoke_user_tokens(p_user_id uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_revoke_user_tokens(p_user_id uuid) TO ctrlz_admin;

-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_tenant_usage(p_now timestamptz) RETURNS TABLE (key text, used integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
  -- What 7.3 and 7.4 show beside each limit. The keys are the names of the limits; a per-parent limit shows its largest parent.
  -- api_tokens.expires_at is on the application clock (clocks.yaml), so the instant a token is live at is the caller's, as for the
  -- statements of the store that count the same tokens.
  SELECT 'max_profiles', pg_catalog.count(*)::integer FROM ctrlz.profiles p WHERE p.tenant_id = ctrlz.current_tenant_id()
  UNION ALL
  SELECT 'max_endpoints', pg_catalog.count(*)::integer FROM ctrlz.endpoints e WHERE e.tenant_id = ctrlz.current_tenant_id()
  UNION ALL
  SELECT 'max_ip_claims', pg_catalog.count(*)::integer FROM ctrlz.ip_claims c
   WHERE c.tenant_id = ctrlz.current_tenant_id() AND c.state <> 'released'
  UNION ALL
  SELECT 'max_authorized_ips', pg_catalog.count(*)::integer FROM ctrlz.authorized_ips a
   WHERE a.tenant_id = ctrlz.current_tenant_id() AND a.source = 'manual'
  UNION ALL
  SELECT 'max_api_tokens', pg_catalog.count(*)::integer FROM ctrlz.api_tokens t
   WHERE t.tenant_id = ctrlz.current_tenant_id() AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > p_now)
  UNION ALL
  SELECT 'max_clients_per_endpoint', COALESCE(pg_catalog.max(n), 0)::integer FROM
    (SELECT pg_catalog.count(*) AS n FROM ctrlz.clients c
      WHERE c.tenant_id = ctrlz.current_tenant_id() AND c.source = 'manual' GROUP BY c.endpoint_id) per
  UNION ALL
  SELECT 'max_rules_per_profile', COALESCE(pg_catalog.max(n), 0)::integer FROM
    (SELECT pg_catalog.count(*) AS n FROM ctrlz.rules r WHERE r.tenant_id = ctrlz.current_tenant_id() GROUP BY r.profile_id) per
  UNION ALL
  SELECT 'max_wildcards_per_profile', COALESCE(pg_catalog.max(n), 0)::integer FROM
    (SELECT pg_catalog.count(*) AS n FROM ctrlz.rules r
      WHERE r.tenant_id = ctrlz.current_tenant_id() AND r.match_kind IN ('subdomains', 'glob') GROUP BY r.profile_id) per
  UNION ALL
  -- The users of the account that hold a password; the page of 5.1 shows whether the account can sign in with one.
  SELECT 'password_set', pg_catalog.count(*)::integer FROM ctrlz.users u
   WHERE u.tenant_id = ctrlz.current_tenant_id() AND u.password_hash IS NOT NULL
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.admin_tenant_usage(p_now timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_tenant_usage(p_now timestamptz) TO ctrlz_admin;

-- admin_user_reset (5.3). Reads decide the outcome first; the writes follow in the order of the lock ranks. The day count is the
-- last refusal, and the exception handler undoes what came before it.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_user_reset(p_user_id uuid, p_kind text, p_password_hash text)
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
      v_asked := r.totp_on OR (r.enforce AND v_has_pk AND v_no_lift);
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
REVOKE ALL ON FUNCTION ctrlz_fn.admin_user_reset(p_user_id uuid, p_kind text, p_password_hash text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_user_reset(p_user_id uuid, p_kind text, p_password_hash text) TO ctrlz_admin;

-- admin_reissue_one_time_password: the body of 0055 with the rules of 5.3's last paragraph. It answers too_soon while the user has
-- a totp or passkeys reset under 24 hours old and daily_limit at the bound, writes the password row and the day count, and, for a
-- user that has signed in, the notice, the message and the alert of step 5.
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
              pg_catalog.jsonb_build_object('user_id', p_user_id, 'kind', 'password'));
    END IF;
    INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind) VALUES (v_tenant, p_user_id, 'password');

    RETURN QUERY SELECT 'ok'::text, r.st = 'one_time_expired', v_expires;
  EXCEPTION WHEN SQLSTATE 'CZ0D1' THEN
    RETURN QUERY SELECT 'daily_limit'::text, false, NULL::timestamptz;
  END;
END
$$;
-- +goose StatementEnd

-- 6. The end of an account ---------------------------------------------------------------------------------------------------

-- The user's own deletion (P5 7.4) also records the request, so the purge has a row to wait on and the pipeline of 5.5 has one
-- shape for both ways in. ON CONFLICT DO NOTHING: a row left open by a restore is the host tool's to close (9.9).
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.tenant_begin_delete(p_delete_analytics boolean) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
BEGIN
  IF v_tenant IS NULL OR p_delete_analytics IS NULL THEN
    RETURN false;
  END IF;
  -- A hold that an admin put on the account, on one of its Endpoints or on one of its claims is a decision only an admin ends
  -- (PS 3, hold_blocks_delete); leaving the service is not a way round it.
  IF EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = v_tenant AND t.admin_hold)
     OR EXISTS (SELECT 1 FROM ctrlz.endpoints e WHERE e.tenant_id = v_tenant AND e.admin_hold)
     OR EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = v_tenant AND c.state = 'suspended') THEN
    RAISE EXCEPTION 'account_held' USING ERRCODE = 'CZ002';
  END IF;
  -- From active only: a suspended account is the admin's, and a deleting one has begun already.
  UPDATE ctrlz.tenants t
     SET status = 'deleting', deleted_at = pg_catalog.now(), delete_analytics = p_delete_analytics, purge_seq = NULL
   WHERE t.id = v_tenant AND t.status = 'active';
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics)
  VALUES (v_tenant, 'user', NOT p_delete_analytics)
  ON CONFLICT DO NOTHING;
  RETURN true;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_begin_delete(p_delete_analytics boolean) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_notice uuid;
  v_owner  uuid;
  v_sms    boolean := false;
BEGIN
  IF v_tenant IS NULL OR p_delete_analytics IS NULL THEN
    RETURN 'not_found';
  END IF;
  BEGIN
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
    UPDATE ctrlz.endpoints e SET admin_hold = false
     WHERE e.tenant_id = v_tenant AND e.admin_hold AND e.id = ANY (ARRAY(SELECT x.id FROM ctrlz.endpoints x
         WHERE x.tenant_id = v_tenant AND x.admin_hold ORDER BY x.id FOR NO KEY UPDATE));
    UPDATE ctrlz.ip_claims c SET state = 'released'
     WHERE c.tenant_id = v_tenant AND c.state = 'suspended' AND c.id = ANY (ARRAY(SELECT x.id FROM ctrlz.ip_claims x
         WHERE x.tenant_id = v_tenant AND x.state = 'suspended' ORDER BY x.id FOR NO KEY UPDATE));
    DELETE FROM ctrlz.setup_share_tokens s
     WHERE s.tenant_id = v_tenant AND s.id = ANY (ARRAY(SELECT x.id FROM ctrlz.setup_share_tokens x
         WHERE x.tenant_id = v_tenant ORDER BY x.id FOR UPDATE));
    DELETE FROM ctrlz.profile_download_tokens d
     WHERE d.tenant_id = v_tenant AND d.id = ANY (ARRAY(SELECT x.id FROM ctrlz.profile_download_tokens x
         WHERE x.tenant_id = v_tenant ORDER BY x.id FOR UPDATE));
    INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics)
    VALUES (v_tenant, 'admin', NOT p_delete_analytics)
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
REVOKE ALL ON FUNCTION ctrlz_fn.admin_begin_delete(p_delete_analytics boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_begin_delete(p_delete_analytics boolean) TO ctrlz_admin;

-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_undo_delete() RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_tenant uuid := ctrlz.current_tenant_id();
  v_erase  uuid;
BEGIN
  IF v_tenant IS NULL THEN
    RETURN 'not_found';
  END IF;
  -- Only an erasure that an administrator began, still open and under a day old. A user's own deletion, and any later one, is
  -- brought back by 9.9 alone.
  SELECT a.id INTO v_erase FROM ctrlz.account_erasures a
   WHERE a.tenant_id = v_tenant AND a.requested_by = 'admin' AND a.undone_at IS NULL AND a.done_at IS NULL
     AND a.requested_at > pg_catalog.now() - interval '24 hours'
   ORDER BY a.requested_at DESC LIMIT 1;
  IF v_erase IS NULL THEN
    RETURN CASE WHEN EXISTS (SELECT 1 FROM ctrlz.tenants t WHERE t.id = v_tenant) THEN 'not_undoable' ELSE 'not_found' END;
  END IF;
  UPDATE ctrlz.tenants t SET status = 'active', deleted_at = NULL, purge_seq = NULL
   WHERE t.id = v_tenant AND t.status = 'deleting' AND t.deleted_at > pg_catalog.now() - interval '24 hours';
  IF NOT FOUND THEN
    RETURN 'not_undoable';
  END IF;
  INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
  VALUES (v_tenant, 'account_undeleted', 'warning', '{}'::jsonb);
  INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
  VALUES (v_tenant, NULL, 'account.undelete', NULL, '{}'::jsonb);
  UPDATE ctrlz.account_erasures a SET undone_at = pg_catalog.now() WHERE a.id = v_erase;
  INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
  VALUES (v_tenant, 'endpoint_set', v_tenant, pg_catalog.uuidv7())
  ON CONFLICT DO NOTHING;
  RETURN 'ok';
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.admin_undo_delete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_undo_delete() TO ctrlz_admin;
RESET ROLE;

SET ROLE ctrlz_auth;

-- worker_purge_tenant: the body of 0108 with one more condition, an open erasure row (3 item 8): a tenant that no request names
-- is not purged, however its status came to be 'deleting'.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.worker_purge_tenant(p_id uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  DELETE FROM ctrlz.tenants t
   WHERE t.id = p_id
     AND t.status = 'deleting'
     AND t.deleted_at < pg_catalog.now() - interval '24 hours'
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

-- 7. admin_set_node_target (10.3) -------------------------------------------------------------------------------------------------
-- The raise rules, in one place, so code running as ctrlz_admin cannot restart two nodes together. The nodes are locked in id order
-- first, which also makes two calls meet in one order. The installed version is what the node reported for its node bundle.
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.admin_set_node_target(p_node uuid, p_version bigint) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_status    text;
  v_target    bigint;
  v_installed bigint;
  v_last_set  timestamptz;
  v_last_clr  timestamptz;
BEGIN
  IF p_node IS NULL OR (p_version IS NOT NULL AND p_version <= 0) THEN
    RETURN 'not_found';
  END IF;
  PERFORM 1 FROM ctrlz.nodes n ORDER BY n.id FOR NO KEY UPDATE;

  SELECT n.status, n.target_version,
         COALESCE((SELECT (b.value ->> 'installed_version')::bigint
                     FROM pg_catalog.jsonb_array_elements(CASE WHEN pg_catalog.jsonb_typeof(n.version_info -> 'bundles') = 'array'
                                                               THEN n.version_info -> 'bundles' ELSE '[]'::jsonb END) b
                    WHERE b.value ->> 'kind' = 'node' AND b.value ->> 'installed_version' ~ '^[0-9]{1,18}$' LIMIT 1), 0)
    INTO v_status, v_target, v_installed
    FROM ctrlz.nodes n WHERE n.id = p_node;
  IF NOT FOUND THEN
    RETURN 'not_found';
  END IF;

  IF p_version IS NULL THEN
    -- A clear of a NULL target changes nothing. A clear leaves the target NULL and the time at now, which is what the ten minutes of
    -- the next raise are counted from.
    IF v_target IS NULL THEN
      RETURN 'ok';
    END IF;
    UPDATE ctrlz.nodes n SET target_version = NULL, target_set_at = pg_catalog.now() WHERE n.id = p_node;
    RETURN 'ok';
  END IF;

  IF v_status <> 'active' THEN
    RETURN 'not_active';
  END IF;
  IF p_version < v_installed THEN
    RETURN 'below_installed';
  END IF;
  IF EXISTS (SELECT 1 FROM ctrlz.nodes o
              WHERE o.id <> p_node AND o.status = 'active' AND o.target_version IS NOT NULL
                AND COALESCE((SELECT (b.value ->> 'installed_version')::bigint
                                FROM pg_catalog.jsonb_array_elements(CASE WHEN pg_catalog.jsonb_typeof(o.version_info -> 'bundles') = 'array'
                                                                          THEN o.version_info -> 'bundles' ELSE '[]'::jsonb END) b
                               WHERE b.value ->> 'kind' = 'node' AND b.value ->> 'installed_version' ~ '^[0-9]{1,18}$' LIMIT 1), 0)
                    < o.target_version) THEN
    RETURN 'other_node_pending';
  END IF;
  SELECT pg_catalog.max(o.target_set_at) FILTER (WHERE o.target_version IS NOT NULL),
         pg_catalog.max(o.target_set_at) FILTER (WHERE o.target_version IS NULL)
    INTO v_last_set, v_last_clr
    FROM ctrlz.nodes o;
  IF (v_last_set IS NOT NULL AND v_last_set > pg_catalog.now() - interval '180 seconds')
     OR (v_last_clr IS NOT NULL AND v_last_clr > pg_catalog.now() - interval '10 minutes') THEN
    RETURN 'too_soon';
  END IF;
  UPDATE ctrlz.nodes n SET target_version = p_version, target_set_at = pg_catalog.now() WHERE n.id = p_node;
  RETURN 'ok';
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.admin_set_node_target(p_node uuid, p_version bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.admin_set_node_target(p_node uuid, p_version bigint) TO ctrlz_admin;

REVOKE CREATE ON SCHEMA ctrlz_fn FROM ctrlz_scoped;
RESET ROLE;
