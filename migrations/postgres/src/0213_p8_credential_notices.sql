-- ctrlz:expand
-- P8, lane ACCOUNT (docs/specs/p1-auth.md 12.4, owner decision D167 item 7): a change of the password and turning the
-- authenticator on or off are security notices, told by SMS too when a gateway can send one.
--
--  1. The SMS key notice_credential, one for the three kinds (each template is a registration with the provider). A deletion an
--     administrator took back (p7-admin-ops 5.11) takes no key of its own: ten are the whole of the smallest tier that holds them
--     (p1-auth 9.9), so it shares notice_admin_reset, whose words are made to fit both.
--  2. tenant_notice_sms again: the body of 0140 with the four kinds, and it queues nothing while no gateway can send. It used
--     to queue a row nobody sends and answer true, so the alert of an administrator's act read "warning", which means an SMS
--     went, where it must read "critical" (p7-admin-ops 5.3 and 5.5). The product is meant to run with no gateway at all.
--
-- The count that bounds the messages is, for the new kinds as for the administrator's, the notices of that kind from the last 24
-- hours: the notice is written first, so it is one of the rows counted. The read of sms_gateways is the grant of 0212.

-- +goose Up

SET LOCAL search_path = pg_catalog;

-- The previous release queues none of the new key, and the list only grows.
-- ctrlz:compatible sms_outbox
ALTER TABLE ctrlz.sms_outbox DROP CONSTRAINT sms_outbox_notice_bare;
-- ctrlz:compatible sms_outbox
ALTER TABLE ctrlz.sms_outbox ADD CONSTRAINT sms_outbox_notice_bare CHECK (kind <> 'notice'
  OR (params_ct IS NULL AND gateway_id IS NULL
      AND template_key IN ('notice_passkey', 'notice_recovery', 'notice_admin_reset', 'notice_admin_delete', 'notice_phone_change',
                           'notice_credential')));

-- A new key, which the previous release never names. One billed part (AUTH 9.4): 62 UCS-2 units in Persian. Persian is the only
-- language sent (D167 item 16); the English row is kept so the template table holds both languages of every key.
-- ctrlz:compatible sms_templates
INSERT INTO ctrlz.sms_templates (key, locale, body) VALUES
  ('notice_credential', 'fa', 'رمز یا Authenticator حساب Ctrl Z عوض شد. نبودید؟ بازیابی کنید.'),
  ('notice_credential', 'en', 'Ctrl Z: your password or authenticator changed. Not you? Use forgot password.')
ON CONFLICT (key, locale) DO NOTHING;

-- notice_admin_reset now also tells of a deletion taken back, so it no longer says "your sign-in was reset". Each row is changed only
-- while it still holds the text of 0139, so a body an operator edited is never overwritten (the way of 0041). 61 UCS-2 units in Persian.
-- ctrlz:compatible sms_templates
UPDATE ctrlz.sms_templates SET body = 'پشتیبانی در حساب Ctrl Z تغییری داد. نبودید؟ با ما تماس بگیرید'
 WHERE key = 'notice_admin_reset' AND locale = 'fa' AND body = 'ورود حساب Ctrl Z بازنشانی شد. شما نبودید؟ با ما تماس بگیرید';
-- ctrlz:compatible sms_templates
UPDATE ctrlz.sms_templates SET body = 'Ctrl Z: support made a change to your account. If this was not you, contact support.'
 WHERE key = 'notice_admin_reset' AND locale = 'en' AND body = 'Ctrl Z: support reset your account sign-in. If this was not you, contact support.';

SET ROLE ctrlz_auth;
-- CREATE on the schema is the schema owner's grant for the length of this file only, as in 0212.
GRANT CREATE ON SCHEMA ctrlz_fn TO ctrlz_scoped;
RESET ROLE;

SET ROLE ctrlz_scoped;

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
                     WHEN 'password_changed' THEN 'notice_credential'
                     WHEN 'totp_enabled' THEN 'notice_credential'
                     WHEN 'totp_disabled' THEN 'notice_credential'
                     WHEN 'admin_password_reset' THEN 'notice_admin_reset'
                     WHEN 'admin_totp_reset' THEN 'notice_admin_reset'
                     WHEN 'admin_passkeys_reset' THEN 'notice_admin_reset'
                     WHEN 'account_undeleted' THEN 'notice_admin_reset'
                     WHEN 'admin_account_delete' THEN 'notice_admin_delete' END,
         n.kind
    INTO v_template, v_kind
    FROM ctrlz.notifications n
   WHERE n.tenant_id = v_tenant AND n.id = p_notice_id;
  IF v_template IS NULL THEN
    RETURN false;
  END IF;

  -- With no gateway that can send there is no message and no row: the predicate of auth_public_config.
  IF NOT EXISTS (SELECT 1 FROM ctrlz.sms_gateways g WHERE g.role IN ('primary', 'fallback') AND NOT g.unusable_now) THEN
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

RESET ROLE;
SET ROLE ctrlz_auth;
-- ctrlz:compatible ctrlz_fn
REVOKE CREATE ON SCHEMA ctrlz_fn FROM ctrlz_scoped;
RESET ROLE;
