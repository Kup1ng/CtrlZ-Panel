-- Only a restore with no facts runs this (ends.go): every waiting change of number ends, with the notice and the account's audit row that
-- admin_phone_change_end_system writes, so the person whose banner goes is told. A replay ends and applies them by the facts instead. A
-- schema without the table has none. The whole table in one statement, as the other ends are: nothing else is connected.
DO $$
DECLARE n bigint := 0;
BEGIN
  IF to_regclass('ctrlz.admin_phone_changes') IS NOT NULL THEN
    EXECUTE $q$WITH done AS (
        UPDATE ctrlz.admin_phone_changes SET ended_at = now(), outcome = 'cancelled_system'
         WHERE ended_at IS NULL
        RETURNING tenant_id, id, user_id),
      told AS (
        INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params)
        SELECT d.tenant_id, 'admin_phone_change_ended', 'warning', jsonb_build_object('by', 'system') FROM done d),
      logged AS (
        INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, target, params)
        SELECT d.tenant_id, NULL, 'phone.admin_cancel', d.user_id::text, jsonb_build_object('change_id', d.id, 'by', 'system') FROM done d)
      SELECT count(*) FROM done$q$ INTO n;
  END IF;
  PERFORM pg_temp.note('phone_changes_ended', n);
END $$;
