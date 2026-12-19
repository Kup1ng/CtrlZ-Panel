-- ctrlz:expand
-- Integration int-24 (P7B6 on top of P7B2F): worker_alert_close keeps plan_change. This is the fix forward of 0170.
--
-- Package B2F added plan_change to the list in 0164 and package B6 wrote 0169 and 0170 from the list of 0121, before 0164 existed. Each lane
-- was right alone; the two migrations in one chain were not: 0170 replaces the body of 0164 and drops plan_change, so a plan_change job that
-- lost lock races, raised its job_stuck alert and then finished would leave the alert open for ever (the worker could not close it).
-- 0164 told package B6 to keep every kind of its list; this migration is that repair, as a new file because 0170 was published
-- (applied-migrations-are-frozen: a published migration is never edited).
--
-- The list is the thirty-five of 0170 and plan_change (thirty-six in all), repeated whole because CREATE OR REPLACE replaces the body. A later
-- migration that changes this function must repeat all thirty-six. backup_recipients_changed stays off the list: only an ack ends it.

-- +goose Up

SET ROLE ctrlz_auth;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.worker_alert_close(p_kind text, p_key text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  -- The ordered shape of every multi-row writer (db-r16-19): one open row of a kind and a key is all there is, but the open-key index is
  -- partial, so the statement names its rows by id, locked in id order.
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_key
      AND s.kind = ANY (ARRAY['update_failed', 'update_stale', 'update_available', 'trust_expiring', 'trust_critical',
                              'cert_renew_failed', 'cert_expiring', 'cert_critical', 'cert_revoke_pending', 'cert_apply_late',
                              'caa_missing', 'acme_waiting_node', 'acme_terms_changed', 'host_firewall',
                              'catalog_source_stale', 'catalog_change_held', 'catalog_filter_unavailable', 'catalog_sentinel',
                              'catalog_build_failed', 'catalog_restored', 'catalog_failed',
                              'backup_status_stale', 'backup_wal_late', 'backup_base_late', 'backup_clickhouse_late', 'backup_gap',
                              'backup_no_recipient', 'backup_verify_failed', 'audit_chain_broken',
                              'backup_no_offsite', 'backup_offsite_late', 'backup_disk', 'old_data_volume', 'rehearsal_late',
                              'upgrade_failed', 'plan_change']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd

RESET ROLE;
