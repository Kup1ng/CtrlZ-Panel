-- ctrlz:expand
-- P4b, gate finding GATEP4BP-S1-4 (docs/specs/p4b-proxy.md 6.3): the worker may close the job_stuck alert of a locations_changed job. The job raises a
-- critical alert when it keeps losing lock races and then usually finishes; without this the alert stayed open until an admin acknowledged it, one more
-- for every job that was ever stuck.
--
-- The list is the thirty-six of 0171 and locations_changed (thirty-seven in all), repeated whole because CREATE OR REPLACE replaces the body. A later
-- migration that changes this function must repeat all thirty-seven. backup_recipients_changed stays off the list: only an ack ends it.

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
                              'upgrade_failed', 'plan_change', 'locations_changed']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd

RESET ROLE;
