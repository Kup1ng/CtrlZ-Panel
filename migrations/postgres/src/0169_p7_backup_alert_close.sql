-- ctrlz:expand
-- P7, package B6 (docs/specs/p7-admin-ops.md 9.5): worker_alert_close ends the alerts of the worker's watch over the backups and the upgrade.
--
-- The watch (internal/worker/adminops) raises with INSERT only (the built AlertOnce) under the key `panel` and ends its own alerts when the
-- condition is gone, and the function is the one door the worker has for that. It knew the fourteen kinds of p6-ops 6.6 and the seven of
-- p6-catalog 6.6 (0121). The fifteen added here are the table of 9.5:
--
--   backup_status_stale  backup_wal_late  backup_base_late  backup_clickhouse_late  backup_gap  backup_no_recipient
--   backup_recipients_changed  backup_verify_failed  audit_chain_broken  backup_no_offsite  backup_offsite_late
--   backup_disk  old_data_volume  rehearsal_late  upgrade_failed
--
-- backup_recipients_changed is on the list although the watch never closes it: an admin's ack ends that one (the row says a recipient file
-- changed, and only a person can say that was meant), and the list is the set of kinds this function may end, not a promise that the worker does.
--
-- The list of 0121 is repeated whole, because CREATE OR REPLACE replaces the body: the twenty-one it names stay. A later migration that
-- changes this function must repeat this list too, in whole. The statement keeps the ordered shape of 0117 (db-r16-19). A new file and not an
-- edit of 0121, which is applied on the test panel.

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
                              'backup_no_recipient', 'backup_recipients_changed', 'backup_verify_failed', 'audit_chain_broken',
                              'backup_no_offsite', 'backup_offsite_late', 'backup_disk', 'old_data_volume', 'rehearsal_late',
                              'upgrade_failed']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd

RESET ROLE;
