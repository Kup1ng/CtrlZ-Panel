-- ctrlz:expand
-- P7, package B6, round 2 (docs/specs/p7-admin-ops.md 9.5, P7B6-r1-17): worker_alert_close no longer ends backup_recipients_changed. This is the
-- fix forward of 0169, which was published with that kind on the list (applied-migrations-are-frozen: a published migration is never edited).
--
-- The row of backup_recipients_changed says that a recipient file changed, and only a person can say that was meant: an admin's ack ends it.
-- The worker has egress to SMS gateways, so it is given no way to close it. The watch never asked to, so no behaviour of it changes.
--
-- The list of 0169 is repeated whole, minus that one kind, because CREATE OR REPLACE replaces the body: the twenty-one of 0121 and the
-- fourteen of the watch stay (thirty-five in all). A later migration that changes this function must repeat this list too, in whole. The
-- statement keeps the ordered shape of 0117 (db-r16-19).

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
                              'upgrade_failed']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd

RESET ROLE;
