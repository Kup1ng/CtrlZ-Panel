-- ctrlz:expand
-- P7, package B2F (docs/specs/p7-admin-ops.md 7.2 and 12, P7B4): a plan_change job that keeps losing lock races raises its job_stuck alert
-- and stays running (internal/worker/adminjobs). When the job then finishes, the condition is gone and the worker closes that alert, the
-- way every other alert of the worker closes with the condition. worker_alert_close closes only the kinds it lists, so plan_change is added.
--
--  1. worker_alert_close is the body of 0121 with the kind plan_change added to its list. Only the alert of the job that ran late is
--     closed by the worker; job_failed stays for an admin to acknowledge, because a failed walk left nodes on the old cap.
--
-- Package B6 (0169 to 0171) replaces this function again to add the backup kinds of 9.5. Its list must hold every kind of this one.

-- +goose Up

SET LOCAL search_path = pg_catalog;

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
                              'plan_change']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd

RESET ROLE;
