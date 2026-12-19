-- ctrlz:expand
-- Package C1 of P7 (docs/specs/p7-admin-ops.md 9.8): node_alert_close gains node_ahead_of_log.
--
-- The hub raises node_ahead_of_log (critical) when a node's Heartbeat.applied_seq is above the head of the panel's log, which a restore whose
-- head floor missed what a node holds can cause. It is about one node and keyed by the node's id like the kinds of P4b, so it ends the way they
-- do: the hub asks node_alert_close when the node reports a sequence that is not above the head again. Without the kind in the list the call
-- would close nothing and say nothing (it returns 0 for a kind it does not know), and only an admin's ack would end the alert.
--
-- The body of 0121 is repeated whole, because CREATE OR REPLACE replaces it: the thirteen kinds stay and one is added (fourteen in all). A later
-- migration that changes this function repeats all fourteen. log_restart_clock is a compiler alert of the kind `compiler` (reason in its
-- params) and needs no function.

-- +goose Up

SET ROLE ctrlz_auth;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.node_alert_close(p_kind text, p_node uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  -- The ordered shape of every multi-row writer (db-r16-19): the open row of a kind and a node is one by
  -- alerts_open_key_uq, but that index is partial, so the statement names its rows by id, locked in id order.
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_node::pg_catalog.text
      AND s.kind = ANY (ARRAY['nft_failed', 'xray_down', 'block_key_missing', 'grants_full', 'xray_stuck',
                              'location_down', 'xray_upgrade_blocked', 'proxy_unreachable',
                              'root_refused', 'root_zone_refused', 'root_stale_isolated', 'host_filter',
                              'catalog_node_lag', 'node_ahead_of_log']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd

RESET ROLE;
