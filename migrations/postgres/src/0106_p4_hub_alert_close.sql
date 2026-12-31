-- P4, package HA (docs/specs/p4-nodes.md 7.3): the hub ends the alerts whose condition is over.
--
-- The hub raises an alert with INSERT only (PS 6) and 0105 gave it node_alert_close for the eight node kinds of P4b. The alerts the hub
-- itself raises about nodes and about its own state (a node's stream lost, a clock skew, a withdrawal that a failback ended, the NTS leaf
-- chrony now serves) stayed open for ever, so the operator's list filled with alerts that were no longer true. This adds the one other
-- door: hub_alert_close(kind, key) sets resolved_at of the open row of one kind and one params.key, for the kinds below and no other.
--
-- The key is text and not a uuid because three of the kinds are about the hub and not about a node: its key is a fixed word ('hub' or
-- 'panel') and the unusable wildcard's key is the certificate's id. alerts_open_key_uq (0011) already allows one open row for a kind and
-- a key. ctrlz_auth owns the function for the reason it owns node_alert_close and already holds the column grants it needs (0105).
--
-- A new file and not an edit of 0105, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.hub_alert_close(p_kind text, p_key text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  -- The ordered shape of every multi-row writer (db-r16-19): one open row of a kind and a key is all there is, but the open-key index
  -- is partial, so the statement names its rows by id, locked in id order.
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_key
      AND s.kind = ANY (ARRAY['node_stream_lost', 'node_clock_skew', 'node_revocation_pending', 'node_cannot_resolve',
                              'failover_withdrawal', 'failover_withdrawal_resolve', 'failover_event_not_committed',
                              'zone_invalid', 'wildcard_unusable', 'nts_leaf_written']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.hub_alert_close(text, text) FROM PUBLIC;
-- USAGE on ctrlz_fn is the hub's since 0105.
GRANT EXECUTE ON FUNCTION ctrlz_fn.hub_alert_close(text, text) TO ctrlz_hub;
RESET ROLE;
