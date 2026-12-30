-- P5, package P5F (docs/specs/p5-analytics.md 5.5, gate backlog): hub_alert_close ends the alerts of the analytics ingest whose condition is over.
--
-- B2 raises ten kinds (5.5) with INSERT only, and none of them was in hub_alert_close (0106, 0107), so a stream that was delayed, stopped
-- or full stayed an open alert after it had recovered, and only an admin's ack ended it. Asking the function to end one of them closed
-- nothing and said nothing: it returns the number of rows closed, and 0 is also the answer for a kind it does not know.
--
-- The six kinds added are the ones that describe a state that ends by itself:
--   hub_wal_full          a node's WAL is at its quota or its disk is short (key: the node's id)
--   clickhouse_disk       the ClickHouse disk is short (key: 'hub')
--   ingest_stopped        a stream is stopped by a failing ClickHouse (key: the stream, 'logs' or 'counters')
--   ingest_delayed        a stream's newest row is late behind a WAL that holds data (key: the stream)
--   node_log_budget       a node spent its day budget of log rows (key: the node's id)
--   node_spool_dropping   a node deletes log rows over its spool cap (key: the node's id)
-- The four that stay with an admin's ack are records of a loss that is over but did not undo itself: ingest_block_dropped (a block of
-- rows was thrown away), ingest_checkpoint_lost (a batch may be stored twice), ingest_wal_dropped (a WAL was read no more) and
-- log_batch_refused (a node sent a batch the hub refused). Their rows are what the operator checks the loss against.
--
-- The list of 0107 is repeated whole, because CREATE OR REPLACE replaces the body: the twelve it names stay. The statement keeps the
-- ordered shape of 0106 (db-r16-19). A new file and not an edit of 0107, which is applied on the test panel.

-- +goose Up

SET LOCAL search_path = pg_catalog;

SET ROLE ctrlz_auth;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ctrlz_fn.hub_alert_close(p_kind text, p_key text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL AND s.kind = p_kind AND (s.params ->> 'key') = p_key
      AND s.kind = ANY (ARRAY['node_stream_lost', 'node_clock_skew', 'node_revocation_pending', 'node_cannot_resolve',
                              'failover_withdrawal', 'failover_withdrawal_resolve', 'failover_event_not_committed',
                              'zone_invalid', 'wildcard_unusable', 'nts_leaf_written',
                              'node_address_role', 'node_outdated_free',
                              'hub_wal_full', 'clickhouse_disk', 'ingest_stopped', 'ingest_delayed',
                              'node_log_budget', 'node_spool_dropping']::pg_catalog.text[])
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd
RESET ROLE;
