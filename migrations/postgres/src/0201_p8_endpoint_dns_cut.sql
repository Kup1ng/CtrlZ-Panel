-- ctrlz:expand
-- Lane DNSCUT (docs/specs/p4-nodes.md 7.6a "On the panel"; Plan.md D167 item 2). A node that cannot read the policy of an Endpoint answers
-- SERVFAIL for it and sends a QuarantineReport of section policy_cut, again each hour while the cut stands. It never says that a cut ended.
--
-- node_quarantine.section tells such a row from the others, which keep the empty section: the hub follows the row with an alert and ends
-- the row when the reports stop (internal/hub/hubtel/cut.go), and a node rollout counts only the cuts that are new to it
-- (store.qNodeUpgradeRows). last_reported_at is when the node last said it, by the database's clock: the age rule reads it. Rows of before
-- this file take the moment it runs, and none of them is a cut row.
--
-- cut_alerted says the cut was given an alert of its own. A node is given only so many (store.CutAlertsPerNode); the cuts above that
-- share one alert of the node, endpoint_dns_cut_many.
--
-- ctrlz_fn.hub_cut_alerts_close ends both kinds by what the rows say and not by a key the caller names: an alert whose cut has no open
-- row any more, and the alert of a node that has no open cut left without one of its own. So an alert whose row went by another road (the
-- log restart of a restore deletes every node_quarantine row and keeps the alerts of the backup) does not stay open for good. The hub
-- holds no SELECT on alerts, so this is a definer function.

-- +goose Up

SET LOCAL search_path = pg_catalog;

ALTER TABLE ctrlz.node_quarantine ADD COLUMN section text NOT NULL DEFAULT '';
ALTER TABLE ctrlz.node_quarantine ADD COLUMN last_reported_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE ctrlz.node_quarantine ADD COLUMN cut_alerted boolean NOT NULL DEFAULT false;

-- The open cuts, which the hub lists every half minute, in a table that nothing prunes.
CREATE INDEX node_quarantine_cut_open_idx ON ctrlz.node_quarantine (node_id, item) WHERE section = 'policy_cut' AND cleared_at IS NULL;

GRANT SELECT (node_id, item, cleared_at, section, cut_alerted) ON ctrlz.node_quarantine TO ctrlz_auth;

SET ROLE ctrlz_auth;
-- +goose StatementBegin
CREATE FUNCTION ctrlz_fn.hub_cut_alerts_close() RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_closed integer;
BEGIN
  -- The item of a cut row is the Endpoint's id in hex, the alert spells it as a uuid.
  UPDATE ctrlz.alerts SET resolved_at = pg_catalog.now()
  WHERE id = ANY (ARRAY(
    SELECT s.id FROM ctrlz.alerts s
    WHERE s.resolved_at IS NULL
      AND ((s.kind = 'endpoint_dns_cut' AND NOT EXISTS (
             SELECT 1 FROM ctrlz.node_quarantine q
             WHERE q.section = 'policy_cut' AND q.cleared_at IS NULL AND q.node_id::pg_catalog.text = (s.params ->> 'node_id')
               AND q.item = pg_catalog.replace(s.params ->> 'endpoint_id', '-', '')))
        OR (s.kind = 'endpoint_dns_cut_many' AND NOT EXISTS (
             SELECT 1 FROM ctrlz.node_quarantine q
             WHERE q.section = 'policy_cut' AND q.cleared_at IS NULL AND NOT q.cut_alerted
               AND q.node_id::pg_catalog.text = (s.params ->> 'node_id'))))
    ORDER BY s.id FOR NO KEY UPDATE));
  GET DIAGNOSTICS v_closed = ROW_COUNT;
  RETURN v_closed;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ctrlz_fn.hub_cut_alerts_close() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ctrlz_fn.hub_cut_alerts_close() TO ctrlz_hub;
RESET ROLE;
