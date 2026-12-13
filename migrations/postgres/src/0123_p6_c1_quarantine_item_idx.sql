-- P6, package C1 (docs/specs/p6-catalog.md 6.5): an index on the item of the open quarantine reports.
--
-- The compiler's compensation asks, on every pass (at most every 5 s), which held table hashes of the current and previous catalog versions
-- two active nodes reported for the same reason (store.CompilerFailedCatalogVersions). The table's only index starts with node_id, so a read
-- by item was a scan of the whole table, and nothing prunes it: a node writes up to QuarantineReport rows an hour with a seq of its own
-- choosing, and a revoked node's rows stay. The partial index keeps the read to the few open rows that name a live hash, whatever the size of
-- the table. It is partial on the same predicate the query has (cleared_at IS NULL), so a cleared report never costs the read anything.
--
-- A new file and not an edit of 0100: a published migration is never edited (applied.sum).

-- +goose Up

SET LOCAL search_path = pg_catalog;

CREATE INDEX node_quarantine_item_open_idx ON ctrlz.node_quarantine (item) WHERE cleared_at IS NULL;
