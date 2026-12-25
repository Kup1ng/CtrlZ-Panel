package facts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// This file is the restore's half of the log restart of p7-admin-ops 9.8 (the compiler's half is internal/compiler/restart.go).
//
// A node never goes back (SC 9.6), and a restored database's log is older than what the nodes hold. So a restore does not keep the log it brought: it empties
// config_log, config_snapshot and node_quarantine, writes restore_state with the head floor (the greatest head anyone could hold) and sets log_restart_wanted.
// The hub then takes no Control stream and answers GetHead with Unavailable until the compiler has written a new log above the floor.

// RestartScript is the one superuser transaction of the log restart. The floor is monotonic: a restore run twice, or on a base that itself carried a floor,
// never lowers it. The numbers come from Go (the facts, the catalog head lines) and from the restored tables, all of it above the log's own head and every
// node's applied_seq; nothing in it is text.
//
// Why it does not wait for the facts: with no pinned facts (a restore to the end of the WAL on a new server) the restored tables and the catalog's head lines
// are all there is, and the floor is still above what they say.
func RestartScript(floor uint64, restoredTo string) string {
	at := "restored_to"
	if restoredTo != "" {
		at = "'" + restoredTo + "'::timestamptz"
	}
	return fmt.Sprintf(`BEGIN;
UPDATE ctrlz.restore_state SET log_restart_wanted = true,
  head_floor = greatest(coalesce(head_floor, 0), coalesce((SELECT max(seq) FROM ctrlz.config_log), 0), %d),
  restored_to = %s
 WHERE singleton;
DELETE FROM ctrlz.node_quarantine;
DELETE FROM ctrlz.config_snapshot;
DELETE FROM ctrlz.config_log;
COMMIT;
`, floor, at)
}

// FloorOf is the greatest head the facts and the catalog's head lines name: the log head of the newest database and the config sequence of the newest
// head line of the catalog. The restored log's own head is read in the script, where it is.
//
// A node's applied_seq is not a head and is not read: it is what the node says in its Heartbeat, stored with no bound, and a node can never be ahead of
// the log head of the newest database, so a value above the heads is only a choice of the node (a compromised one could pick the end of a bigint and break
// the new log for every node, C1-r1-6). NodesAhead names the ones that claim to be.
func FloorOf(f *Facts, catalogSeq int64) (uint64, error) {
	var floor uint64
	if catalogSeq > 0 {
		floor = uint64(catalogSeq)
	}
	if f == nil {
		return floor, nil
	}
	for _, r := range f.Rows["log_head"] {
		var row struct {
			Seq *int64 `json:"seq"`
		}
		if err := json.Unmarshal(r, &row); err != nil {
			return 0, errors.New("facts: the log head is not a number")
		}
		if row.Seq != nil && *row.Seq > 0 && uint64(*row.Seq) > floor {
			floor = uint64(*row.Seq)
		}
	}
	return floor, nil
}

// NodesAhead counts the nodes of the facts whose applied_seq is above the floor: a node is never ahead of the log, so each is a report that cannot be true
// (it is also raised by the hub as node_ahead_of_log). The floor ignores them.
func NodesAhead(f *Facts, floor uint64) (int, error) {
	if f == nil {
		return 0, nil
	}
	n := 0
	for _, r := range f.Rows["nodes"] {
		var row struct {
			Applied *int64 `json:"applied_seq"`
		}
		if err := json.Unmarshal(r, &row); err != nil {
			return 0, errors.New("facts: a node row has no readable applied_seq")
		}
		if row.Applied != nil && *row.Applied > 0 && uint64(*row.Applied) > floor {
			n++
		}
	}
	return n, nil
}

// RestartLog runs the script. restoredTo is the time of a restore to a time (RFC 3339) or "" for the end of the WAL; it is parsed and written back in one
// fixed form, so no character of it reaches the statement.
func RestartLog(ctx context.Context, sc Scripter, f *Facts, catalogSeq int64, restoredTo string) (uint64, error) {
	floor, err := FloorOf(f, catalogSeq)
	if err != nil {
		return 0, err
	}
	at := ""
	if restoredTo != "" {
		t, err := time.Parse(time.RFC3339, restoredTo)
		if err != nil {
			return 0, errors.New("facts: the restore time is not RFC 3339")
		}
		at = t.UTC().Format("2006-01-02 15:04:05.000000-07")
	}
	if _, err := sc.RunScript(ctx, RestartScript(floor, at)); err != nil {
		return 0, fmt.Errorf("facts: the log restart was rolled back: %w", err)
	}
	return floor, nil
}
