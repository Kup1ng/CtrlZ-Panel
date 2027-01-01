package facts

import (
	"context"
	"fmt"
)

// A restore with no facts (a new server, or a database that could not be asked, restoring to the end of the WAL) replays nothing: the end
// of the archive is the newest state there is. But the archive may end before the server was lost, so what the point held open is ended all
// the same, and with --stale-facts or --closing-only the claims are released (9.7, T407-backup-C2). A change of number still waiting is
// ended too: its cancel may be among what the archive lost, and no restored_to is recorded for the worker to catch it by, so it would move
// the number at apply_after to one the person had refused (RESTOREFIX-S3-1).

// endsReportSQL prints the counts and the audit head, as the replay's report does, without the tables only a replay has.
const endsReportSQL = `SELECT 'rep|' || rule || '|' || n || '|' || why FROM rep ORDER BY rule;
SELECT 'head|' || id || '|' || encode(entry_hash, 'hex') FROM ctrlz.audit_log ORDER BY id DESC LIMIT 1;
`

// BuildEnds is the whole script of a restore that has no facts: the same settings and temporary tables as a replay, the text the two share
// (ends.sql), its two calls, and the end of the waiting changes of number (endsphone.sql).
func BuildEnds(o Options) (string, error) {
	setup, err := buildSetup(&Facts{}, o)
	if err != nil {
		return "", err
	}
	shared, err := replayFS.ReadFile("ends.sql")
	if err != nil {
		return "", fmt.Errorf("facts: ends.sql is not in the binary: %w", err)
	}
	phones, err := replayFS.ReadFile("endsphone.sql")
	if err != nil {
		return "", fmt.Errorf("facts: endsphone.sql is not in the binary: %w", err)
	}
	return setup + string(shared) + `
DO $$ BEGIN
  PERFORM pg_temp.note('claims_released', pg_temp.release_stale_claims());
  PERFORM pg_temp.end_sessions();
END $$;
` + string(phones) + endsReportSQL + "COMMIT;\n", nil
}

// End runs that script and returns its report. A failure rolls the transaction back, so the restored database is as it was.
func End(ctx context.Context, sc Scripter, o Options) (Report, error) {
	script, err := BuildEnds(o)
	if err != nil {
		return Report{}, err
	}
	out, err := sc.RunScript(ctx, script)
	if err != nil {
		return Report{}, fmt.Errorf("facts: ending the sessions failed and was rolled back: %w", err)
	}
	return ParseReport(out)
}
