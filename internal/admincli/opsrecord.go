package admincli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/auditcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// `ctrlz-admin ops-record` and `ctrlz-admin audit-verify` (p7-admin-ops 9.1, 9.4): the two ways the host tool, which has no database
// connection of its own, reaches the database. Both run through `host-compose.sh admin ...` and read standard input, so nothing the host
// sends is on a command line.

// ops-record writes the closed record of opsrec: one ops_runs row, or the ops_status row. It does not write an audit row: a record is the
// host's own report of its work, and the facts of a restore or a rotation that matter to the audit trail have their own rows. A record
// that the closed shape refuses is an error and writes nothing.
func runOpsRecord(ctx context.Context, env Env, args []string) error {
	if len(args) != 0 {
		return usageErr("ops-record takes no argument; the record is read from standard input")
	}
	rec, err := opsrec.Decode(env.Stdin)
	if err != nil {
		return err
	}
	return withTools(ctx, env, func(t *Tools) error {
		return t.Store.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return applyOpsRecord(g, rec) })
	})
}

// opsWriter is the part of the store the record reaches, so a test can hold it without a database.
type opsWriter interface {
	OpsRunUpsert(store.OpsRunRecord) error
	OpsStatusSet([]byte) error
}

// maxStatusJSON is below the CHECK of ops_status.detail (8192 octets) so the row is refused here with a word and not by the database with
// a constraint name.
const maxStatusJSON = 8000

func applyOpsRecord(w opsWriter, rec opsrec.Record) error {
	if rec.Status != nil {
		b, err := json.Marshal(rec.Status)
		if err != nil {
			return err
		}
		if len(b) > maxStatusJSON {
			return errors.New("ops-record: the status row is over its size")
		}
		return w.OpsStatusSet(b)
	}
	r := rec.Run
	started, err := time.Parse(opsrec.TimeLayout, r.StartedAt)
	if err != nil {
		return errors.New("ops-record: started_at is not a time")
	}
	row := store.OpsRunRecord{ID: r.ID, Kind: string(r.Kind), State: string(r.State), StartedAt: started, Version: r.Version, Detail: []byte("{}")}
	if r.FinishedAt != "" {
		f, err := time.Parse(opsrec.TimeLayout, r.FinishedAt)
		if err != nil {
			return errors.New("ops-record: finished_at is not a time")
		}
		row.FinishedAt = &f
	}
	if len(r.Detail) > 0 {
		b, err := json.Marshal(r.Detail)
		if err != nil {
			return err
		}
		if len(b) > maxStatusJSON {
			return errors.New("ops-record: the run detail is over its size")
		}
		row.Detail = b
	}
	return w.OpsRunUpsert(row)
}

// maxAuditExport bounds standard input of audit-verify.
const maxAuditExport = 8 << 20

// audit-verify walks the audit chain and holds it against the heads and restore lines of the host's signed catalog (9.4, 9.7). Exit
// ExitAuditBroken means the check ran and the chain failed it.
func runAuditVerify(ctx context.Context, env Env, args []string) error {
	if len(args) != 0 {
		return usageErr("audit-verify takes no argument; the heads and restore lines are read from standard input")
	}
	b, err := io.ReadAll(io.LimitReader(env.Stdin, maxAuditExport+1))
	if err != nil {
		return err
	}
	if len(b) > maxAuditExport {
		return errors.New("audit-verify: the export is over its size")
	}
	ex, err := auditcheck.ParseExports(b)
	if err != nil {
		return err
	}
	chk := auditcheck.NewChecker(ex)
	err = withTools(ctx, env, func(t *Tools) error {
		var last int64
		for {
			var rows []store.AuditRow
			if err := t.Store.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
				rows, err = g.AuditChain(last, 500)
				return err
			}); err != nil {
				return err
			}
			if len(rows) == 0 {
				return nil
			}
			if err := chk.Feed(rows); err != nil {
				return err
			}
			last = rows[len(rows)-1].ID
		}
	})
	if err != nil {
		return err
	}
	if err := chk.Finish(ex); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "audit chain holds: %d rows, %d heads, %d restore lines\n", chk.Rows(), len(ex.Heads), len(ex.Restores))
	return nil
}

// isAuditBroken says whether an error is the chain failing its check, as opposed to the check failing to run.
func isAuditBroken(err error) bool {
	var ce *audit.ChainError
	var te *auditcheck.TamperError
	return errors.As(err, &ce) || errors.As(err, &te)
}
