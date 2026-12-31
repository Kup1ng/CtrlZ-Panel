package periodic

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// opsRunsKeep is how long a record of a host run (a base, a restore, a rehearsal) stays: 400 days, the same horizon as the erasure record and the
// compiled schedule (p7-admin-ops 12). The newest row of each kind stays beyond it (store.OpsRunsSweep).
const opsRunsKeep = 400 * 24 * time.Hour

// OpsRunsSweep is the daily sweep of ops_runs, 1,000 rows a transaction (RULES 16).
func (r *Runner) OpsRunsSweep(ctx context.Context) error {
	cutoff := appclock.Now().Add(-opsRunsKeep)
	n, err := r.drain(ctx, func(g store.GlobalTx, limit int) (int, error) { return g.OpsRunsSweep(cutoff, limit) })
	if n > 0 {
		r.log.Info("ops runs sweep", logattr.Int("runs", n))
	}
	return err
}
