package periodic

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// erasureKeep is how long the record of an ended erasure stays: 400 days after done_at, or after undone_at for an account that came back
// (p7-admin-ops 5.5 and 12). The record holds random ids and times only, so it is kept for the page of erasures and for an admin who asks
// what happened to an account, and is removed on a clock and not by an act.
const erasureKeep = 400 * 24 * time.Hour

// ErasureSweep is the daily sweep of account_erasures, 1,000 rows a transaction (RULES 16). An open row is never touched, however old: it
// is the one the overdue alert is about.
func (r *Runner) ErasureSweep(ctx context.Context) error {
	cutoff := appclock.Now().Add(-erasureKeep)
	n, err := r.drain(ctx, func(g store.GlobalTx, limit int) (int, error) { return g.ErasuresSweep(cutoff, limit) })
	if n > 0 {
		r.log.Info("erasure sweep", logattr.Int("erasures", n))
	}
	return err
}
