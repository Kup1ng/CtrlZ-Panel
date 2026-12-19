package analytics

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
)

const (
	// erasureBatch is how many erasures one transaction stamps or one read lists; a run that finds more goes on at the next tick.
	erasureBatch = 200
	// erasurePages bounds the overdue walk of one run, so a backlog of alerts cannot hold the ten-minute job for long.
	erasurePages = 25
)

// ErasureStep is the part of the ten-minute job that keeps the erasure record of an ending account true (p7-admin-ops 5.5 and 12). The
// first three stamps are written where their step happens (AccountStep and TenantPurge); this run adds what has no step of ours: the
// analytics half of an account that did not keep them (masked, then off the disk), read from its purge rows, and the alert for an erasure
// that is still open 40 days after its request.
//
// The alert is raised once for each erasure, for good: the erasure remembers it (overdue_alerted_at, stamped with the alert in one
// transaction), because an acknowledgement closes the alert and the worker cannot read alerts, so any memory kept there would let an held
// erasure raise a new critical alert every ten minutes. It names the erasure by its random id and never the tenant. An erasure that finishes
// late leaves its alert for the same acknowledgement: the admin is told once that the promise was broken, from the page of erasures.
func (j *Janitor) ErasureStep(ctx context.Context) error {
	var errs []error
	if _, err := j.st.ErasureAnalytics(ctx, j.now(), erasureBatch); err != nil {
		errs = append(errs, fmt.Errorf("stamp erasure analytics: %w", err))
	}
	after := uuid.Nil
	for page := 0; page < erasurePages && ctx.Err() == nil; page++ {
		ids, err := j.st.ErasuresOverdue(ctx, after, erasureBatch)
		if err != nil {
			errs = append(errs, fmt.Errorf("read overdue erasures: %w", err))
			break
		}
		for _, id := range ids {
			if err := j.st.ErasureOverdueAlert(ctx, id, j.now()); err != nil && ctx.Err() == nil {
				// The next run asks again; one failed alert does not hide the others.
				j.log.Warn("erasure alert failed", logattr.Enum("error_class", errClass(err)))
			}
			after = id
		}
		if len(ids) < erasureBatch {
			break
		}
	}
	return errors.Join(errs...)
}
