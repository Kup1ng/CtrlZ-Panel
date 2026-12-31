package hubingest

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The cut days (5.6): when caps.logCharge refuses a row, the Activity Log must be able to say that the day is short of rows and why. The
// mark is only a day and a closed reason, so it is kept in memory beside the ceilings and written by the state loop: the writer and the
// checkpoint are untouched, and a flood of refusals costs one statement in StateEvery and not one a row. A mark lost with the process is
// made again by the next refused row of its day.

// cutsSweepBatch is the marks one look of the state loop deletes; a sweep that fills it goes on at the next look.
const cutsSweepBatch = 5_000

// writeCuts stores the waiting marks and, once each hub day, removes the marks past the days the pages look back.
func (in *Ingest) writeCuts(ctx context.Context, now time.Time) {
	if marks := in.caps.takeCuts(CutsPerWrite); len(marks) > 0 {
		cuts := make([]store.HubLogCut, len(marks))
		for i, k := range marks {
			cuts[i] = store.HubLogCut{Tenant: k.tenant, Day: time.Unix(k.day*dayLen, 0).UTC(), Reason: k.reason}
		}
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := in.cfg.DB.HubLogCutsAdd(wctx, cuts)
		cancel()
		if err != nil {
			in.caps.putCuts(marks) // the same marks again at the next look: the day stays cut whether or not Postgres answered
			in.st.add("cuts_write_failed", 1)
		}
	}
	day := now.Unix() / dayLen
	if in.caps.swept.Load() == day {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	n, err := in.cfg.DB.HubLogCutsSweep(wctx, cutsSweepBatch)
	if err != nil {
		in.st.add("cuts_sweep_failed", 1)
		return
	}
	if n < cutsSweepBatch {
		in.caps.swept.Store(day)
	}
}
