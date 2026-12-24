package compiler

import (
	"context"
	"errors"
	"time"
)

// Errors of RestartOnce, closed so a caller (check 9 of the rehearsal, p7-admin-ops 9.10) can tell them apart without reading text.
var (
	// ErrNoRestartWanted is the refusal of a restart that nothing asked for: with the flag already clear, "exit 0" would say nothing about the restart.
	ErrNoRestartWanted = errors.New("compiler: restore_state does not ask for a log restart")
	// ErrRestartTimeout is the end of the time the one-off may take.
	ErrRestartTimeout = errors.New("compiler: the log restart did not finish in time")
)

// RestartOnceMax is the longest a one-off restart may take (9.13 item 17).
const RestartOnceMax = 10 * time.Minute

// RestartOnce runs the passes of the loop until the flag of restore_state is clear, and returns nil only then. It is the `--restart-once` of the rehearsal's check 9:
// it holds the lease, writes the new log by the same restartLog the loop uses, and ends. A pass that fails is tried again after the debounce, as in the loop,
// until max (zero is RestartOnceMax) runs out; any other end is an error, which the command turns into a non-zero exit.
func (c *Compiler) RestartOnce(ctx context.Context, max time.Duration) error {
	if max <= 0 {
		max = RestartOnceMax
	}
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	st, err := c.cfg.Backend.RestoreState(ctx)
	if err != nil {
		return err
	}
	if !st.LogRestartWanted {
		return ErrNoRestartWanted
	}
	var last error
	for {
		last = c.Tick(ctx)
		st, err := c.cfg.Backend.RestoreState(ctx)
		if err == nil && !st.LogRestartWanted {
			return nil
		}
		select {
		case <-ctx.Done():
			if last != nil {
				return errors.Join(ErrRestartTimeout, last)
			}
			return ErrRestartTimeout
		case <-time.After(c.cfg.Interval):
		}
	}
}
