package acme

import (
	"context"
	"time"
)

// tickEvery is how often Run calls Tick. The duties inside it keep their own cadence (a minute for planning, five minutes
// or an hour for CAA, 15 minutes for a deactivation), so a short tick only makes a queued order start soon after `:issue`.
const tickEvery = 5 * time.Second

// Run is the worker job (5.3): it takes lease `acme`, and while it holds it calls Tick until the context ends. A worker that
// does not get the lease tries again after a while, so a second worker only waits. A failing Tick is reported to onError
// and never ends the loop; the error holds no key and no CA text.
func Run(ctx context.Context, i *Issuer, lease Leaser, onError func(error)) {
	if onError == nil {
		onError = func(error) {}
	}
	for ctx.Err() == nil {
		release, ok, err := lease.Acquire(ctx)
		if err != nil {
			onError(err)
		}
		if !ok {
			sleep(ctx, 15*time.Second)
			continue
		}
		hold(ctx, i, onError)
		release()
	}
}

func hold(ctx context.Context, i *Issuer, onError func(error)) {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		if err := i.Tick(ctx); err != nil && ctx.Err() == nil {
			onError(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
