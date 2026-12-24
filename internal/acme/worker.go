package acme

import (
	"context"
	"errors"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// tickEvery is how often Run calls Tick. The duties inside it keep their own cadence (a minute for planning, five minutes
// or an hour for CAA, 15 minutes for a deactivation), so a short tick only makes a queued order start soon after `:issue`.
const tickEvery = 5 * time.Second

// Run is the worker job (5.3): it takes lease `acme`, and while it holds it calls Tick until the context ends. A worker that
// does not get the lease tries again after a while, so a second worker only waits. A failing Tick is reported to onError
// and never ends the loop; the error holds no key and no CA text. A pass that panics is kept the same way: it costs that pass,
// and onError hears errPanicked.
func Run(ctx context.Context, i *Issuer, lease Leaser, onError func(error)) {
	if onError == nil {
		onError = func(error) {}
	}
	for ctx.Err() == nil {
		if !term(ctx, i, lease, onError) {
			sleep(ctx, 15*time.Second)
		}
	}
}

// errPanicked stands for a panic that safego kept; its log line has the type and the stack.
var errPanicked = errors.New("acme: the issuer panicked")

// term is one hold of the lease, from taking it to giving it back; false when it was not taken. The release is deferred, so the
// lease is given back and its renewer ended however the hold ends.
func term(ctx context.Context, i *Issuer, lease Leaser, onError func(error)) bool {
	release, lost, ok, err := lease.Acquire(ctx)
	if err != nil {
		onError(err)
	}
	if !ok {
		return false
	}
	defer release()
	// An order a lost lease left in flight is the next holder's to reset, and ours too when we get the lease back.
	i.startChecked = false
	hold(ctx, i, lost, onError)
	return true
}

func hold(parent context.Context, i *Issuer, lost <-chan struct{}, onError func(error)) {
	// The pass in flight runs under a context that ends with the lease, so a worker that lost it stops at once.
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if lost != nil {
		safego.Go(i.cfg.Log, unitLeaseWatch, func() {
			select {
			case <-lost:
				cancel()
			case <-ctx.Done():
			}
		})
	}
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		// A pass reads what a CA and a resolver answered. A panic there must not end the loop: nothing else orders, renews or
		// revokes, and the certificate alerts are raised by this loop alone, so certificates would run out with no word while the
		// worker stayed healthy. Tick keeps the panic of a step; this keeps one of what it does around the steps.
		var err error
		if safego.Run(i.cfg.Log, unitPass, func() { err = i.Tick(ctx) }) {
			err = errPanicked
		}
		if err != nil && ctx.Err() == nil {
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

// unit names the goroutine and the guarded calls of this package for the log line of a kept panic (safego).
type unit string

const (
	unitLeaseWatch unit = "acme_lease_watch"
	unitPass       unit = "acme_pass"
	unitOrder      unit = "acme_order"
)

// Valid reports membership of the closed set.
func (u unit) Valid() bool { return u == unitLeaseWatch || u == unitPass || u == unitOrder }
