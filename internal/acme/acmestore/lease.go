package acmestore

import (
	"context"
	"errors"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Lease `acme` of `leases` (p6-ops 5.10 item 3). One worker issues at a time: two would order the same names and spend the
// CA's limit of duplicate certificates.
const (
	leaseName = "acme"
	leaseSecs = 300
	// renewEvery is the default of PG.RenewEvery.
	renewEvery = time.Minute
	// lostAfter is how long after the last good renewal the pass is cancelled. With leaseWait, for a renewal that hangs when
	// that time comes, and the two store-write graces the issuer takes after a CA issued (acme.StoreGrace) it stays under the
	// lease's TTL, so a pass has ended before a second worker can start one.
	lostAfter = 200 * time.Second
	// leaseWait bounds one take or release.
	leaseWait = 10 * time.Second
)

// unit names the one goroutine of this package for the log line of a kept panic (safego).
type unit string

const unitLeaseRenew unit = "acme_lease_renew"

// Valid reports membership of the closed set.
func (u unit) Valid() bool { return u == unitLeaseRenew }

func (p *PG) take(ctx context.Context, secs int) (held bool, err error) {
	err = p.do(ctx, func(g store.GlobalTx) error {
		var err error
		held, err = g.LeaseTake(leaseName, p.Holder, secs)
		return err
	})
	return held, err
}

// Acquire implements acme.Leaser. While the lease is held it is renewed in the background; lost closes when another holder
// has the row or no renewal has succeeded for lostAfter. release, called after the pass has returned, ends the renewer and
// takes the lease for no time at all, so a restart does not wait five minutes.
func (p *PG) Acquire(ctx context.Context) (func(), <-chan struct{}, bool, error) {
	return p.acquire(ctx, p.take)
}

// acquire is Acquire over the statement that takes the lease, so the timing is tested with no database.
func (p *PG) acquire(ctx context.Context, take func(context.Context, int) (bool, error)) (func(), <-chan struct{}, bool, error) {
	if p.Holder == "" {
		return nil, nil, false, errors.New("acmestore: a lease needs a holder name") // two nameless workers would both hold it
	}
	tctx, cancel := context.WithTimeout(ctx, leaseWait)
	defer cancel()
	// The clock is read before each take, never after: the row's expiry counts from a moment inside the call, so a slow one
	// must count against lostAfter.
	asked := p.now()
	ok, err := take(tctx, leaseSecs)
	if err != nil || !ok {
		return nil, nil, false, err
	}
	every := p.RenewEvery
	if every <= 0 {
		every = renewEvery
	}
	lost, done := make(chan struct{}), make(chan struct{})
	// The renewer ends with release and not with ctx: a pass that is being cancelled still writes what a CA issued, and the
	// lease must stay until it has.
	rctx, stop := context.WithCancel(context.WithoutCancel(ctx))
	safego.Go(p.Log, unitLeaseRenew, func() {
		defer close(done)
		// Every end of the renewer but release closes lost, a panic of the store too: a lease nobody renews lapses, and the
		// pass must have ended by then.
		defer func() {
			if rctx.Err() == nil {
				close(lost)
			}
		}()
		renewed := asked
		left := func() time.Duration { return lostAfter - p.now().Sub(renewed) }
		t := time.NewTicker(every)
		defer t.Stop()
		// A timer of its own, so lost closes when lostAfter has passed and not at the first tick after it.
		dead := time.NewTimer(left())
		defer dead.Stop()
		for {
			select {
			case <-rctx.Done():
				return
			case <-dead.C:
				return
			case <-t.C:
			}
			asked := p.now()
			tctx, cancel := context.WithTimeout(rctx, leaseWait)
			ok, err := take(tctx, leaseSecs)
			cancel()
			switch {
			case err == nil && ok:
				renewed = asked
				dead.Reset(left())
			case rctx.Err() != nil:
				return
			case err == nil:
				return
			}
		}
	})
	release := func() {
		stop()
		<-done
		tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseWait)
		defer cancel()
		_, _ = take(tctx, 0) // a release that fails leaves the lease to lapse, which is the same after five minutes
	}
	return release, lost, true, nil
}
