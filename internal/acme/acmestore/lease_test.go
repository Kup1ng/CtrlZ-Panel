package acmestore

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
)

// The timing of the lease, with no database: a fake statement and a clock the statement moves. That a second holder is refused
// is the adapter's test over Postgres.

// Catches: a lostAfter or a store grace raised until a pass that lost the lease can still write after a second worker took it.
func TestTheLeaseOutlastsThePassThatLostIt(t *testing.T) {
	if last := lostAfter + leaseWait + 2*acme.StoreGrace; last >= leaseSecs*time.Second {
		t.Fatalf("a pass may still write %v after its last renewal, and the lease lapses after %d s", last, leaseSecs)
	}
}

// A renewer that panics closes lost, because nothing renews the lease from then on. Catches: lost closed only on the paths that
// return.
func TestAPanickingRenewalClosesLost(t *testing.T) {
	var calls atomic.Int64
	p := &PG{Holder: "x", RenewEvery: 10 * time.Millisecond}
	release, lost, ok, err := p.acquire(context.Background(), func(_ context.Context, secs int) (bool, error) {
		if secs != 0 && calls.Add(1) > 1 {
			panic("a lease row the store cannot take")
		}
		return true, nil
	})
	if err != nil || !ok {
		t.Fatalf("acquire: %v %v", ok, err)
	}
	defer release()
	select {
	case <-lost:
	case <-time.After(10 * time.Second):
		t.Fatal("lost is open although nothing renews the lease")
	}
}

// lost closes lostAfter after the last good take BEGAN, without waiting for a tick. Catches: the time stamped after the call
// returns, at the first take or at a renewal, and lost closed at a tick alone.
func TestLostCountsFromTheStartOfTheTake(t *testing.T) {
	for name, c := range map[string]struct {
		every time.Duration
		slow  int64 // the take that lasts all of lostAfter
	}{
		"the first take, and no tick": {time.Hour, 1},
		"a renewal":                   {10 * time.Millisecond, 2},
	} {
		t.Run(name, func(t *testing.T) {
			var off, calls atomic.Int64
			p := &PG{Holder: "x", RenewEvery: c.every, Now: func() time.Time { return time.Unix(0, off.Load()) }}
			take := func(_ context.Context, secs int) (bool, error) {
				if secs == 0 {
					return true, nil // the release
				}
				switch n := calls.Add(1); {
				case n == c.slow:
					off.Add(int64(lostAfter))
					return true, nil
				case n > c.slow:
					return false, errors.New("no database")
				}
				return true, nil
			}
			release, lost, ok, err := p.acquire(context.Background(), take)
			if err != nil || !ok {
				t.Fatalf("acquire: %v %v", ok, err)
			}
			defer release()
			select {
			case <-lost:
			case <-time.After(10 * time.Second):
				t.Fatal("lost is open although lostAfter has passed since the take began")
			}
		})
	}
}
