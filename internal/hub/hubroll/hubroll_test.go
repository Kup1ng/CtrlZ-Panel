package hubroll_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler/rollout"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func newRoll(c *clock) (*hubroll.Roll, uuid.UUID, uuid.UUID) {
	r := hubroll.New(hubroll.Config{Rollout: rollout.Config{Now: c.now}})
	canary, other := uuid.New(), uuid.New()
	r.SetOrder([]uuid.UUID{canary, other})
	r.Stream(canary, true)
	r.Stream(other, true)
	return r, canary, other
}

// The log view tells the roll the version of a catalog entry before the feed writes it; the canary then soaks from the Heartbeat that names the version
// (p6-catalog 11.3). Without the call the same canary would be released 60 s after its ack, whatever it holds.
func TestACatalogEntryWithAVersionHoldsUntilTheCanaryNamesIt(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	r, canary, other := newRoll(c)
	r.CatalogVersion(1, 55)
	r.Written(1, "catalog")
	r.Ack(canary, 1, true)
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true, CatalogVersion: 54})
	c.add(30 * time.Second)
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true, CatalogVersion: 54})
	if b, _ := r.Bound(other); b != 0 {
		t.Fatalf("the fleet may read %d while the canary holds the old version", b)
	}
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true, CatalogVersion: 55}) // named at 30 s
	c.add(59 * time.Second)
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true, CatalogVersion: 55})
	if b, _ := r.Bound(other); b != 0 {
		t.Fatalf("the fleet may read %d 89 s after the ack but 59 s after the version was named", b)
	}
	c.add(2 * time.Second) // 61 s after it was named, 91 s after the entry: the soak releases it, not the cap of 120 s
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true, CatalogVersion: 55})
	if b, _ := r.Bound(other); b != 1 {
		t.Fatalf("the fleet may read %d after the soak of the named version", b)
	}
}

func TestAnEntryTheRollWasNotToldAVersionOfKeepsTheSoakFromTheAck(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	r, canary, other := newRoll(c)
	r.Written(1, "catalog")
	r.Ack(canary, 1, true)
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true})
	c.add(61 * time.Second)
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true})
	if b, _ := r.Bound(other); b != 1 {
		t.Fatalf("an entry with no version did not soak from the ack: bound %d", b)
	}
}

// A version told for an entry that was never written must not stay and mark a later entry of the same seq.
func TestAToldVersionIsUsedOnceByItsOwnEntry(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	r, canary, other := newRoll(c)
	r.CatalogVersion(1, 55)
	r.Written(1, "catalog")
	r.Ack(canary, 1, true)
	r.Written(2, "catalog")
	r.Ack(canary, 2, true)
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true})
	c.add(61 * time.Second)
	r.Heartbeat(canary, rollout.Health{ResolveHealthy: true})
	// Entry 1 waits for its version (the canary reports none); entry 2 names no version, but it sits behind entry 1.
	if b, _ := r.Bound(other); b != 0 {
		t.Fatalf("bound %d: the held entry 1 must hold everything behind it", b)
	}
}
