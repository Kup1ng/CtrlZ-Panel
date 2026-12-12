package rollout

import (
	"testing"
	"time"
)

// p6-catalog 11.3: the ack of a catalog entry does not wait for the table files, so the canary's soak of an entry that carries a version counts from
// the Heartbeat that names the version. The soak the old way, from the ack, would release the fleet 60 s after a canary that has fetched nothing.
func TestTheSoakOfACatalogVersionCountsFromTheHeartbeatThatNamesIt(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := newQ(c, "canary", "other")
	q.WrittenVersion(1, Catalog, 77)
	q.Ack("canary", 1, true)
	// 30 s of healthy heartbeats that still name the old version: nothing has proved the files are there.
	for i := 0; i < 30; i += 5 {
		q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 70})
		c.add(5 * time.Second)
	}
	if q.Cursor("other") != 0 {
		t.Fatal("released on heartbeats that do not name the version")
	}
	// The canary names it. The soak starts there.
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77})
	c.add(59 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77})
	if q.Cursor("other") != 0 {
		t.Fatal("released before 60 s after the version was named")
	}
	c.add(2 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77})
	if q.Cursor("other") != 1 {
		t.Fatalf("not released 60 s after the version was named: cursor %d", q.Cursor("other"))
	}
}

// A canary that never names the version holds the fleet no longer than the cap: a canary failure only alerts (R18).
func TestACanaryThatNeverNamesTheVersionIsReleasedAtTheCap(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := newQ(c, "canary", "other")
	q.WrittenVersion(1, Catalog, 77)
	q.Ack("canary", 1, true)
	for elapsed := 0; elapsed < 110; elapsed += 5 {
		q.Heartbeat("canary", Health{ResolveHealthy: true})
		c.add(5 * time.Second)
	}
	if q.Cursor("other") != 0 {
		t.Fatal("released before the cap")
	}
	c.add(11 * time.Second)
	if q.Cursor("other") != 1 {
		t.Fatalf("not released at the cap: cursor %d", q.Cursor("other"))
	}
}

// A canary that already holds the version when it acks (a restore of the version it has) is named at once.
func TestAVersionAlreadyHeldNamesItAtTheAck(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := newQ(c, "canary", "other")
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77})
	q.WrittenVersion(1, Catalog, 77)
	q.Ack("canary", 1, true)
	c.add(5 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77})
	c.add(56 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77})
	if q.Cursor("other") != 1 {
		t.Fatal("not released 61 s after the ack")
	}
}

// A canary that holds a newer version than the entry carries is not named by it: the entry restores an older set (N2-r2-2), so only the exact version
// counts. This was once a second case of the test above (named by "at or above"); the rollback rule made it the opposite.
func TestANewerVersionHeldDoesNotNameTheEntryAtTheAck(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := newQ(c, "canary", "other")
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 78})
	q.WrittenVersion(1, Catalog, 77)
	q.Ack("canary", 1, true)
	c.add(5 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 78})
	c.add(56 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 78})
	if q.Cursor("other") != 0 {
		t.Fatal("released 61 s after the ack although the canary still reports the newer version")
	}
}

// A new quarantine after the canary applied the entry still ends the chance of an early release, named or not: the cap releases it.
func TestANewQuarantineAfterNamingStopsTheEarlyRelease(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := newQ(c, "canary", "other")
	q.WrittenVersion(1, Catalog, 77)
	q.Ack("canary", 1, true)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77})
	c.add(10 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77, Quarantined: 1})
	c.add(61 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 77, Quarantined: 1})
	if q.Cursor("other") != 0 {
		t.Fatal("released early after a new quarantine")
	}
}

// An entry that names no version soaks from the ack, as before P6.
func TestAnEntryWithNoVersionSoaksFromTheAck(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := newQ(c, "canary", "other")
	q.WrittenVersion(1, Catalog, 0)
	q.Ack("canary", 1, true)
	q.Heartbeat("canary", Health{ResolveHealthy: true})
	c.add(61 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true})
	if q.Cursor("other") != 1 {
		t.Fatal("an entry with no version did not soak from the ack")
	}
}

// A compensation entry restores a lower version. A canary that took the failed version reports a higher number, which must not name the restored one:
// the soak counts from the heartbeat that reports exactly the restored version (N2-r1-2).
func TestARollbackEntryIsNamedOnlyByItsExactVersion(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := New(Config{Now: c.now, Cap: 10 * time.Minute})
	q.SetOrder([]string{"canary", "other"})
	q.Stream("canary", true)
	q.Stream("other", true)
	q.WrittenVersion(1, Catalog, 12)
	q.Ack("canary", 1, true)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 12})
	c.add(61 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 12})
	if q.Cursor("other") != 1 {
		t.Fatal("the forward version was not released after its soak")
	}
	q.WrittenVersion(2, Catalog, 11)
	q.Ack("canary", 2, true)
	// Still on the failed version 12: 90 s of heartbeats must not count as a soak of the restored set.
	for i := 0; i < 90; i += 5 {
		q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 12})
		c.add(5 * time.Second)
	}
	if q.Cursor("other") != 1 {
		t.Fatal("the rollback was released on heartbeats that still report the failed version")
	}
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 11})
	c.add(61 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 11})
	if q.Cursor("other") != 2 {
		t.Fatalf("the rollback was not released 60 s after the canary reported the restored version: cursor %d", q.Cursor("other"))
	}
}

// A hub restart or a failover empties the queue's memory of the highest version it wrote, so the first entry after it that restores a lower version is
// not known as a rollback from history. The canary's own report says it: it holds 12 and the entry carries 11 (N2-r2-2).
func TestARollbackAfterARestartIsNamedOnlyByItsExactVersion(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := New(Config{Now: c.now, Cap: 10 * time.Minute})
	q.SetOrder([]string{"canary", "other"})
	q.Stream("canary", true)
	q.Stream("other", true)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 12})
	q.WrittenVersion(1, Catalog, 11)
	q.Ack("canary", 1, true)
	for i := 0; i < 90; i += 5 {
		q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 12})
		c.add(5 * time.Second)
	}
	if q.Cursor("other") != 0 {
		t.Fatal("the restoring entry was released on heartbeats that still report the newer version")
	}
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 11})
	c.add(61 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 11})
	if q.Cursor("other") != 1 {
		t.Fatalf("the entry was not released 60 s after the canary reported its version: cursor %d", q.Cursor("other"))
	}
}

// The rollback flag is also decided by a Heartbeat: after a restart or a failover the canary's stream is up before its first Heartbeat, so an entry
// written in that window finds a health of zero. The Heartbeat that reports a version above the entry's must make it a rollback (N2-r3-1).
func TestARollbackWrittenBeforeTheFirstHeartbeatIsNamedOnlyByItsExactVersion(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	q := New(Config{Now: c.now, Cap: 10 * time.Minute})
	q.SetOrder([]string{"canary", "other"})
	q.Stream("canary", true)
	q.Stream("other", true)
	q.WrittenVersion(1, Catalog, 11)
	q.Ack("canary", 1, true)
	for i := 0; i < 90; i += 5 {
		q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 12})
		c.add(5 * time.Second)
	}
	if q.Cursor("other") != 0 {
		t.Fatal("the restoring entry was released on heartbeats that still report the newer version")
	}
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 11})
	c.add(61 * time.Second)
	q.Heartbeat("canary", Health{ResolveHealthy: true, CatalogVersion: 11})
	if q.Cursor("other") != 1 {
		t.Fatalf("not released 60 s after the canary reported its version: cursor %d", q.Cursor("other"))
	}
}
