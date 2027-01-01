package catalogtest_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The lock rule of the watchdog and honest load (db-r16-23). The first form ended every service backend that
// held, or queued ahead of, a session that had waited longer than the block bound. A burst of honest
// requests on one hot row queues each behind a few milliseconds of work; a waiter at the back crosses the
// bound; the sweep then ended every honest holder and every request ahead of it, which were retried and made
// the queue longer. These tests run the real script and SQL against honest contention longer than the bound,
// against a holder that is working but never idle, and against a stuck role together with its queue.

// TestTheWatchdogLeavesAnHonestQueueOnAHotRowAlone: five honest transactions of one role queue on one
// row, each holds it for 1.5 s, in one statement. Every waiter's wait for the lock it is on lasts more than the
// block bound of 1 s, and a sweep every 600 ms runs the whole time. Nothing is ended, and every transaction
// commits.
//
// Why 1.5 s and five (round 18 fix of the first full run, mutant role-reach-the-watchdog-ends-an-honest-queue,
// which survived): since db-r18-9 a wait is measured from pg_locks.waitstart, the start of the wait for ONE lock,
// and a waiter in a queue of holders that each keep the row for 400 ms moves from the tuple lock to the
// transaction lock of the holder ahead as the queue advances, so none of its waits reached 1 s and the sweep
// had nothing to judge: the test passed against a rule that ended every blocker. A holder that keeps the row
// longer than the bound in one statement makes a wait of more than 1 s, and the rule has to tell it from a
// stuck one by what it is doing (running a statement), not by how long the waiter waited.
func TestTheWatchdogLeavesAnHonestQueueOnAHotRowAlone(t *testing.T) {
	c := testpg.Need(t, cluster)
	h := newHarness(t, c)
	ctx := h.ctx
	sweep := sweeper(t, c, h, installWatchdog(t, c, h))

	const n = 5
	var wg sync.WaitGroup
	errs := make(chan error, n)
	ready := make(chan struct{})
	for i := 0; i < n; i++ {
		conn, err := h.db.Conn(ctx, "ctrlz_tenant")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close(context.Background()) })
		wg.Add(1)
		go func(conn *pgx.Conn) {
			defer wg.Done()
			<-ready
			tx, err := conn.Begin(ctx)
			if err != nil {
				errs <- err
				return
			}
			if _, err := tx.Exec(ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", h.A.Tenant.String()); err != nil {
				errs <- err
				return
			}
			if _, err := tx.Exec(ctx, lockRowOfA, h.A.Tenant); err != nil {
				errs <- fmt.Errorf("an honest request was ended or refused: %w", err)
				return
			}
			if _, err := tx.Exec(ctx, "SELECT pg_catalog.pg_sleep(1.5)"); err != nil {
				errs <- err
				return
			}
			errs <- tx.Commit(ctx)
		}(conn)
	}
	close(ready)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	ended := 0
	for waiting := true; waiting; {
		select {
		case <-done:
			waiting = false
		case <-time.After(600 * time.Millisecond):
			if got := sweep("3600", "1"); got != "0" {
				ended++
				t.Errorf("a sweep during honest contention ended %q backends", got)
			}
		}
	}
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("an honest transaction failed: %v", err)
		}
	}
	if ended > 0 {
		t.Fatal("the watchdog ended honest transactions")
	}
}

// TestTheWatchdogEndsAHolderThatNeverGoesIdle: a holder that chains statements (here a long pg_sleep) holds
// the row without ever being idle for the block bound. It is left alone while its transaction is younger than
// the hold bound, however long the waiter has waited, and ended once it is older, so a role cannot keep a row
// by staying busy.
func TestTheWatchdogEndsAHolderThatNeverGoesIdle(t *testing.T) {
	c := testpg.Need(t, cluster)
	h := newHarness(t, c)
	ctx := h.ctx
	sweep := sweeper(t, c, h, installWatchdog(t, c, h))

	holder := zeroedTenantTx(t, h)
	if _, err := holder.Exec(ctx, lockRowOfA, h.A.Tenant); err != nil {
		t.Fatal(err)
	}
	busy := make(chan error, 1)
	go func() { _, err := holder.Exec(ctx, "SELECT pg_catalog.pg_sleep(60)"); busy <- err }()
	probe := h.fresh()
	// The holder must be inside its statement before the clock below starts: until then it is idle in its
	// transaction, and the first sweep could end it for the wrong reason.
	awaitSleepers(t, ctx, probe, 1)
	owner, err := h.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	ownerDone := make(chan error, 1)
	go func() {
		_, err := owner.Exec(ctx, "UPDATE ctrlz.tenants SET status = status WHERE id = $1", h.A.Tenant)
		ownerDone <- err
	}()
	awaitBackendInLockWait(t, ctx, probe, int(owner.PgConn().PID())) // the owner's wait has begun, so the 3 s below are all wait
	time.Sleep(3 * time.Second)

	if got := sweep("3600", "1"); got != "0" {
		t.Fatalf("a working holder whose transaction is younger than the hold bound was ended (%q)", got)
	}
	if got := sweep("3600", "1", "CTRLZ_PG_WATCHDOG_MAX_HOLD=2"); got != "1" {
		t.Fatalf("a holder busy past the hold bound ended %q backends, want exactly 1", got)
	}
	select {
	case err := <-ownerDone:
		if err != nil {
			t.Fatalf("the owner's UPDATE failed: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the owner is still blocked after the busy holder was ended")
	}
	<-busy
}

// TestTheWatchdogEndsTheQueuedMembersOfAStuckRoleOnly: a stuck holder of ctrlz_tenant (idle in its
// transaction) with a second tenant connection and a console (ctrlz_admin) connection queued ahead of the owner. The sweep
// ends the holder and the tenant member of the relay in one pass; the console, another role, is not part of
// the relay and stays queued.
func TestTheWatchdogEndsTheQueuedMembersOfAStuckRoleOnly(t *testing.T) {
	c := testpg.Need(t, cluster)
	h := newHarness(t, c)
	ctx := h.ctx
	sweep := sweeper(t, c, h, installWatchdog(t, c, h))

	holder := zeroedTenantTx(t, h)
	if _, err := holder.Exec(ctx, lockRowOfA, h.A.Tenant); err != nil {
		t.Fatal(err)
	}
	probe := h.fresh()
	holderPid := int(holder.PgConn().PID())
	member := zeroedTenantTx(t, h)
	memberPid := int(member.PgConn().PID())
	memberDone := make(chan error, 1)
	go func() { _, err := member.Exec(ctx, lockRowOfA, h.A.Tenant); memberDone <- err }()
	// Each waiter starts only after the one before it is parked on the row lock. The console runs BEGIN and a
	// set_config before its UPDATE, and the owner's goroutine used to start at once, so the owner could join the
	// queue ahead of the console: the console then sat behind the long waiter, the mutant that ends the queue of
	// every role did not end it, and the test passed with the mutant (main run 49190456452). The order is a
	// condition now, and it is asserted below before the sweep looks.
	awaitBackendInLockWait(t, ctx, probe, memberPid)

	other, err := h.db.Conn(ctx, "ctrlz_admin")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close(context.Background())
	otherPid := int(other.PgConn().PID())
	otherDone := make(chan error, 1)
	go func() {
		// The console's role suspends a tenant: an UPDATE of the same row, queued behind the stuck holder.
		// It names tenant A, as the console does, so row security lets it reach (and queue on) the row; an
		// UPDATE that matched no row would never queue and the test would not tell the roles apart.
		var err error
		for _, sql := range []string{"BEGIN", "SELECT pg_catalog.set_config('ctrlz.tenant_id', '" + h.A.Tenant.String() + "', true)"} {
			if _, err = other.Exec(ctx, sql); err != nil {
				otherDone <- err
				return
			}
		}
		var tag pgconn.CommandTag
		tag, err = other.Exec(ctx, "UPDATE ctrlz.tenants SET status = status WHERE id = $1", h.A.Tenant)
		if err == nil && tag.RowsAffected() != 1 {
			err = fmt.Errorf("the console's UPDATE matched %d rows, so it never queued", tag.RowsAffected())
		}
		if err == nil {
			_, err = other.Exec(ctx, "COMMIT") // the row goes on to the owner
		}
		otherDone <- err
	}()
	awaitBackendInLockWait(t, ctx, probe, otherPid)

	owner, err := h.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	ownerPid := int(owner.PgConn().PID())
	ownerDone := make(chan error, 1)
	go func() {
		_, err := owner.Exec(ctx, "UPDATE ctrlz.tenants SET status = status WHERE id = $1", h.A.Tenant)
		ownerDone <- err
	}()
	awaitBackendInLockWait(t, ctx, probe, ownerPid)
	// The queue the test means: the holder, then the tenant member, then the console, the owner last.
	requireBlockedBy(t, ctx, probe, memberPid, holderPid)
	requireBlockedBy(t, ctx, probe, otherPid, memberPid)
	requireBlockedBy(t, ctx, probe, ownerPid, otherPid)
	time.Sleep(2500 * time.Millisecond) // every waiter has now waited longer than the block bound

	got := sweep("3600", "1")
	if got != "2" {
		t.Fatalf("the sweep ended %q backends, want 2 (the stuck holder and the member of its role queued ahead)", got)
	}
	select {
	case err := <-memberDone:
		if err == nil {
			// The sweep signals the holder and the member one after the other. Once the holder is gone the member can
			// be handed the row and finish its UPDATE before its own signal is handled, so a nil result does not mean it
			// was spared (red-1). A member that was ended has a dead connection a moment later; one that was spared
			// stays idle in its transaction and answers.
			deadline := time.Now().Add(10 * time.Second)
			for {
				_, qerr := member.Exec(ctx, "SELECT 1")
				if qerr != nil {
					break
				}
				if time.Now().After(deadline) {
					t.Error("the queued member of the stuck role was not ended")
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the queued member never returned")
	}
	select {
	case err := <-ownerDone:
		if err != nil {
			t.Fatalf("the owner's UPDATE failed: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the owner is still blocked")
	}
	select {
	case err := <-otherDone:
		if err != nil {
			t.Fatalf("the console's update failed (it is another role and must not be ended): %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the console's update never returned")
	}
}

// TestTheWatchdogEndsAHolderThatLoopsShortLockWaits is db-r17-8. The age leg of the lock rule once skipped a
// holder whose own wait was a lock wait, and a compromised role keeps the row it wants (tenant A's) while it
// spends the rest of its transaction in back-to-back lock waits on a second row that another of its own
// connections holds idle: each wait is shorter than the block bound (SET LOCAL lock_timeout inside a
// savepoint, then ROLLBACK TO SAVEPOINT), so the holder shows a Lock wait at almost every sweep and the owner
// waited until the age bound of the whole transaction. The test runs that holder, waits until the sweep would
// see it waiting on a lock, and requires the sweep to end exactly it and the owner to get through.
func TestTheWatchdogEndsAHolderThatLoopsShortLockWaits(t *testing.T) {
	c := testpg.Need(t, cluster)
	h := newHarness(t, c)
	ctx := h.ctx
	sweep := sweeper(t, c, h, installWatchdog(t, c, h))

	// C holds the row of tenant B and sits idle in its transaction.
	cc := zeroedTenantTx(t, h)
	if _, err := cc.Exec(ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", h.B.Tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := cc.Exec(ctx, lockRowOfA, h.B.Tenant); err != nil {
		t.Fatal(err)
	}
	// A holds the row of tenant A and loops short waits on the row C holds.
	a := zeroedTenantTx(t, h)
	if _, err := a.Exec(ctx, lockRowOfA, h.A.Tenant); err != nil {
		t.Fatal(err)
	}
	var apid int
	if err := a.QueryRow(ctx, "SELECT pg_catalog.pg_backend_pid()").Scan(&apid); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	looped := make(chan struct{})
	go func() {
		defer close(looped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, sql := range []string{
				"SAVEPOINT s", "SET LOCAL lock_timeout = '800ms'",
				"SELECT pg_catalog.set_config('ctrlz.tenant_id', '" + h.B.Tenant.String() + "', true)",
			} {
				if _, err := a.Exec(ctx, sql); err != nil {
					return // the sweep ended this backend
				}
			}
			a.Exec(ctx, lockRowOfA, h.B.Tenant) // fails with lock_not_available after the short wait
			if _, err := a.Exec(ctx, "ROLLBACK TO SAVEPOINT s"); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-looped })

	owner, err := h.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	ownerDone := make(chan error, 1)
	go func() {
		_, err := owner.Exec(ctx, "UPDATE ctrlz.tenants SET status = status WHERE id = $1", h.A.Tenant)
		ownerDone <- err
	}()
	probe, err := h.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close(context.Background())
	// The looping holder is in lock waits too, so the owner is told apart by its pid, not by a count.
	awaitBackendInLockWait(t, ctx, probe, int(owner.PgConn().PID()))
	time.Sleep(3 * time.Second) // the owner has waited past the block bound, A is older than the hold bound

	// The premise: the holder is in a lock wait of its own when the sweep looks.
	inWait := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !inWait; {
		var wt *string
		if err := probe.QueryRow(ctx, "SELECT wait_event_type FROM pg_catalog.pg_stat_activity WHERE pid = $1", apid).Scan(&wt); err != nil {
			t.Fatal(err)
		}
		inWait = wt != nil && *wt == "Lock"
	}
	if !inWait {
		t.Fatal("the holder was never seen waiting on a lock: the fixture does not hold its premise")
	}
	if got := sweep("3600", "1", "CTRLZ_PG_WATCHDOG_MAX_HOLD=2"); got != "1" {
		t.Fatalf("the sweep ended %q backends, want exactly 1 (the holder that loops short lock waits)", got)
	}
	select {
	case err := <-ownerDone:
		if err != nil {
			t.Fatalf("the owner's UPDATE failed: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the owner is still blocked after the holder was ended")
	}
}

// TestTheShippedHoldBoundLeavesAnHonestHolderThatWaitedAndWorkedAlone is db-r17-16. The age leg of the lock
// rule rests on a premise about an honest holder: it never reaches hold_secs. The premise was written as "its
// own lock waits end at lock_timeout, below it", and that is false, because lock_timeout bounds ONE wait: an
// honest transaction waits, then runs statements of up to statement_timeout, then waits again, so it is far
// older than lock_timeout and still making progress. The one age it cannot pass is the transaction_timeout that
// Postgres itself enforces, and the shipped hold bound (the script's default, which the Compose lint ties to
// that timeout) must be above it. The test runs such a holder, 16 s old and busy, under the role's own bounds
// (nothing zeroed), with a console UPDATE queued behind it for more than the block bound, and requires the
// sweep with the script's DEFAULT hold bound to leave it alone.
func TestTheShippedHoldBoundLeavesAnHonestHolderThatWaitedAndWorkedAlone(t *testing.T) {
	c := testpg.Need(t, cluster)
	h := newHarness(t, c)
	ctx := h.ctx
	sweep := sweeper(t, c, h, installWatchdog(t, c, h))

	// Y holds the row of tenant B for 7 s (active, never idle) and commits.
	y := zeroedTenantTx(t, h)
	if _, err := y.Exec(ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", h.B.Tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := y.Exec(ctx, lockRowOfA, h.B.Tenant); err != nil {
		t.Fatal(err)
	}
	yDone := make(chan error, 1)
	go func() {
		if _, err := y.Exec(ctx, "SELECT pg_catalog.pg_sleep(7)"); err != nil {
			yDone <- err
			return
		}
		_, err := y.Exec(ctx, "COMMIT")
		yDone <- err
	}()

	// X is an honest request under the role's own bounds: it holds A, waits about 7 s for B (lock_timeout
	// is 10 s), then works for 12 s (a statement under statement_timeout) and commits.
	x, err := h.db.Conn(ctx, "ctrlz_tenant")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { x.Close(context.Background()) })
	for _, sql := range []string{"BEGIN"} {
		if _, err := x.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	started := time.Now()
	if _, err := x.Exec(ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", h.A.Tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Exec(ctx, lockRowOfA, h.A.Tenant); err != nil {
		t.Fatal(err)
	}
	xDone := make(chan error, 1)
	go func() {
		if _, err := x.Exec(ctx, "SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)", h.B.Tenant.String()); err != nil {
			xDone <- err
			return
		}
		if _, err := x.Exec(ctx, lockRowOfA, h.B.Tenant); err != nil {
			xDone <- fmt.Errorf("the honest request was refused its second lock: %w", err)
			return
		}
		if _, err := x.Exec(ctx, "SELECT pg_catalog.pg_sleep(12)"); err != nil {
			xDone <- err
			return
		}
		_, err := x.Exec(ctx, "COMMIT")
		xDone <- err
	}()

	// The console queues behind X for more than the block bound.
	owner, err := h.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	ownerDone := make(chan error, 1)
	go func() {
		time.Sleep(time.Second)
		_, err := owner.Exec(ctx, "UPDATE ctrlz.tenants SET status = status WHERE id = $1", h.A.Tenant)
		ownerDone <- err
	}()

	// 16.5 s: older than the first hold bound (15 s), younger than any honest transaction can be made to look.
	time.Sleep(time.Until(started.Add(16500 * time.Millisecond)))
	if got := sweep("3600", "1"); got != "0" {
		t.Fatalf("the sweep with the shipped hold bound ended %q backends: an honest holder that waited, then worked, was ended", got)
	}
	for _, ch := range []chan error{yDone, xDone, ownerDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("an honest transaction failed: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("a transaction never finished")
		}
	}
}
