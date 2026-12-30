package catalogtest_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// awaitLockWaiters waits, on a connection of its own, until n backends are waiting for a lock: the condition a
// test means by "the other statement is now parked on the row", where it used to sleep for a while and passed
// without the race when the goroutine was scheduled late (round 17, tenant-r17-18). The connection must not be
// one that is inside a transaction of the test.
func awaitLockWaiters(t *testing.T, ctx context.Context, probe *pgx.Conn, n int) {
	t.Helper()
	err := testpg.AwaitLockWaiters(ctx, func(ctx context.Context, sql string) (int, error) {
		var c int
		err := probe.QueryRow(ctx, sql).Scan(&c)
		return c, err
	}, n)
	if err != nil {
		t.Fatal(err)
	}
}

// awaitBackendInLockWait waits until the one backend with this pid is waiting for a lock. awaitLockWaiters counts
// every backend of the database, which cannot tell the waiter a test is ordering from another one (a looping
// holder is also in lock waits), and a test that must queue its waiters in a fixed order has to know which one
// is parked.
func awaitBackendInLockWait(t *testing.T, ctx context.Context, probe *pgx.Conn, pid int) {
	t.Helper()
	err := testpg.AwaitLockWaiters(ctx, func(ctx context.Context, _ string) (int, error) {
		var c int
		err := probe.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock'", pid).Scan(&c)
		return c, err
	}, 1)
	if err != nil {
		t.Fatalf("backend %d never waited for a lock: %v", pid, err)
	}
}

// awaitSleepers waits until n backends of the database are inside pg_sleep: the condition a test means by "the
// holder is now busy" (a holder that has not yet started its statement is idle in its transaction, which the
// watchdog judges the other way).
func awaitSleepers(t *testing.T, ctx context.Context, probe *pgx.Conn, n int) {
	t.Helper()
	err := testpg.AwaitSleepers(ctx, func(ctx context.Context, sql string) (int, error) {
		var c int
		err := probe.QueryRow(ctx, sql).Scan(&c)
		return c, err
	}, n)
	if err != nil {
		t.Fatal(err)
	}
}

// requireBlockedBy fails unless every pid in by is among the backends that block the waiter. Postgres reports a
// backend that holds the lock and one that is queued AHEAD for it, so this is how a test asserts the queue order it
// built rather than trusting the order in which it started its goroutines.
func requireBlockedBy(t *testing.T, ctx context.Context, probe *pgx.Conn, waiter int, by ...int) {
	t.Helper()
	var blockers []int32
	if err := probe.QueryRow(ctx, "SELECT pg_catalog.pg_blocking_pids($1::int)", waiter).Scan(&blockers); err != nil {
		t.Fatal(err)
	}
	for _, want := range by {
		found := false
		for _, b := range blockers {
			found = found || int(b) == want
		}
		if !found {
			t.Fatalf("backend %d is blocked by %v, want %d among them: the queue is not in the order the test built", waiter, blockers, want)
		}
	}
}
