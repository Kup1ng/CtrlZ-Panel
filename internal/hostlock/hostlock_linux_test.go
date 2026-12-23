//go:build linux

package hostlock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func lockPath(t *testing.T) string { return filepath.Join(t.TempDir(), "ctrlz-host.lock") }

func TestSecondCommandEndsNamingTheHolder(t *testing.T) {
	p := lockPath(t)
	first, err := Acquire(context.Background(), p, "ctrlz root install", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	start := time.Now()
	_, err = Acquire(context.Background(), p, "ctrlz keys", 300*time.Millisecond)
	var held *HeldError
	if !errors.As(err, &held) {
		t.Fatalf("second Acquire: %v", err)
	}
	if held.Holder != "ctrlz root install" {
		t.Errorf("holder %q", held.Holder)
	}
	if time.Since(start) < 250*time.Millisecond {
		t.Errorf("it gave up after %v, before its wait", time.Since(start))
	}
}

// acquireResult is what a goroutine's Acquire returned.
type acquireResult struct {
	l   *Lock
	err error
}

// startAcquire runs Acquire in a goroutine and hands back its result channel, so a test can watch the wait itself.
func startAcquire(ctx context.Context, p, who string, wait time.Duration) <-chan acquireResult {
	ch := make(chan acquireResult, 1)
	go func() {
		l, err := Acquire(ctx, p, who, wait)
		ch <- acquireResult{l, err}
	}()
	return ch
}

func TestAcquireWaitsAndTakesTheLockWhenItIsReleased(t *testing.T) {
	p := lockPath(t)
	first, err := Acquire(context.Background(), p, "a", 0)
	if err != nil {
		t.Fatal(err)
	}
	ch := startAcquire(context.Background(), p, "b", 5*time.Second)
	// Released at once: the waiter takes it on its first try or on a later one, and either is the wait ending. That the wait
	// lasts as long as the lock is held is TestSecondCommandEndsNamingTheHolder.
	first.Release()
	var second *Lock
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("the wait did not end when the lock was released: %v", r.err)
		}
		second = r.l
	case <-time.After(10 * time.Second):
		t.Fatal("the wait did not end after the release")
	}
	defer second.Release()
	b, _ := os.ReadFile(p)
	if string(b) != "b\n" {
		t.Errorf("lock file holds %q, want the new holder", b)
	}
}

func TestReleaseClearsTheHolderAndFreesTheLock(t *testing.T) {
	p := lockPath(t)
	l, err := Acquire(context.Background(), p, "ctrlz os upgrade", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); len(b) != 0 {
		t.Errorf("a released lock still names %q", b)
	}
	again, err := Acquire(context.Background(), p, "x", 0)
	if err != nil {
		t.Fatalf("the lock was not free after Release: %v", err)
	}
	again.Release()
	if err := l.Release(); err != nil {
		t.Errorf("a second Release: %v", err)
	}
}

func TestACancelledContextEndsTheWaitWithItsError(t *testing.T) {
	p := lockPath(t)
	first, err := Acquire(context.Background(), p, "a", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	ctx, cancel := context.WithCancel(context.Background())
	ch := startAcquire(ctx, p, "b", time.Minute)
	// The lock is held, so the first try fails and the wait is on; a context that ends it must give its own error.
	cancel()
	select {
	case r := <-ch:
		if !errors.Is(r.err, context.Canceled) {
			t.Errorf("got %v", r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the wait did not end when the context was cancelled")
	}
}

func TestHolderNameIsSanitized(t *testing.T) {
	p := lockPath(t)
	first, err := Acquire(context.Background(), p, "evil\x1b[2J\nname", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	_, err = Acquire(context.Background(), p, "b", 0)
	var held *HeldError
	if !errors.As(err, &held) || held.Holder != "evil?[2J" {
		t.Errorf("holder %v", err)
	}
}

func TestLockFileThatIsALinkIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "lock")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks here")
	}
	if _, err := Acquire(context.Background(), link, "a", 0); err == nil {
		t.Errorf("the lock followed a link")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Errorf("the link's target was written: %q", b)
	}
}

// Any account that can open a lock file can flock it, so a new file and one an earlier release left at 0644 both end as 0600.
func TestTheLockFileIsRootsAlone(t *testing.T) {
	for name, before := range map[string]func(t *testing.T, p string){
		"a new file": func(*testing.T, string) {},
		"a file of an earlier release": func(t *testing.T, p string) {
			if err := os.WriteFile(p, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			// The umask of the test may have taken bits from the mode above.
			if err := os.Chmod(p, 0o644); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := lockPath(t)
			before(t, p)
			l, err := Acquire(context.Background(), p, "a", 0)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Release()
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != 0o600 {
				t.Errorf("mode %o, want 600", got)
			}
		})
	}
}

// A holder that lets go after the last poll and before the deadline must not make the waiter fail: the wait ends with
// one more try. The poll is an hour, so the only try after the first is the deadline's own, and the holder lets go from
// the hook that runs right after the first try found the lock held: no clock decides the order, so a slow runner cannot
// reorder it.
func TestAcquireTriesOnceMoreWhenTheWaitEnds(t *testing.T) {
	p := lockPath(t)
	first, err := Acquire(context.Background(), p, "a", 0)
	if err != nil {
		t.Fatal(err)
	}
	busy := 0
	l, err := acquire(context.Background(), p, "b", 200*time.Millisecond, time.Hour, func() {
		busy++
		_ = first.Release()
	})
	if err != nil {
		t.Fatalf("the lock was free before the deadline: %v", err)
	}
	_ = l.Release()
	if busy != 1 {
		t.Errorf("the hook ran %d times, want once: the lock was not found held before the deadline's try", busy)
	}
}
