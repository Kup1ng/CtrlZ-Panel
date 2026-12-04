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

func TestAcquireWaitsAndTakesTheLockWhenItIsReleased(t *testing.T) {
	p := lockPath(t)
	first, err := Acquire(context.Background(), p, "a", 0)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		first.Release()
	}()
	second, err := Acquire(context.Background(), p, "b", 5*time.Second)
	if err != nil {
		t.Fatalf("the wait did not end when the lock was released: %v", err)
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
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	_, err = Acquire(ctx, p, "b", time.Minute)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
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
