package catalog

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// The catalog lock is a real flock: while one holder has it a second writer waits and, when its context ends first, gives up with
// that context's error; after the release the next one gets it. This is the test the mutex of the other tests stands in for, and it
// runs on Linux only (hostlock has the flock there alone).
func TestFileLockExcludes(t *testing.T) {
	l := FileLock{Path: filepath.Join(t.TempDir(), "catalog.lock"), Command: "ctrlz test"}
	release, err := l.Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if r2, err := l.Lock(ctx); err == nil {
		r2()
		t.Fatal("a second holder got the lock")
	}
	release()
	r3, err := l.Lock(context.Background())
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	r3()
}
