package hostlock

import (
	"os"
	"path/filepath"
	"testing"
)

// A lock whose holder's name can not be written is still taken: a full disk refuses that write, and the way back of `ctrlz adopt` takes a
// lock on the disk to record that it went back. A descriptor that is open for reading stands in for the full disk: flock works on it and
// the write fails. Mutation: take ending with writeHolder's error.
func TestLockIsTakenWhenItsHolderCanNotBeWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if werr := writeHolder(f, "way back"); werr == nil {
		t.Fatal("the stand-in takes a write, so it proves nothing")
	}
	l, err := take(f, "way back")
	if err != nil || l == nil {
		t.Fatalf("the lock was not taken: %v", err)
	}
	t.Cleanup(func() { _ = l.Release() })
	// It is the lock all the same: nobody else gets it.
	other, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if second, err := take(other, "second"); second != nil || err == nil {
		t.Errorf("a second holder: %v, %v", second, err)
	}
}
