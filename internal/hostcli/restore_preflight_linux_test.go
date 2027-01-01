//go:build linux

package hostcli

import (
	"path/filepath"
	"testing"
)

// TestRealProbesMeasureTheMachine (F7): the real disk and memory probes run once, on a path that does not exist (a new server's data directory), the way the
// preflight calls them. The statfs of the missing path itself fails; the walk-up finds the directory that will hold it. Runs on GitHub (Linux).
func TestRealProbesMeasureTheMachine(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "volumes", "pgdata", "_data")
	if _, err := realFreeBytes(missing); err == nil {
		t.Fatal("statfs of a missing path answered: the walk-up is not needed here, and the test is wrong")
	}
	free, err := realFreeBytes(existingAncestor(missing))
	if err != nil || free == 0 {
		t.Fatalf("free %d, %v", free, err)
	}
	mem, err := realMemAvailable()
	if err != nil || mem == 0 {
		t.Fatalf("memory %d, %v", mem, err)
	}
}
