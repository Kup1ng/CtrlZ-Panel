// Package hubfault_test shows that failover keeps working when the hub's database, a node or a stream stalls (rows T-540 and T-541,
// shared-contract 8a.10 and 8a.11). Each test is named after the entry whose Rule it checks. It runs the hub on a real database
// through the real pools of p4-nodes 5.7 (hub.OpenPools), in a zone of four nodes (D25). Nothing but a node is faked, and a fault is
// put where a real one would be: a lock another transaction holds, a connection held by work that does not end, a node that does not
// read, a write that is held or that fails.
//
// The one test that puts no fault is the delay of a change from its commit to the node (row T-081, delay_test.go), which needs
// the same harness with the compiler and internal/profiles in front of it.
//
// The directory holds test files only, so no production code can depend on it.
package hubfault_test

import (
	"os"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) {
	os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c }))
}
