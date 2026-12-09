package hub

import (
	"testing"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// D3P-r1-1: the role check's fault question names the reporting node and exactly NODE_FAULT_FREE_BIND_FAILED. Another fault of the same
// node, or the same fault of another node, must not answer it.
func TestTheRoleCheckAsksForTheFreeBindFaultOfThatNode(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	faults := map[uuid.UUID]map[hubv1.NodeFault]bool{
		a: {hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED: true},
		b: {hubv1.NodeFault_NODE_FAULT_XRAY_STUCK: true},
	}
	ask := freeBindFault(func(n uuid.UUID, f hubv1.NodeFault) bool { return faults[n][f] })
	if !ask(a) {
		t.Fatal("the node that reports FREE_BIND_FAILED was not seen")
	}
	if ask(b) {
		t.Fatal("another fault of another node answered the free-bind question")
	}
	if ask(uuid.New()) {
		t.Fatal("a node that reports nothing answered the free-bind question")
	}
}
