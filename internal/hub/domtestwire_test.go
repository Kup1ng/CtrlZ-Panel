package hub

import (
	"bytes"
	"testing"

	"github.com/google/uuid"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
)

func dtID(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

func dtNode(n byte, withdrawn bool) *policyv1.NodeEntry {
	return &policyv1.NodeEntry{NodeId: dtID(n), DnsIp: []byte{93, 184, 216, n}, ProxyIp: []byte{93, 184, 217, n}, Slot: uint32(n), SpkiSha256: bytes.Repeat([]byte{n}, 32), DnsWithdrawn: withdrawn}
}

// TestRouteNamesTheZonesNodeFirstAndThePairsOtherNodeSecond covers the choice of 10.2 step 2: the node zone.Target names for the Endpoint's pair
// first, the other node of that pair second, and an Endpoint the view does not know is routed by the global pair like any unknown pair id.
func TestRouteNamesTheZonesNodeFirstAndThePairsOtherNodeSecond(t *testing.T) {
	v := hubview.New()
	pt := &policyv1.PairTable{
		GlobalPairId: dtID(1),
		Nodes:        []*policyv1.NodeEntry{dtNode(1, false), dtNode(2, false), dtNode(3, false), dtNode(4, false)},
		Pairs:        []*policyv1.Pair{{PairId: dtID(1), Primary: dtID(1), Fallback: dtID(2)}, {PairId: dtID(9), Primary: dtID(3), Fallback: dtID(4)}},
	}
	known := dtID(0xE1)
	v.Apply(&policyv1.ConfigEntry{Seq: 1, CreatedAt: 100, PairTable: pt, PutEndpoints: []*policyv1.EndpointRecord{{EndpointId: known, PairId: dtID(9)}}})
	r := domainTestRouter{h: &Hub{view: v}}
	got := r.Route(uuid.UUID(known))
	if len(got) != 2 || got[0] != uuid.UUID(dtID(3)) || got[1] != uuid.UUID(dtID(4)) {
		t.Fatalf("pair 9: %v", got)
	}
	got = r.Route(uuid.New())
	if len(got) != 2 || got[0] != uuid.UUID(dtID(1)) || got[1] != uuid.UUID(dtID(2)) {
		t.Fatalf("an unknown Endpoint: %v", got)
	}
}

// TestRouteWithNoMembershipNamesNoNode: a hub that has read no table has no node to name, and the test ends with no_node.
func TestRouteWithNoMembershipNamesNoNode(t *testing.T) {
	r := domainTestRouter{h: &Hub{view: hubview.New()}}
	if got := r.Route(uuid.New()); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}
