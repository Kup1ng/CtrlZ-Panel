package hubroll_test

import (
	"reflect"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The order of the rollout is the canary order (p4-nodes 6.4, the 11.7 check "rollout and canary order"): the fallback of the
// global pair takes an entry first, its primary second, so the node that clients are sent to is never the first to run it. The
// other nodes follow by slot, and a node that is not active takes no place.
//
// The slots are not in the order of the ids, and B's slot is before A's, so "by slot" cannot pass by the order of the rows.
//
// Fails if: Order adds the primary of the global pair before its fallback (the advertised node becomes the canary), takes another
// pair than the global one, orders the rest by anything but the slot, or lets a node that is not active take a place.
func TestTheRolloutOrderIsTheGlobalFallbackItsPrimaryThenTheOthersBySlot(t *testing.T) {
	a, b, c, d := uuid.UUID{1}, uuid.UUID{2}, uuid.UUID{3}, uuid.UUID{4}
	pairAB, pairBA, pairCD, pairDC := uuid.UUID{11}, uuid.UUID{12}, uuid.UUID{13}, uuid.UUID{14}
	membership := func(global uuid.UUID, revoked uuid.UUID) store.HubMembership {
		status := func(id uuid.UUID) string {
			if id == revoked {
				return "revoked"
			}
			return "active"
		}
		return store.HubMembership{
			Nodes: []store.MemberNode{
				{ID: a, Status: status(a), Slot: 2}, {ID: b, Status: status(b), Slot: 1},
				{ID: c, Status: status(c), Slot: 3}, {ID: d, Status: status(d), Slot: 4},
			},
			Pairs: []store.MemberPair{
				{ID: pairAB, Primary: a, Fallback: b}, {ID: pairBA, Primary: b, Fallback: a},
				{ID: pairCD, Primary: c, Fallback: d}, {ID: pairDC, Primary: d, Fallback: c},
			},
			Global: global,
		}
	}
	for _, tc := range []struct {
		name    string
		global  uuid.UUID
		revoked uuid.UUID
		want    []uuid.UUID
	}{
		{"global (C, D)", pairCD, uuid.Nil, []uuid.UUID{d, c, b, a}},
		{"global (D, C)", pairDC, uuid.Nil, []uuid.UUID{c, d, b, a}},
		{"global (C, D) with B revoked", pairCD, b, []uuid.UUID{d, c, a}},
		{"global (C, D) with its fallback revoked", pairCD, d, []uuid.UUID{c, b, a}},
		{"no global pair", uuid.Nil, uuid.Nil, []uuid.UUID{b, a, c, d}},
	} {
		if got := hubroll.Order(membership(tc.global, tc.revoked)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: order %v, want %v", tc.name, got, tc.want)
		}
	}
}
