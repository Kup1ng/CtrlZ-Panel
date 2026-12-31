package hub

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler/rollout"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type oneEntryLog struct{ rows []store.LogRow }

func (o oneEntryLog) HubSnapshots(context.Context, int) ([]store.SnapshotRow, error) { return nil, nil }
func (o oneEntryLog) HubLogEntries(_ context.Context, after, upTo uint64, limit, _ int) ([]store.LogRow, error) {
	var out []store.LogRow
	for _, r := range o.rows {
		if r.Seq > after && r.Seq <= upTo && len(out) < limit {
			out = append(out, r)
		}
	}
	return out, nil
}

// p6-catalog 11.3: the feed's Before hook tells the roll which catalogue version a catalog entry carries, so the canary of that entry is held until its own
// Heartbeat names the version. The test goes through the real hook, the real view and the real roll: if the hook did not tell the roll, the canary
// would be released 60 s after its ack.
func TestTheLogViewHookTellsTheRollTheCatalogueVersionOfAnEntry(t *testing.T) {
	e := &policyv1.ConfigEntry{
		Seq: 1, PrevHash: make([]byte, 32), Class: commonv1.EntryClass_ENTRY_CLASS_CATALOG, CreatedAt: 1000,
		Catalog: &policyv1.CatalogRef{CatalogVersion: 55, Key: []byte("0123456789abcdef")},
	}
	payload, err := wire.MarshalEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	roll := hubroll.New(hubroll.Config{Rollout: rollout.Config{Now: func() time.Time { return now }}})
	canary, other := uuid.New(), uuid.New()
	roll.SetOrder([]uuid.UUID{canary, other})
	roll.Stream(canary, true)
	roll.Stream(other, true)
	h := &Hub{view: hubview.New(), Roll: roll}
	h.deps.Stores.View = oneEntryLog{rows: []store.LogRow{{Seq: 1, Class: "catalog", Payload: payload}}}

	head := store.HubLogHead{Seq: 1, Class: "catalog"}
	if err := h.catch(context.Background(), head, true); err != nil {
		t.Fatal(err)
	}
	roll.Written(head.Seq, head.Class) // what the feed does right after the hook
	roll.Ack(canary, 1, true)
	roll.Heartbeat(canary, rollout.Health{ResolveHealthy: true, CatalogVersion: 54})
	now = now.Add(61 * time.Second)
	roll.Heartbeat(canary, rollout.Health{ResolveHealthy: true, CatalogVersion: 54})
	if b, _ := roll.Bound(other); b != 0 {
		t.Fatalf("the fleet may read %d although the canary still holds version 54 of 55", b)
	}
}
