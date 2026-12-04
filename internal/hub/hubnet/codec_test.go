package hubnet_test

import (
	"errors"
	"testing"

	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
)

func unmarshal(t *testing.T, b []byte, m proto.Message) error {
	t.Helper()
	return hubnet.NewCodec().Unmarshal(mem.BufferSlice{mem.SliceBuffer(b)}, m)
}

func TestTheCodecCountsRepeatedAndMessageFieldsBeforeItDecodes(t *testing.T) {
	// Two million empty entries are 4 MiB of two-byte items: the walk refuses them before proto.Unmarshal allocates one.
	var evil []byte
	for i := 0; i < 2_000_000/10; i++ { // 200,000 entries is the whole budget of an ActivityBatch (220,000)
		evil = protowire.AppendTag(evil, 2, protowire.BytesType)
		evil = protowire.AppendBytes(evil, nil)
	}
	if err := unmarshal(t, evil, &telemetryv1.ActivityBatch{}); err != nil {
		t.Fatalf("200,000 entries are inside the row: %v", err)
	}
	evil = protowire.AppendTag(evil, 2, protowire.BytesType)
	for i := 0; i < 20_001; i++ {
		evil = protowire.AppendBytes(evil, nil)
		evil = protowire.AppendTag(evil, 2, protowire.BytesType)
	}
	evil = protowire.AppendBytes(evil, nil)
	if err := unmarshal(t, evil, &telemetryv1.ActivityBatch{}); !errors.Is(err, hubnet.ErrOverLimit) {
		t.Fatalf("220,001 occurrences: %v", err)
	}
	// A LogBatch has no repeated or message field: one unknown field costs an occurrence, so it is over a row of 0.
	lb, _ := proto.Marshal(&telemetryv1.LogBatch{BatchId: 1, Count: 1})
	if err := unmarshal(t, lb, &telemetryv1.LogBatch{}); err != nil {
		t.Fatalf("an ordinary LogBatch: %v", err)
	}
	if err := unmarshal(t, protowire.AppendString(protowire.AppendTag(lb, 99, protowire.BytesType), "x"), &telemetryv1.LogBatch{}); !errors.Is(err, hubnet.ErrOverLimit) {
		t.Fatalf("an unknown field in a LogBatch: %v", err)
	}
	// Bytes: a LogBatch over 2.1 MiB.
	if err := unmarshal(t, make([]byte, 2<<20+100<<10+1), &telemetryv1.LogBatch{}); !errors.Is(err, hubnet.ErrOverLimit) {
		t.Fatalf("over the byte row: %v", err)
	}
	// CountersBatch: 673 free items are over 672.
	cb := &telemetryv1.CountersBatch{BatchId: 1}
	for i := 0; i < 672; i++ {
		cb.Free = append(cb.Free, &telemetryv1.FreeCounter{Count: 1})
	}
	raw, _ := proto.Marshal(cb)
	if err := unmarshal(t, raw, &telemetryv1.CountersBatch{}); err != nil {
		t.Fatalf("672 items: %v", err)
	}
	cb.Free = append(cb.Free, &telemetryv1.FreeCounter{Count: 1})
	raw, _ = proto.Marshal(cb)
	if err := unmarshal(t, raw, &telemetryv1.CountersBatch{}); !errors.Is(err, hubnet.ErrOverLimit) {
		t.Fatalf("673 items: %v", err)
	}
	// NodeMessage: a Heartbeat that lists more upstreams than the row has occurrences for.
	hb := &hubv1.Heartbeat{}
	for i := 0; i < 4097; i++ {
		hb.Upstreams = append(hb.Upstreams, &hubv1.UpstreamHealth{})
	}
	raw, _ = proto.Marshal(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb}})
	if err := unmarshal(t, raw, &hubv1.NodeMessage{}); !errors.Is(err, hubnet.ErrOverLimit) {
		t.Fatalf("4,097 upstreams: %v", err)
	}
	hb.Upstreams = hb.Upstreams[:40]
	raw, _ = proto.Marshal(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb}})
	if err := unmarshal(t, raw, &hubv1.NodeMessage{}); err != nil {
		t.Fatalf("an ordinary Heartbeat: %v", err)
	}
	// A packed list counts its elements: 100,000 one-byte varints are 100,000 occurrences although they are one tag.
	var packed []byte
	for i := 0; i < 100_000; i++ {
		packed = append(packed, 1)
	}
	_ = commonv1.Action_ACTION_BLOCK
	if got, want := hubnet.PackedElementsForTest(packed), 100_000; got != want {
		t.Fatalf("packed elements %d, want %d", got, want)
	}
}

// Every request type of the NodeHub service has a row, so a method added without a number fails here and not in production.
func TestEveryRequestTypeOfTheNodeHubServiceHasARow(t *testing.T) {
	svc := hubv1.File_ctrlz_hub_v1_hub_proto.Services().ByName("NodeHub")
	if svc == nil {
		t.Fatal("no NodeHub service in the descriptor")
	}
	for i := 0; i < svc.Methods().Len(); i++ {
		m := svc.Methods().Get(i)
		if _, ok := hubnet.Limits()[m.Input().FullName()]; !ok {
			t.Errorf("%s takes %s, which has no row in hubnet.Limits", m.Name(), m.Input().FullName())
		}
	}
	// And a type with no row is refused at the codec.
	if err := unmarshal(t, nil, &hubv1.RenewCertResponse{}); !errors.Is(err, hubnet.ErrOverLimit) {
		t.Fatalf("a type with no row: %v", err)
	}
}
