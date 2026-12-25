package hubtel

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// heldStore is the outside pool while its statements cannot end: every write of a learned address is held until the test releases it,
// and the store keeps the highest number of one node's writes that were open together.
type heldStore struct {
	*fakeStore
	entered chan uuid.UUID
	release chan struct{}

	open    sync.Mutex
	now     map[uuid.UUID]int
	highest map[uuid.UUID]int
}

func (s *heldStore) HubLearnIP(ctx context.Context, tn uuid.UUID, in store.HubLearn) (store.HubLearnOutcome, error) {
	s.open.Lock()
	s.now[in.Node]++
	s.highest[in.Node] = max(s.highest[in.Node], s.now[in.Node])
	s.open.Unlock()
	s.entered <- in.Node
	<-s.release
	s.open.Lock()
	s.now[in.Node]--
	s.open.Unlock()
	return s.fakeStore.HubLearnIP(ctx, tn, in)
}

// L10 (SC 8a.11): the queue of one node "is worked one message at a time", while the other worker stays free for another node. Catches a
// take() that puts a node back in the order before its message is handled: the two workers then hold two statements of one node, and a
// node that floods takes the whole outside pool.
func TestANodesOutsideMessagesAreWorkedOneAtATime(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	hs := &heldStore{fakeStore: newFake(), entered: make(chan uuid.UUID, 16), release: make(chan struct{}),
		now: map[uuid.UUID]int{}, highest: map[uuid.UUID]int{}}
	ep := id(10)
	hs.tenants[ep] = id(20)
	dir := &fakeDir{pair: map[uuid.UUID][]uuid.UUID{ep: {id(1), id(2)}}, cap: map[uuid.UUID]uint32{}}
	tel := New(Config{Store: hs.fakeStore, Outside: hs, Directory: dir, Now: clk.now})

	for i := range 3 {
		tel.Offer(id(1), learned(ep, commonv1.Protocol_PROTOCOL_DOH, byte(i)))
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); tel.out.worker(ctx) }()
	}
	released := sync.OnceFunc(func() { close(hs.release) })
	t.Cleanup(func() { released(); cancel(); wg.Wait() })

	if got := testwait.Receive(t, hs.entered, 10*time.Second, "the first message of node 1"); got != id(1) {
		t.Fatalf("first write is of node %v", got)
	}
	// The second worker has nothing to take while node 1's first message is open, so node 2's message is the next to enter a write.
	tel.Offer(id(2), learned(ep, commonv1.Protocol_PROTOCOL_DOH, 9))
	if got := testwait.Receive(t, hs.entered, 10*time.Second, "node 2's message beside node 1's held one"); got != id(2) {
		t.Fatalf("the second worker took node %v while a write of that node was open", got)
	}
	if n := tel.Queued(id(1)); n != 2 {
		t.Fatalf("%d messages of node 1 wait, want 2", n)
	}
	released()
	testwait.Until(t, 10*time.Second, "all four addresses written", func() bool {
		hs.mu.Lock()
		defer hs.mu.Unlock()
		return len(hs.learned) == 4
	})
	hs.open.Lock()
	defer hs.open.Unlock()
	if hs.highest[id(1)] != 1 || hs.highest[id(2)] != 1 {
		t.Fatalf("writes of one node open together: %v", hs.highest)
	}
}
