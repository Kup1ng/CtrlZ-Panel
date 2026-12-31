package hubfault_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// checkHook holds every later check of an open stream on the connection it runs on, once armed. A check at open carries the node's
// identity; a later check, the pass over the open streams, does not.
type checkHook struct {
	armed   atomic.Bool
	held    chan struct{}
	release chan struct{}
	onL3    atomic.Int64 // later checks that ran on the pool of the checks at open
}

func (h *checkHook) later(ctx context.Context, st *store.Store, l3 bool) {
	if l3 {
		h.onL3.Add(1)
	}
	if !h.armed.Load() {
		return
	}
	_ = st.WithGlobal(context.WithoutCancel(ctx), store.TxOpts{ReadOnly: true}, func(store.GlobalTx) error {
		select {
		case h.held <- struct{}{}:
		default:
		}
		<-h.release
		return nil
	})
}

// nodeSpy is a pool whose node row reads the hook sees.
type nodeSpy struct {
	*store.Store
	hook *checkHook
	l3   bool
}

func (s nodeSpy) HubNodeLoad(ctx context.Context, id uuid.UUID) (store.HubNode, bool, error) {
	if !hubnet.IdentityFrom(ctx).Node {
		s.hook.later(ctx, s.Store, s.l3)
	}
	return s.Store.HubNodeLoad(ctx, id)
}

// fetchSpy is the transfer pool, counting the log reads each node's RPCs make: a FetchEntries that reaches one was admitted.
type fetchSpy struct {
	*store.Store
	mu   sync.Mutex
	seen map[uuid.UUID]int
}

func (s *fetchSpy) HubLogEntries(ctx context.Context, after, upTo uint64, limit, maxBytes int) ([]store.LogRow, error) {
	if id := hubnet.IdentityFrom(ctx); id.Node {
		s.mu.Lock()
		s.seen[id.NodeID]++
		s.mu.Unlock()
	}
	return s.Store.HubLogEntries(ctx, after, upTo, limit, maxBytes)
}

func (s *fetchSpy) count(id uuid.UUID) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[id]
}

// SC 8a.11 L3: NodeHub's checks at open run on connections no other work of the hub uses, so with every other connection held busy,
// a later check of an open stream among them, a new Control stream and a new FetchEntries of each of the four nodes are admitted.
//
// Mutations it catches: the node row read at open moved to any other pool; the restart flag of a new Control stream read on the
// control pool (the code before this test); a field of hub.Stores, other than L3, wired to the pool of the checks at open, which
// includes later checks of open streams run there; L3 wired to the pool of any other field.
func TestL3ChecksAtOpenAdmitWithEveryOtherConnectionBusy(t *testing.T) {
	f := newFleet(t, false)
	f.write(t, f.membership([2]int{1, 2}, [2]int{3, 4}))
	pools := f.pools(t)
	hook := &checkHook{held: make(chan struct{}, 16), release: make(chan struct{})}
	stores := pools.Stores()
	// Read before the spies go in, and each spy is built on the pool its field was wired to: a field with the wrong pool stays wrong.
	others := otherPools(t, pools, stores, "L3")
	control := stores.Control.(*store.Store)
	fetches := &fetchSpy{Store: stores.Transfer.(*store.Store), seen: map[uuid.UUID]int{}}
	stores.L3 = nodeSpy{Store: stores.L3.(*store.Store), hook: hook, l3: true}
	stores.Control = nodeSpy{Store: control, hook: hook}
	stores.Transfer = fetches
	h := f.start(t, stores, time.Now, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var agents [nodeCount]*agent
	for i := range agents {
		a := h.agent(t, i+1)
		agents[i] = a
		testwait.Until(t, 20*time.Second, "the hub to serve the first entry after its start event", func() bool {
			last, err := a.fetch(ctx)
			return err == nil && last == 1
		})
		a.control(t) // an open stream, which the later checks then judge
	}

	// From here on every other connection of the hub is held, and stays held until the test ends.
	var wg sync.WaitGroup
	t.Cleanup(func() { close(hook.release); wg.Wait() })
	hook.armed.Store(true)
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.hub.Recheck(context.Background())
	}()
	testwait.Receive(t, hook.held, 10*time.Second, "a later check of an open stream to be held on its connection")
	for _, p := range others {
		take := p.size
		if p.st == control {
			take-- // the held later check has one of them
		}
		exhaust(t, p.name, p.st, take, hook.release, &wg)
	}

	for _, a := range agents {
		c := a.open(t)
		mark := c.beat()
		testwait.Until(t, 10*time.Second, "a new Control stream to be admitted", func() bool {
			if c.taken(mark) {
				return true
			}
			if err := c.failure(); err != nil {
				t.Fatalf("a new Control stream of node %d was refused: %v", a.n, err)
			}
			return false
		})

		before := fetches.count(a.id)
		done := make(chan error, 1)
		go func() { _, err := a.fetch(ctx); done <- err }()
		testwait.Until(t, 10*time.Second, "a new FetchEntries to reach the log", func() bool {
			if fetches.count(a.id) > before {
				return true
			}
			select {
			case err := <-done:
				t.Fatalf("a new FetchEntries of node %d was refused: %v", a.n, err)
			default:
			}
			return false
		})
	}
	if n := hook.onL3.Load(); n != 0 {
		t.Errorf("%d later checks of open streams ran on the pool of the checks at open", n)
	}
}

// SC 8a.11 L3: a check at open that cannot complete is refused within the time bound and gives its connection back. The restart flag
// of a new Control stream is the part of that check that reads a table of its own, so a lock on the table hangs the read and nothing
// else of the check. Two streams are opened, one for each connection the checks at open have.
//
// Mutations it catches: the flag read with no bound of its own, which holds a connection of the checks at open until the role's lock
// timeout of 10 s, so that two such streams have every NodeHub RPC of every node refused at open.
func TestL3AHungRestartFlagReadIsRefusedWithinTheBound(t *testing.T) {
	f := newFleet(t, false)
	f.write(t, f.membership([2]int{1, 2}, [2]int{3, 4}))
	pools := f.pools(t)
	stores := pools.Stores()
	h := f.start(t, stores, time.Now, nil)
	h.agent(t, 1).control(t) // the hub takes streams, so what is refused below is refused for the flag
	agents := []*agent{h.agent(t, 2), h.agent(t, 3)}

	unlock := f.lockTables(t, `ctrlz.restore_state`)
	start := time.Now()
	streams := []*control{agents[0].open(t), agents[1].open(t)}
	testwait.UntilEvery(t, 20*time.Second, 20*time.Millisecond, "both new Control streams to be refused", func() bool {
		return streams[0].failure() != nil && streams[1].failure() != nil
	})
	// The bound is 2 s; the rest is room for a slow runner, and well short of the 10 s of the lock timeout.
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the streams were refused after %v, want the bound of the check at open", took)
	}
	for _, c := range streams {
		if err := c.failure(); status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "the log is restarting" {
			t.Errorf("node %d's stream was refused with %v", c.a.n, err)
		}
	}
	// With the lock still held, both connections of the checks are free again.
	release := make(chan struct{})
	var wg sync.WaitGroup
	exhaust(t, "checks", stores.L3.(*store.Store), hub.PoolL3, release, &wg)
	close(release)
	wg.Wait()
	unlock()
}
