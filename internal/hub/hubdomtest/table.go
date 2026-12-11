package hubdomtest

import (
	"sync"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// stamp is a time in a type of its own: a struct that holds a mutex and a time.Time reads to the cache lint as a hand-written cache, and
// the table below is the hub's memory of what it asked, not a copy of something read elsewhere.
type stamp struct{ t time.Time }

// pair is the (node, test) a DomainTest was sent for.
type pair struct{ node, test uuid.UUID }

// asked is what the hub keeps of a test it sent.
type asked struct {
	tenant uuid.UUID
	at     stamp
}

// table holds the pairs the hub sent in the last Lives, at most PendingBound (10.2 step 5). The reader of a Control stream takes a
// result's pair out of it and drops a result with none, so a node costs the hub nothing it was not asked for: no queue slot, no
// database statement, no memory beyond the map lookup.
type table struct {
	mu sync.Mutex
	m  map[pair]asked
}

func newTable() *table { return &table{m: make(map[pair]asked)} }

// room says how many more pairs the table takes.
func (t *table) room() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return PendingBound - len(t.m)
}

// add records a pair, and says whether there was room. Two tests never share a pair: test ids are the rows' uuidv7.
func (t *table) add(p pair, tenant uuid.UUID, at time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.m) >= PendingBound {
		return false
	}
	t.m[p] = asked{tenant: tenant, at: stamp{at}}
	return true
}

func (t *table) remove(p pair) {
	t.mu.Lock()
	delete(t.m, p)
	t.mu.Unlock()
}

// take removes a pair and returns what was recorded for it. A pair older than Lives is gone as if it were never there: the hub has ended that
// test (the page and the row both read it as timed out), so its result has nowhere to go.
func (t *table) take(p pair, now time.Time) (asked, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a, ok := t.m[p]
	if !ok {
		return asked{}, false
	}
	delete(t.m, p)
	if now.Sub(a.at.t) > Lives {
		return asked{}, false
	}
	return a, true
}

// prune forgets the pairs older than Lives, so the table's size is the tests of the last 10 s and not the tests whose node never answered.
func (t *table) prune(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for p, a := range t.m {
		if now.Sub(a.at.t) > Lives {
			delete(t.m, p)
		}
	}
}

// item is a result taken out of the table and waiting to be written.
type item struct {
	tenant, test, node uuid.UUID
	at                 time.Time // when the test was sent: the result waits at most Lives from then
	msg                *hubv1.DomainTestResult
}

// queues are the per-node result queues of 10.2 step 5, QueueLen long, worked in turn: one item of each node that has one, then the next
// node, so a node that fills its queue delays no other node's result by more than one write for each node.
type queues struct {
	mu    sync.Mutex
	q     map[uuid.UUID][]item
	order []uuid.UUID // nodes with a non-empty queue, in the order of their turns
}

func newQueues() *queues { return &queues{q: make(map[uuid.UUID][]item)} }

// push adds an item to its node's queue, and says whether there was room: a full queue drops the new result.
func (qs *queues) push(it item) bool {
	qs.mu.Lock()
	defer qs.mu.Unlock()
	cur := qs.q[it.node]
	if len(cur) >= QueueLen {
		return false
	}
	if len(cur) == 0 {
		qs.order = append(qs.order, it.node)
	}
	qs.q[it.node] = append(cur, it)
	return true
}

// next takes the first item of the node whose turn it is, and gives the turn to the node after it.
func (qs *queues) next() (item, bool) {
	qs.mu.Lock()
	defer qs.mu.Unlock()
	if len(qs.order) == 0 {
		return item{}, false
	}
	n := qs.order[0]
	qs.order = qs.order[1:]
	cur := qs.q[n]
	it := cur[0]
	if len(cur) == 1 {
		delete(qs.q, n)
	} else {
		qs.q[n] = cur[1:]
		qs.order = append(qs.order, n)
	}
	return it, true
}
