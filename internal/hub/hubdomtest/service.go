// Package hubdomtest is the hub's side of the Domain Test (p5-analytics 10.2): it sends the queued tests of every tenant to a node and
// writes the node's answer back to the row.
//
// What each rule asks, and where it is kept:
//
//   - The poll runs every PollEvery on the domain-test pool and takes at most PerPoll queued tests younger than 5 s, one of a tenant. It
//     sends each to the connected node that the zone names for the Endpoint's pair, else the other node of the pair; with neither
//     connected the test ends with no_node.
//   - The hub keeps the (node, test) pairs it sent in the last Lives, at most PendingBound. The reader of the Control stream (Offer) takes a
//     result's pair out of the table and drops a result with none, before any queue or database statement, so a node that sends results
//     nobody asked for costs the hub a map lookup each and nothing else.
//   - A taken result goes to its node's queue of QueueLen, and the queues are worked in turn by one writer, which is the one user of the
//     pool's second connection (the poll holds the other), so a result never waits behind the poll and the poll never behind a result.
//   - A row takes a result only while it is `sent` to that node and younger than 10 s (the statement says so), the age at which the page and
//     the GET already read the test as timed out.
//
// No name and no address of a test is logged: a line says what happened and how many, never to what.
package hubdomtest

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type unit string

const (
	unitPoll   unit = "hub_domtest_poll"
	unitResult unit = "hub_domtest_result"
)

func (u unit) Valid() bool { return u == unitPoll || u == unitResult }

// The numbers of 10.2 (D31).
const (
	// PollEvery is how often the hub looks for queued tests, and PerPoll how many it takes at once.
	PollEvery = 250 * time.Millisecond
	PerPoll   = 20
	// Lives is how long a test lives from its creation, and so how long the hub keeps its pair and waits for its result.
	Lives = 10 * time.Second
	// PendingBound is the most pairs the table holds: PerPoll tests, 4 polls a second, Lives seconds.
	PendingBound = PerPoll * int(Lives/PollEvery)
	// QueueLen is the length of a node's result queue.
	QueueLen = 32

	// MaxSafeInteger is the largest counter the API shows (2^53-1: the schema's bound, and the most a browser holds exactly).
	MaxSafeInteger = 1<<53 - 1

	// dbTimeout bounds one statement of the poll or the writer, so a database that hangs holds its connection for this long and no longer.
	dbTimeout = 3 * time.Second
)

// Store is what the domain-test pool is asked.
type Store interface {
	HubDomainTestsQueued(ctx context.Context, limit int) ([]store.HubDomainTest, error)
	HubDomainTestSent(ctx context.Context, tenant, id, node uuid.UUID) (bool, error)
	HubDomainTestMoved(ctx context.Context, tenant, id, from, to uuid.UUID) (bool, error)
	HubDomainTestNoNode(ctx context.Context, tenant, id uuid.UUID) (bool, error)
	HubDomainTestResult(ctx context.Context, tenant, id, node uuid.UUID, errCode string, result []byte) (bool, error)
}

// Sender is the Control server: whether a node has a stream, and the hand-over of a message to it (which never waits).
type Sender interface {
	Has(node uuid.UUID) bool
	Send(node uuid.UUID, m *hubv1.HubMessage) bool
}

// Router names the nodes that may run a test for an Endpoint, the one the zone advertises for its pair first and the other node of the pair
// second. Nodes outside the pair never appear: the pair rule of the hub's view is what decides, so a test never reaches a node that does
// not serve the Endpoint.
type Router interface {
	Route(endpoint uuid.UUID) []uuid.UUID
}

// Lease says whether this hub process is the one that decides for the fleet (hubctl.Lease). Only that process polls: a second hub started by
// mistake has no stream for most nodes, and a poll that found none would end the tests of the hub that has them with no_node.
type Lease interface{ Held() bool }

// Config is what a Service is built from.
type Config struct {
	Store  Store
	Router Router
	Lease  Lease
	Now    func() time.Time
	Log    *slog.Logger
}

// Service is the hub's Domain Test.
type Service struct {
	cfg    Config
	send   atomic.Pointer[senderBox]
	table  *table
	queues *queues
	wake   chan struct{}

	sent, noNode, dropUnasked, dropFull, dropLate, dropRange, stored, lostRow, dbFail atomic.Uint64
}

type senderBox struct{ s Sender }

// New makes a Service. The sender is given later (SetSender), because the Control server is built after the intake that holds this.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = appclock.Now
	}
	return &Service{cfg: cfg, table: newTable(), queues: newQueues(), wake: make(chan struct{}, 1)}
}

// SetSender gives the service the streams to send on.
func (s *Service) SetSender(x Sender) { s.send.Store(&senderBox{x}) }

// Stats is a snapshot of every counter.
func (s *Service) Stats() map[string]uint64 {
	return map[string]uint64{
		"sent": s.sent.Load(), "no_node": s.noNode.Load(), "drop_unasked": s.dropUnasked.Load(), "drop_queue_full": s.dropFull.Load(),
		"drop_late": s.dropLate.Load(), "drop_range": s.dropRange.Load(), "stored": s.stored.Load(), "row_gone": s.lostRow.Load(), "db_failed": s.dbFail.Load(),
	}
}

// Pending is the number of pairs the table holds.
func (s *Service) Pending() int {
	s.table.mu.Lock()
	defer s.table.mu.Unlock()
	return len(s.table.m)
}

// Offer is the intake of a Control stream's message (hubctl.Intake). It does not block and touches no database: a result the hub did not
// ask for is dropped by the table, one it did ask for goes to its node's queue.
func (s *Service) Offer(node uuid.UUID, m *hubv1.NodeMessage) {
	b, ok := m.GetBody().(*hubv1.NodeMessage_DomainTestResult)
	if !ok {
		return
	}
	r := b.DomainTestResult
	test, err := uuid.FromBytes(r.GetTestId())
	if err != nil {
		s.dropUnasked.Add(1)
		return
	}
	a, ok := s.table.take(pair{node: node, test: test}, s.cfg.Now())
	if !ok {
		s.dropUnasked.Add(1)
		return
	}
	// The API shows both counters as JSON numbers that the schema bounds at 2^53-1 (a browser keeps no more), and the wire validator does not bound
	// them: a node that sends more would store a row whose every read fails. The pair is taken, so the test ends by timeout like any lost answer.
	if r.GetConfigSeq() > MaxSafeInteger || r.GetCatalogVersion() > MaxSafeInteger {
		s.dropRange.Add(1)
		return
	}
	if !s.queues.push(item{tenant: a.tenant, test: test, node: node, at: a.at.t, msg: r}) {
		// The node's own queue is full: the new result is dropped and its test ends by timeout (10.2 step 5).
		s.dropFull.Add(1)
		return
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run serves the poll and the result writer until ctx ends.
func (s *Service) Run(ctx context.Context) {
	done := make(chan struct{})
	safego.Go(s.cfg.Log, unitResult, func() { defer close(done); s.writeLoop(ctx) })
	s.pollLoop(ctx)
	<-done
}

func (s *Service) pollLoop(ctx context.Context) {
	tick := time.NewTicker(PollEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.pollOnce(ctx)
		}
	}
}

// pollOnce is one pass of the poll, kept apart so a panic in it costs the pass and not the loop.
func (s *Service) pollOnce(ctx context.Context) {
	defer safego.Keep(s.cfg.Log, unitPoll)
	if s.cfg.Lease == nil || !s.cfg.Lease.Held() {
		return
	}
	now := s.cfg.Now()
	s.table.prune(now)
	limit := min(PerPoll, s.table.room())
	if limit <= 0 {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, dbTimeout)
	rows, err := s.cfg.Store.HubDomainTestsQueued(qctx, limit)
	cancel()
	if err != nil {
		s.failed(ctx, stepPoll)
		return
	}
	for _, r := range rows {
		if ctx.Err() != nil {
			return
		}
		s.dispatch(ctx, r)
	}
}

func (s *Service) failed(ctx context.Context, what step) {
	if ctx.Err() != nil {
		return
	}
	s.dbFail.Add(1)
	if s.cfg.Log != nil {
		s.cfg.Log.Warn("domain test statement failed", logattr.Int("count", int(s.dbFail.Load())), logattr.Enum("step", what))
	}
}

// message builds the DomainTest of a row, or says the row is not one the node would take.
func message(r store.HubDomainTest) (*hubv1.DomainTest, bool) {
	n, err := names.FromString(r.QName)
	if err != nil {
		return nil, false
	}
	m := &hubv1.DomainTest{
		TestId: r.ID[:], EndpointId: r.Endpoint[:], ClientLabel: r.Label, QnameWire: append([]byte(nil), n.Wire()...), Qtype: uint32(r.QType),
	}
	if r.Source.IsValid() {
		m.SourceIp = r.Source.Unmap().AsSlice()
	}
	return m, wire.ValidateDomainTest(m) == nil
}

// dispatch sends one queued test: to the first connected node of the route, or to the next when the stream of the first ended between the
// choice and the hand-over, and ends the test with no_node when none takes it.
func (s *Service) dispatch(ctx context.Context, r store.HubDomainTest) {
	sb := s.send.Load()
	if sb == nil {
		return
	}
	msg, ok := message(r)
	if !ok {
		s.endNoNode(ctx, r)
		return
	}
	var cands []uuid.UUID
	for _, n := range s.cfg.Router.Route(r.Endpoint) {
		if sb.s.Has(n) {
			cands = append(cands, n)
		}
	}
	if len(cands) == 0 {
		s.endNoNode(ctx, r)
		return
	}
	hm := &hubv1.HubMessage{Body: &hubv1.HubMessage_DomainTest{DomainTest: msg}}
	sctx, cancel := context.WithTimeout(ctx, dbTimeout)
	took, err := s.cfg.Store.HubDomainTestSent(sctx, r.Tenant, r.ID, cands[0])
	cancel()
	if err != nil {
		s.failed(ctx, stepSent)
		return
	}
	if !took {
		return // another hub took it, or it passed its 5 s
	}
	cur := cands[0]
	for i := 0; ; {
		p := pair{node: cur, test: r.ID}
		// The pair is in the table before the message goes, so a result that comes back at once finds it.
		if !s.table.add(p, r.Tenant, s.cfg.Now()) {
			s.endNoNode(ctx, r)
			return
		}
		if sb.s.Send(cur, hm) {
			s.sent.Add(1)
			return
		}
		s.table.remove(p)
		i++
		if i >= len(cands) {
			s.endNoNode(ctx, r)
			return
		}
		mctx, cancel := context.WithTimeout(ctx, dbTimeout)
		moved, err := s.cfg.Store.HubDomainTestMoved(mctx, r.Tenant, r.ID, cur, cands[i])
		cancel()
		if err != nil {
			s.failed(ctx, stepMoved)
			return
		}
		if !moved {
			return
		}
		cur = cands[i]
	}
}

func (s *Service) endNoNode(ctx context.Context, r store.HubDomainTest) {
	nctx, cancel := context.WithTimeout(ctx, dbTimeout)
	_, err := s.cfg.Store.HubDomainTestNoNode(nctx, r.Tenant, r.ID)
	cancel()
	if err != nil {
		s.failed(ctx, stepNoNode)
		return
	}
	s.noNode.Add(1)
}

// writeLoop works the queues in turn on the result connection.
func (s *Service) writeLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		for {
			it, ok := s.queues.next()
			if !ok || ctx.Err() != nil {
				break
			}
			s.write(ctx, it)
		}
	}
}

func (s *Service) write(ctx context.Context, it item) {
	defer safego.Keep(s.cfg.Log, unitResult)
	// A result waits at most Lives from the test's start in its queue: the hub has ended the test by then, and the statement would refuse it.
	if s.cfg.Now().Sub(it.at) > Lives {
		s.dropLate.Add(1)
		return
	}
	errCode, js, err := Encode(it.msg)
	if err != nil {
		s.dropLate.Add(1)
		return
	}
	wctx, cancel := context.WithTimeout(ctx, dbTimeout)
	took, err := s.cfg.Store.HubDomainTestResult(wctx, it.tenant, it.test, it.node, errCode, js)
	cancel()
	if err != nil {
		s.failed(ctx, stepResult)
		return
	}
	if took {
		s.stored.Add(1)
	} else {
		s.lostRow.Add(1)
	}
}

// step names the statement that failed, in a log line that carries nothing else about the test.
type step string

func (st step) Valid() bool {
	switch st {
	case stepPoll, stepSent, stepMoved, stepNoNode, stepResult:
		return true
	}
	return false
}

const (
	stepPoll   step = "poll"
	stepSent   step = "sent"
	stepMoved  step = "moved"
	stepNoNode step = "no_node"
	stepResult step = "result"
)
