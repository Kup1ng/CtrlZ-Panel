package hubfault_test

import (
	"context"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtel"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// outsideSpy is the outside pool, counting the statements of the three messages an outside party can cause that are at the database
// at one time, and how many of each kind reached it.
type outsideSpy struct {
	*store.Store
	mu                     sync.Mutex
	open, most             int
	unblocks, blockKeyAsks int
	learns                 map[uuid.UUID]int // by the node that saw the address
}

// enter counts a statement and returns what ends it.
func (s *outsideSpy) enter(count func()) (leave func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count()
	s.open++
	s.most = max(s.most, s.open)
	return func() {
		s.mu.Lock()
		s.open--
		s.mu.Unlock()
	}
}

func (s *outsideSpy) HubLearnIP(ctx context.Context, tenant uuid.UUID, in store.HubLearn) (store.HubLearnOutcome, error) {
	defer s.enter(func() { s.learns[in.Node]++ })()
	return s.Store.HubLearnIP(ctx, tenant, in)
}

func (s *outsideSpy) HubUnblockAdd(ctx context.Context, tenant uuid.UUID, in store.HubUnblock) (store.HubUnblockOutcome, error) {
	defer s.enter(func() { s.unblocks++ })()
	return s.Store.HubUnblockAdd(ctx, tenant, in)
}

func (s *outsideSpy) HubBlockRootCert(ctx context.Context, tenant uuid.UUID) (der, spki []byte, found bool, err error) {
	defer s.enter(func() { s.blockKeyAsks++ })()
	return s.Store.HubBlockRootCert(ctx, tenant)
}

func (s *outsideSpy) read(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// uploadSpy is the telemetry pool, telling when a counter upload has reached the database.
type uploadSpy struct {
	*store.Store
	began chan struct{}
}

func (s uploadSpy) HubFreeCounters(ctx context.Context, node uuid.UUID, batch uint64, bucket int64, items []store.HubFreeItem) (bool, error) {
	select {
	case s.began <- struct{}{}:
	default:
	}
	return s.Store.HubFreeCounters(ctx, node, batch, bucket, items)
}

// lockTables takes the tables in a transaction of the test's own, which holds them until the returned function ends it.
func (f *fleet) lockTables(t *testing.T, tables string) (release func()) {
	t.Helper()
	ctx := context.Background()
	conn, err := f.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE `+tables+` IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := tx.Rollback(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// SC 8a.11 L10, the hub's half: the reader of a Control stream waits on no database. A node sends messages an outside party can
// cause, all three kinds of them, faster than their work can take them while every statement of that work is blocked (the tables it
// writes, and the one a BlockKeyRequest reads), and then while its upload is: each of
// its Heartbeats is at the trackers within 1 s, its queue stays within its size, one statement of that work is open for it at a
// time, another node's message is still worked, and the hub goes on sending ServerTime.
//
// Mutations it catches: a reader that works a LearnedIP, a BlockUnblockRequest or a BlockKeyRequest itself before it reads the next
// message; an unbounded queue on the hub; a node's queued messages worked concurrently (the code before this test); an upload
// handler whose stall holds the Control reader.
func TestL10HeartbeatsPassBlockedOutsideWorkAndStalledUploads(t *testing.T) {
	f := newFleet(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Two tenants, each with an Endpoint of the pair (c1, c2) that learns addresses from secure DNS.
	ids := []catalogtest.SeedIDs{catalogtest.NewSeedIDs(1), catalogtest.NewSeedIDs(2)}
	conn, err := f.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var records []*policyv1.EndpointRecord
	for i, id := range ids {
		if err := catalogtest.SeedTenant(ctx, conn, id); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, `UPDATE ctrlz.endpoints SET authorize_secure_dns = true WHERE id = $1`, id.Endpoint); err != nil {
			t.Fatal(err)
		}
		rid, token := make([]byte, 16), make([]byte, 32)
		rid[0], token[0] = byte(i+1), byte(i+1)
		records = append(records, &policyv1.EndpointRecord{
			EndpointId: id.Endpoint[:], RidHash: rid, DohTokenHash: token, AdminState: commonv1.AdminState_ADMIN_STATE_ENABLED,
			AnalyticsLevel: commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE, AuthorizeSecureDns: true, PairId: pairID(1), ClientCap: 7,
			Base: &policyv1.StackRecord{Profile1Hash: make([]byte, 32)},
		})
	}
	pt := f.membership([2]int{1, 2}, [2]int{3, 4})
	f.write(t, pt, records...)
	f.settled(t, pt)

	pools := f.pools(t)
	stores := pools.Stores()
	work := &outsideSpy{Store: stores.Outside.(*store.Store), learns: map[uuid.UUID]int{}}
	uploads := uploadSpy{Store: stores.Tel.(*store.Store), began: make(chan struct{}, 1)}
	stores.Outside, stores.Tel = work, uploads
	// Without block_root_key a hub drops a BlockKeyRequest before it asks the database anything.
	h := f.start(t, stores, time.Now, nil, func(d *hub.Deps) { d.BlockRootKey = secret.NewBytes(make([]byte, 32)) })
	a, b := h.agent(t, 1).control(t), h.agent(t, 2).control(t)
	b.keepBeating(t)

	// prompt sends a Heartbeat of node 1 and times it to the trackers.
	var last time.Time
	prompt := func() {
		t.Helper()
		last = time.Now()
		mark := a.beat()
		testwait.UntilEvery(t, 20*time.Second, 10*time.Millisecond, "a Heartbeat to reach the trackers", func() bool { return a.taken(mark) })
		if took := time.Since(last); took > time.Second {
			t.Errorf("a Heartbeat reached the trackers %v after it was sent", took)
		}
	}
	// learn is one address of tenant i, seen by the node that sends it.
	learn := func(i int, host byte) *hubv1.NodeMessage {
		src := [][]byte{{198, 51, 100, host}, {203, 0, 113, host}}[i]
		return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_LearnedIp{LearnedIp: &hubv1.LearnedIP{
			EndpointId: ids[i].Endpoint[:], SourceIp: src, Protocol: commonv1.Protocol_PROTOCOL_DOH, ObservedAt: time.Now().Unix(),
		}}}
	}

	// unblock asks, from a block page of tenant i, for a name to be let through; the seed holds a request for another name.
	unblock := func(i int) *hubv1.NodeMessage {
		return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_BlockUnblockRequest{BlockUnblockRequest: &hubv1.BlockUnblockRequest{
			EndpointId: ids[i].Endpoint[:], ProfileId: ids[i].Profile[:], QnameWire: []byte("\x07blocked\x07example\x00"), At: time.Now().Unix(),
		}}}
	}
	blockKey := func(i int) *hubv1.NodeMessage {
		return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_BlockKeyRequest{BlockKeyRequest: &hubv1.BlockKeyRequest{EndpointId: ids[i].Endpoint[:]}}}
	}

	release := f.lockTables(t, `ctrlz.authorized_ips, ctrlz.unblock_requests, ctrlz.block_roots`)
	stop, flooded := make(chan struct{}), make(chan struct{})
	go func() { // about 100 a second, five times what the hub admits for a node
		defer close(flooded)
		// The kinds go in turn, so the first three messages of node 1 that the hub works are one of each.
		for n := 0; ; n++ {
			select {
			case <-stop:
				return
			default:
			}
			i := rand.IntN(2)
			var m *hubv1.NodeMessage
			switch n % 3 {
			case 0:
				m = learn(i, byte(1+rand.IntN(4)))
			case 1:
				m = unblock(i)
			default:
				m = blockKey(i)
			}
			if a.say(m) != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var stopOnce sync.Once
	stopFlood := func() { stopOnce.Do(func() { close(stop); <-flooded }) }
	// A hub whose reader stalls leaves the flood in a Send that only the end of the stream releases.
	t.Cleanup(func() { a.cancel(); stopFlood() })

	prompt()
	// A blocked statement ends only at its timeout, so the second and third kind reach the database after the queue is full.
	testwait.UntilEvery(t, time.Minute, 20*time.Millisecond, "node 1's queue to be full and each kind of its work to be blocked", func() bool {
		if n := h.hub.Telemetry().Queued(nodeID(1)); n > hubtel.OutsideQueue {
			t.Fatalf("node 1's queue holds %d messages, more than %d", n, hubtel.OutsideQueue)
		}
		if time.Since(last) >= 5*time.Second {
			prompt()
		}
		var each bool
		work.read(func() { each = work.learns[nodeID(1)] > 0 && work.unblocks > 0 && work.blockKeyAsks > 0 })
		return each && h.hub.Telemetry().Stats()["drop_outside_full"] > 0
	})
	prompt()
	work.read(func() {
		if work.most != 1 {
			t.Errorf("%d statements of node 1's messages were open at one time, want 1", work.most)
		}
	})
	// The other node's message does not wait behind node 1's: one worker is all node 1 can hold.
	if err := b.say(learn(0, 200)); err != nil {
		t.Fatal(err)
	}
	testwait.Until(t, 5*time.Second, "node 2's message to be worked while node 1's work is blocked", func() bool {
		var n int
		work.read(func() { n = work.learns[nodeID(2)] })
		return n > 0
	})
	stopFlood()
	release()

	// Each tenant has its own addresses and none of the other's.
	testwait.UntilEvery(t, 30*time.Second, 200*time.Millisecond, "the queued addresses and unblock requests to be written once the tables are free", func() bool {
		for i, id := range ids {
			var own, other, filed, crossed int
			if err := f.db.Scan(ctx, `SELECT count(*) FILTER (WHERE endpoint_id = $2), count(*) FILTER (WHERE endpoint_id <> $2)
FROM ctrlz.unblock_requests WHERE tenant_id = $1 AND qname = 'blocked.example'`, []any{id.Tenant, id.Endpoint}, &filed, &crossed); err != nil {
				t.Fatal(err)
			}
			if crossed != 0 {
				t.Fatalf("tenant %d was given %d unblock requests of another Endpoint", i+1, crossed)
			}
			ranges := []string{"198.51.100.0/24", "203.0.113.0/24"}
			if err := f.db.Scan(ctx, `SELECT count(*) FILTER (WHERE cidr <<= $2::inet), count(*) FILTER (WHERE cidr <<= $3::inet)
FROM ctrlz.authorized_ips WHERE tenant_id = $1`, []any{id.Tenant, ranges[i], ranges[1-i]}, &own, &other); err != nil {
				t.Fatal(err)
			}
			if other != 0 {
				t.Fatalf("tenant %d was given %d addresses of the other tenant", i+1, other)
			}
			if own == 0 || filed != 1 {
				return false
			}
		}
		return true
	})

	// The same with node 1's upload handler stalled.
	release = f.lockTables(t, `ctrlz.free_dns_counter_batches`)
	up, err := a.a.client.UploadCounters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batch := &telemetryv1.CountersBatch{BatchId: 1, BucketStart: time.Now().Unix() / 300 * 300, Free: []*telemetryv1.FreeCounter{
		{Protocol: commonv1.Protocol_PROTOCOL_UDP, Outcome: telemetryv1.FreeOutcome_FREE_OUTCOME_ANSWERED, Count: 1},
	}}
	if err := up.Send(batch); err != nil {
		t.Fatal(err)
	}
	testwait.Receive(t, uploads.began, 10*time.Second, "the upload to reach the locked table")
	for range 3 {
		prompt()
	}
	release()
	if ack, err := up.Recv(); err != nil || ack.GetBatchId() != 1 || !ack.GetDurable() {
		t.Fatalf("the stalled upload was answered %v %v once the table was free", ack, err)
	}

	// Through all of it node 1 heard the hub's time.
	var times []time.Time
	for _, r := range a.messages() {
		if r.m.GetServerTime() != nil {
			times = append(times, r.at)
		}
	}
	if len(times) < 2 {
		t.Fatalf("node 1 got %d ServerTimes", len(times))
	}
	if g := gap(times, time.Now()); g > 11500*time.Millisecond {
		t.Errorf("node 1 waited %v for a ServerTime", g)
	}
}
