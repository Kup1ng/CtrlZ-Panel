package hub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"strconv"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// firstOfLog is the first entry of a log: 32 zero bytes of previous hash, and the membership of the fleet, as RestartLog writes it.
func firstOfLog(t *testing.T, seq uint64, pt *policyv1.PairTable) store.LogRow {
	t.Helper()
	e := &policyv1.ConfigEntry{Seq: seq, PrevHash: make([]byte, 32), Class: commonv1.EntryClass_ENTRY_CLASS_POLICY, CreatedAt: 1, PairTable: pt}
	b, err := wire.MarshalEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.DecodeEntry(b); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return store.LogRow{Seq: seq, Class: "policy", PrevHash: e.PrevHash, EntryHash: sum[:], Payload: b}
}

func (d *fakeDB) setLog(rows ...store.LogRow) {
	d.mu.Lock()
	d.log = rows
	d.mu.Unlock()
}

// node is one node's Control stream: it keeps its Heartbeats going and hands on the head notices.
type followingNode struct {
	heads chan uint64
}

func follow(ctx context.Context, t *testing.T, h *harness, e *enrolled) (followingNode, hubv1.NodeHubClient) {
	t.Helper()
	client := hubv1.NewNodeHubClient(h.dial(e.cert))
	beat := &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: &hubv1.Heartbeat{NodeTime: h.clk.Now().Unix(), NodeVersion: "1", BlobMajorMax: 1}}}
	var st grpc.BidiStreamingClient[hubv1.NodeMessage, hubv1.HubMessage]
	var first *hubv1.HubMessage
	// Until the hub has its start event, a stream is told to come back.
	for first == nil {
		if ctx.Err() != nil {
			t.Fatal("no Control stream was taken")
		}
		s, err := client.Control(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Send(beat)
		m, err := s.Recv()
		if err != nil {
			if code(err) != codes.Unavailable {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		st, first = s, m
	}
	// The harness's clock does not move, so this one Heartbeat stays fresh for the whole test.
	n := followingNode{heads: make(chan uint64, 32)}
	go func() {
		for m := first; ; {
			if hn := m.GetHeadNotice(); hn != nil {
				n.heads <- hn.Seq
			}
			var err error
			if m, err = st.Recv(); err != nil {
				return
			}
		}
	}()
	return n, client
}

func (n followingNode) next(t *testing.T, want uint64) {
	t.Helper()
	if got := testwait.Receive(t, n.heads, 10*time.Second, "a head notice"); got != want {
		t.Fatalf("head notice %d, want %d", got, want)
	}
}

// within waits for the hub to say state of its log.
func within(t *testing.T, h *harness, state string) {
	t.Helper()
	testwait.Until(t, 15*time.Second, "the hub's log state "+strconv.Quote(state), func() bool { return h.hub.LogState() == state })
}

// The default wiring over a restore (p4-nodes 5.5): a hub that starts on the emptied log says it is waiting, serves no head and
// commits no table. Once the compiler's new log is there, with no restart of the hub, both nodes are told its head, GetHead names
// it, and the failover table of the backup is kept with nothing withdrawn. A log that is restarted again under the running hub is
// taken up the same way, and one that goes back is refused.
func TestTheHubRecoversByItselfWhenTheLogIsRestarted(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	var fdb *fakeDB
	fail := &failDB{}
	mod := func(d *hub.Deps) {
		d.Next = nil
		d.Stores.Stream, d.Stores.Transfer, d.Stores.Lease = fdb, fdb, fdb
		d.Stores.View, d.Stores.Eval = fdb, fail
		d.PolicyKeyPEM = secret.NewBytes(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		d.ArtifactsDir = t.TempDir()
	}
	h := newHarnessMod(t, func(d *fakeDB) { fdb = d; d.restart = true }, mod)
	nodes := []*enrolled{h.enrol(), h.enrol()}

	pt := &policyv1.PairTable{}
	for i, e := range nodes {
		addr := []byte{93, 184, 216, byte(i + 1)}
		h.db.mu.Lock()
		spki := h.db.nodes[e.nodeID].spki
		h.db.mu.Unlock()
		pt.Nodes = append(pt.Nodes, &policyv1.NodeEntry{NodeId: e.nodeID[:], DnsIp: addr, ProxyIp: addr, SpkiSha256: spki, Slot: uint32(i + 1)})
	}
	pairID := make([]byte, 16)
	pairID[0] = 1
	pt.GlobalPairId = pairID
	pt.Pairs = []*policyv1.Pair{{PairId: pairID, Primary: nodes[0].nodeID[:], Fallback: nodes[1].nodeID[:]}}
	// pair_event_state comes back with the backup: the membership of before the restore.
	before := proto.Clone(pt).(*policyv1.PairTable)
	before.Version = 5
	b, err := proto.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	fail.mu.Lock()
	fail.version, fail.last = 5, b
	fail.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client := hubv1.NewNodeHubClient(h.dial(nodes[0].cert))
	// Six polls of the feed are three seconds, in which the failover loop would have ticked.
	testwait.Until(t, 20*time.Second, "six polls of the waiting feed", func() bool { return fdb.flagReadCount() >= 6 })
	if got := h.hub.LogState(); got != "waiting" {
		t.Fatalf("log state %q before the new log", got)
	}
	if _, err := client.GetHead(ctx, &hubv1.GetHeadRequest{}); code(err) != codes.Unavailable {
		t.Fatalf("GetHead before the new log: %v", err)
	}
	fail.mu.Lock()
	if fail.version != 5 {
		// Mutation: the failover loop runs on the empty view and keeps an empty table.
		t.Fatalf("a failover table was committed while the log was empty: version %d", fail.version)
	}
	fail.mu.Unlock()

	const first uint64 = 1_800_000_000_000
	fdb.setLog(firstOfLog(t, first, pt))
	fdb.setRestart(false)
	within(t, h, "")
	var follows []followingNode
	for _, e := range nodes {
		n, c := follow(ctx, t, h, e)
		n.next(t, first)
		follows = append(follows, n)
		env, err := c.GetHead(ctx, &hubv1.GetHeadRequest{})
		if err != nil {
			t.Fatalf("GetHead: %v", err) // Mutation: the hub still says the log is empty until it is restarted
		}
		var sh signv1.SignedHead
		if err := proto.Unmarshal(env.Payload, &sh); err != nil || sh.Seq != first {
			t.Fatalf("head %v %v", &sh, err)
		}
	}
	fail.mu.Lock()
	var now policyv1.PairTable
	if err := proto.Unmarshal(fail.last, &now); err != nil || len(now.Nodes) != 2 {
		t.Fatalf("the failover table has %d nodes: %v", len(now.Nodes), err)
	}
	for _, n := range now.Nodes {
		if n.DnsWithdrawn {
			t.Fatal("a node was withdrawn by the recovery")
		}
	}
	fail.mu.Unlock()

	// A second restart, under the running hub: the streams stay and are told the head of the newer log.
	const second = first + 3_600_000
	fdb.setRestart(true)
	fdb.setLog()
	within(t, h, "waiting")
	fdb.setLog(firstOfLog(t, second, pt))
	fdb.setRestart(false)
	within(t, h, "")
	// The new entry goes to the first node of the order; the other waits for its ack, as for any entry.
	var got uint64
	testwait.Until(t, 10*time.Second, "a node told the head of the newer log", func() bool {
		for _, n := range follows {
			if seq, ok := testwait.TryReceive(n.heads, time.Millisecond); ok {
				got = seq
				return true
			}
		}
		return false
	})
	if got != second {
		t.Fatalf("head notice %d, want %d", got, second)
	}

	// A log that goes back with no restart wanted is refused, and the health check says so.
	fdb.setLog(firstOfLog(t, first, pt))
	within(t, h, "stuck")
	for i, n := range follows {
		select {
		case got := <-n.heads:
			if got < second {
				t.Fatalf("node %d was told an older head %d", i, got)
			}
		default:
		}
	}
}
