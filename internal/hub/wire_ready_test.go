package hub_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubingest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtel"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// quietTel is a telemetry pool that takes what the loops of the hub write without an upload of their own. Anything else it is asked
// panics on the nil interface, which the test would see as a lost answer.
type quietTel struct{ hubtel.TelemetryStore }

func (quietTel) HubAlert(context.Context, string, store.HubAlertKind, map[string]string) error {
	return nil
}
func (quietTel) HubCoverageCheck(context.Context, time.Time) error     { return nil }
func (quietTel) HubCutRows(context.Context) ([]store.HubCutRow, error) { return nil, nil }

// The pass of the cut Endpoints ends alerts on every look, so it asks this even with no row.
func (quietTel) HubCutAlertsClose(context.Context) (int, error) { return 0, nil }

// gapStore is the ingest pool. Its maps are read only once the test has its node, since the writer drops what a node outside the maps
// sent and reads them again only after 30 s.
type gapStore struct {
	known chan uuid.UUID
	read  chan struct{}

	mu   sync.Mutex
	gaps []uuid.UUID
}

func (s *gapStore) HubIngestMaps(ctx context.Context) (store.HubIngestMapsRows, error) {
	select {
	case id := <-s.known:
		defer close(s.read)
		return store.HubIngestMapsRows{Nodes: []store.HubIngestNode{{ID: id, Status: "active"}}}, nil
	case <-ctx.Done():
		return store.HubIngestMapsRows{}, ctx.Err()
	}
}

func (s *gapStore) HubIngestStateWrite(context.Context, string, store.HubIngestState) error {
	return nil
}

func (s *gapStore) HubGapsAdd(_ context.Context, node uuid.UUID, _ []time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gaps = append(s.gaps, node)
	return nil
}

// No row is stored here, so no day is ever cut.
func (s *gapStore) HubLogCutsAdd(context.Context, []store.HubLogCut) error { return nil }
func (s *gapStore) HubLogCutsSweep(context.Context, int) (int, error)      { return 0, nil }

func (s *gapStore) marked() []uuid.UUID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uuid.UUID(nil), s.gaps...)
}

// readySink is a ClickHouse that is migrated and has room. Nothing here is ever inserted: what is sent is a lost marker and a row of
// no Endpoint.
type readySink struct{ hubingest.Sink }

func (readySink) SchemaVersion(context.Context) (int64, error) {
	return hubingest.SchemaVersionNeeded, nil
}
func (readySink) DiskFreePct(context.Context) (int, error) { return 90, nil }
func (readySink) IsDataError(error) bool                   { return false }

// The default wiring gives the view's readiness to both halves that would lose data behind a durable Ack (p4-nodes 5.5,
// p5-analytics 5.4): the activity reports are refused and the ingest judges nothing while the log waits for its restart, and both go
// on once it is written.
func TestTheDefaultWiringHoldsUploadsBackUntilTheLogIsThere(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	spoolKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spoolDER, err := x509.MarshalPKCS8PrivateKey(spoolKey)
	if err != nil {
		t.Fatal(err)
	}
	ing := &gapStore{known: make(chan uuid.UUID, 1), read: make(chan struct{})}
	var fdb *fakeDB
	fail := &failDB{}
	h := newHarnessMod(t, func(d *fakeDB) { fdb = d; d.restart = true }, func(d *hub.Deps) {
		d.Next = nil
		d.Stores.Stream, d.Stores.Transfer, d.Stores.Lease = fdb, fdb, fdb
		d.Stores.View, d.Stores.Eval = fdb, fail
		d.Stores.Tel, d.Stores.Ingest = quietTel{}, ing
		d.PolicyKeyPEM = secret.NewBytes(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		d.ArtifactsDir = t.TempDir()
		d.Ingest = &hub.IngestDeps{
			Dir: t.TempDir(), SpoolKeyPEM: secret.NewBytes(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: spoolDER})), Sink: readySink{},
		}
	})
	nodes := []*enrolled{h.enrol(), h.enrol()}
	node := nodes[0].nodeID
	ing.known <- node
	testwait.Receive(t, ing.read, 10*time.Second, "the first read of the maps")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := hubv1.NewNodeHubClient(h.dial(nodes[0].cert))
	testwait.Until(t, 20*time.Second, "polls of the waiting feed", func() bool { return fdb.flagReadCount() >= 2 })

	activity := func(id uint64) (*telemetryv1.Ack, error) {
		s, err := client.ReportActivity(ctx)
		if err != nil {
			return nil, err
		}
		_ = s.Send(&telemetryv1.ActivityBatch{BatchId: id})
		return s.Recv()
	}
	if a, err := activity(1); code(err) != codes.Unavailable || !strings.Contains(status.Convert(err).Message(), "configuration log") {
		t.Fatalf("activity before the log: %v %v", a, err) // Mutation: node.go does not set hubtel's Ready.
	}

	sealer, err := spool.NewSealer(spoolKey.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ep := uuid.New()
	logs, err := sealer.SealLogs(1, []*telemetryv1.LogRow{{
		Ts: h.clk.Now().Add(-time.Hour).Unix(), EndpointId: ep[:], QnameWire: []byte("\x07example\x03com\x00"), Qtype: 1,
		Action: commonv1.Action_ACTION_BLOCK, DecisionStage: commonv1.Stage_STAGE_FILTER, DecisionRef: []byte("filter:7"),
		Protocol: commonv1.Protocol_PROTOCOL_DOH, SourceIp: []byte{192, 0, 2, 9}, SourceCountry: "de", TrafficCat: 5,
	}})
	if err != nil {
		t.Fatal(err)
	}
	up, err := client.UploadLogs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := up.Send(logs); err != nil {
		t.Fatal(err)
	}
	if a, err := up.Recv(); err != nil || !a.Durable {
		t.Fatalf("a log batch before the log: %v %v", a, err)
	}
	counters, err := client.UploadCounters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	start := (h.clk.Now().Unix() - 900) / 300 * 300
	if err := counters.Send(&telemetryv1.CountersBatch{BatchId: 2, BucketStart: start, Window: 300, Lost: true}); err != nil {
		t.Fatal(err)
	}
	if a, err := counters.Recv(); err != nil || !a.Durable {
		t.Fatalf("a lost window before the log: %v %v", a, err)
	}
	// The writer is woken by the append and looks every 500 ms. Judged now, the marker would be dropped by the empty view for good.
	if testwait.Holds(2*time.Second, 100*time.Millisecond, func() bool { return len(ing.marked()) > 0 }) {
		t.Fatalf("judged before the log: %v", ing.marked())
	}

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
	fdb.setLog(firstOfLog(t, 1_800_000_000_000, pt))
	fdb.setRestart(false)
	within(t, h, "")

	// Mutation: ingestwire.go does not set the ingest's Ready, so the marker was consumed above and no gap ever comes.
	testwait.Until(t, 15*time.Second, "the gap of the kept marker", func() bool { return len(ing.marked()) > 0 })
	if got := ing.marked(); got[0] != node {
		t.Fatalf("gaps of %v", got)
	}
	if a, err := activity(3); err != nil || !a.Durable {
		t.Fatalf("activity after the log: %v %v", a, err) // Mutation: the gate stays shut.
	}
}
