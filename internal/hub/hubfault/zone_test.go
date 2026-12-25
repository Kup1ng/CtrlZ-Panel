package hubfault_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The zone is four nodes, c1 to c4, with slots 1 to 4. The database holds the global pair (c1, c2), which catalogtest also seeds, and
// the pair (c3, c4): the rollout order is made from these (c2, c1, c3, c4). What the hub decides from is the PairTable of the log,
// which each test writes.
const nodeCount = 4

// nodeID is the id of node n, 1 to 4: the ids catalogtest gives its two nodes, and two more in the same form.
func nodeID(n int) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("00000000-0000-7000-8000-0000000000c%d", n))
}

// pairID is the id of the k-th pair of a membership, from 1.
func pairID(k int) []byte {
	id := uuid.MustParse(fmt.Sprintf("00000000-0000-7000-8000-0000000000d%d", k))
	return id[:]
}

// clock is a test clock the hub reads.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type zoneNode struct {
	id   uuid.UUID
	spki []byte
	cert tls.Certificate
}

// fleet is the database of one test with its zone, the keys the hub runs with and the log it serves.
type fleet struct {
	db    *testpg.DB
	now   time.Time // the moment the certificates were issued at
	nodes [nodeCount]zoneNode
	roots *x509.CertPool
	arts  string

	caPEM, caKeyPEM, hubKeyPEM, zoneKeyPEM, policyKeyPEM []byte

	seq     uint64
	lastSum []byte
	written []logged
	marks   atomic.Uint64 // tells one Heartbeat from another
}

// logged is an entry the test wrote to the log.
type logged struct {
	seq   uint64
	table *policyv1.PairTable
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyPEM(t *testing.T, k any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// newFleet makes the database and the zone of one test. With global, catalogtest's global rows are seeded first, for a test that
// then seeds tenants.
func newFleet(t *testing.T, global bool) *fleet {
	t.Helper()
	ctx := context.Background()
	f := &fleet{db: testpg.Need(t, cluster).NewDB(ctx, t), now: time.Now().UTC().Truncate(time.Second), roots: x509.NewCertPool(), arts: t.TempDir()}

	caKey := newKey(t)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Ctrl Z node CA"},
		NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	f.roots.AddCert(caCert)
	f.caPEM, f.caKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM(t, caKey)
	f.hubKeyPEM, f.zoneKeyPEM = keyPEM(t, newKey(t)), keyPEM(t, newKey(t))
	_, policy, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.policyKeyPEM = keyPEM(t, policy)
	ca, err := hubpki.LoadNodeCA(f.caKeyPEM, f.caPEM, f.now)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := f.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if global {
		if err := catalogtest.SeedGlobal(ctx, conn); err != nil {
			t.Fatal(err)
		}
	}
	for i := range f.nodes {
		key := newKey(t)
		id := nodeID(i + 1)
		issued, err := ca.IssueClient(&key.PublicKey, id, f.now)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := hubpki.SPKISHA256(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		f.nodes[i] = zoneNode{id: id, spki: spki, cert: tls.Certificate{Certificate: [][]byte{issued.DER}, PrivateKey: key}}
		if _, err := conn.Exec(ctx, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip, cert_serial, spki_sha256)
VALUES ($1, $2, $3, 'active', $4, $5, $6)
ON CONFLICT (id) DO UPDATE SET dns_advertised_ip = EXCLUDED.dns_advertised_ip, cert_serial = EXCLUDED.cert_serial, spki_sha256 = EXCLUDED.spki_sha256`,
			id, i+1, "node-"+strconv.Itoa(i+1), "93.184.216."+strconv.Itoa(11+i), issued.Serial, spki); err != nil {
			t.Fatal(err)
		}
	}
	for k, p := range [][2]int{{1, 2}, {3, 4}} {
		if _, err := conn.Exec(ctx, `INSERT INTO ctrlz.node_pairs (id, primary_node_id, fallback_node_id) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
			uuid.UUID(pairID(k+1)), nodeID(p[0]), nodeID(p[1])); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(ctx, `UPDATE ctrlz.public_settings SET global_pair_id = $1`, uuid.UUID(pairID(1))); err != nil {
		t.Fatal(err)
	}
	return f
}

// membership is the PairTable of the four nodes with these pairs, each a primary and a fallback by node number. The first pair is the
// global one.
func (f *fleet) membership(pairs ...[2]int) *policyv1.PairTable {
	pt := &policyv1.PairTable{GlobalPairId: pairID(1)}
	for i, n := range f.nodes {
		pt.Nodes = append(pt.Nodes, &policyv1.NodeEntry{
			NodeId: n.id[:], DnsIp: []byte{93, 184, 216, byte(11 + i)}, ProxyIp: []byte{93, 184, 216, byte(21 + i)}, SpkiSha256: n.spki, Slot: uint32(i + 1),
		})
	}
	for k, p := range pairs {
		a, b := nodeID(p[0]), nodeID(p[1])
		pt.Pairs = append(pt.Pairs, &policyv1.Pair{PairId: pairID(k + 1), Primary: a[:], Fallback: b[:]})
	}
	return pt
}

// revoked is pt with the SPKI of node n emptied, which is how a PairTable revokes a node (8a.4 Versions).
func revoked(pt *policyv1.PairTable, n int) *policyv1.PairTable {
	out := proto.Clone(pt).(*policyv1.PairTable)
	out.Nodes[n-1].SpkiSha256 = nil
	return out
}

// write appends an entry to the log with this membership (nil for none) and these Endpoint records, as the compiler does, with a
// snapshot row of it whose file says its seq.
func (f *fleet) write(t *testing.T, pt *policyv1.PairTable, endpoints ...*policyv1.EndpointRecord) uint64 {
	t.Helper()
	ctx := context.Background()
	prev := f.lastSum
	if prev == nil {
		prev = make([]byte, 32)
	}
	e := &policyv1.ConfigEntry{
		Seq: f.seq + 1, PrevHash: prev, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY, CreatedAt: f.now.Unix(), PairTable: pt, PutEndpoints: endpoints,
	}
	b, err := wire.MarshalEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.DecodeEntry(b); err != nil {
		t.Fatalf("the test wrote an entry that does not decode: %v", err)
	}
	sum := sha256.Sum256(b)

	snapshot := []byte("snapshot " + strconv.FormatUint(e.Seq, 10))
	ref := sha256.Sum256(snapshot)
	arts, err := compiler.NewDirArtifacts(f.arts)
	if err != nil {
		t.Fatal(err)
	}
	if err := arts.Put(ref[:], snapshot); err != nil {
		t.Fatal(err)
	}
	// The snapshot row first: a hub reads an entry only once it is in the log.
	if err := f.db.Exec(ctx, `INSERT INTO ctrlz.config_snapshot (seq, entry_hash, store_ref) VALUES ($1, $2, $3)`, int64(e.Seq), sum[:], hex.EncodeToString(ref[:])); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec(ctx, `INSERT INTO ctrlz.config_log (seq, class, prev_hash, entry_hash, payload) VALUES ($1, 'policy', $2, $3, $4)`, int64(e.Seq), prev, sum[:], b); err != nil {
		t.Fatal(err)
	}
	f.seq, f.lastSum = e.Seq, sum[:]
	f.written = append(f.written, logged{seq: e.Seq, table: pt})
	return e.Seq
}

// settled writes pair_event_state as an earlier hub left it: pt, signed. A hub that starts on it has no pair change to carry out.
func (f *fleet) settled(t *testing.T, pt *policyv1.PairTable) {
	t.Helper()
	last := proto.Clone(pt).(*policyv1.PairTable)
	last.Version = 5
	b, err := proto.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec(context.Background(), `UPDATE ctrlz.pair_event_state SET version = 5, last_table = $1`, b); err != nil {
		t.Fatal(err)
	}
}

// pools opens the hub's pools as the hub does, closed when the test ends.
func (f *fleet) pools(t *testing.T) *hub.Pools {
	t.Helper()
	p, err := hub.OpenPools(context.Background(), f.db.StoreConfig(store.RoleHub))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// hubLog keeps what the hub logged, printed only when the test failed.
type hubLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *hubLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buf.Len() < 64<<10 {
		l.buf.Write(p)
	}
	return len(p), nil
}

// running is a hub that serves on a loopback port.
type running struct {
	f    *fleet
	hub  *hub.Hub
	addr string
	now  func() time.Time
	stop func()
}

// noNetwork is the dial of the hub's probers in these tests: it fails at once. The nodes' addresses are public ones that belong to
// somebody else, and no test may connect to them or depend on whether the runner can.
func noNetwork(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("test: the fault tests open no connection to a node")
}

// start builds the hub over these stores and serves it until the test ends or stop is called. Its zone has no domain, which does not
// stop the probing: the hub then probes through the placeholder zone, and its role check asks every node too. Every one of those
// dials fails (noNetwork), so each node is probe down; a test that needs a node probe up drives the loop itself. Each tune changes
// what the hub is built from.
func (f *fleet) start(t *testing.T, stores hub.Stores, now func() time.Time, hook func(uuid.UUID, *hubv1.HubMessage), tune ...func(*hub.Deps)) *running {
	t.Helper()
	logs := &hubLog{}
	deps := hub.Deps{
		Stores: stores, Now: now, Log: slog.New(slog.NewTextHandler(logs, nil)),
		NodeCAKeyPEM: secret.NewBytes(f.caKeyPEM), NodeCAPEM: f.caPEM, HubKeyPEM: secret.NewBytes(f.hubKeyPEM), ZoneKeyPEM: secret.NewBytes(f.zoneKeyPEM), PolicyKeyPEM: secret.NewBytes(f.policyKeyPEM),
		HubHost: "localhost,127.0.0.1", ArtifactsDir: f.arts, WriterHook: hook, ProbeDial: noNetwork,
	}
	for _, change := range tune {
		change(&deps)
	}
	h, err := hub.Build(context.Background(), deps)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, ln) }()
	var once sync.Once
	r := &running{f: f, hub: h, addr: ln.Addr().String(), now: now}
	r.stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("the hub ended with %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Error("the hub did not stop")
			}
		})
	}
	t.Cleanup(func() {
		r.stop()
		if t.Failed() {
			logs.mu.Lock()
			defer logs.mu.Unlock()
			t.Logf("the hub logged:\n%s", logs.buf.String())
		}
	})
	return r
}

func (r *running) tlsConfig(n int) *tls.Config {
	return &tls.Config{RootCAs: r.f.roots, ServerName: "localhost", MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{r.f.nodes[n-1].cert}}
}

// agent is a node as the hub meets one: its certificate on a connection of its own.
type agent struct {
	r      *running
	n      int
	id     uuid.UUID
	client hubv1.NodeHubClient
}

func (r *running) agent(t *testing.T, n int) *agent {
	t.Helper()
	cc, err := grpc.NewClient("passthrough:///"+r.addr, grpc.WithTransportCredentials(credentials.NewTLS(r.tlsConfig(n))))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return &agent{r: r, n: n, id: nodeID(n), client: hubv1.NewNodeHubClient(cc)}
}

// fetch reads every log entry the hub serves this node and returns the last seq, 0 when it serves none.
func (a *agent) fetch(ctx context.Context) (last uint64, err error) {
	s, err := a.client.FetchEntries(ctx, &hubv1.FetchEntriesRequest{})
	if err != nil {
		return 0, err
	}
	for {
		e, err := s.Recv()
		if errors.Is(err, io.EOF) {
			return last, nil
		}
		if err != nil {
			return last, err
		}
		last = e.GetSeq()
	}
}

// snapshot is the seq of the snapshot the hub serves this node.
func (a *agent) snapshot(ctx context.Context) (uint64, error) {
	s, err := a.client.GetSnapshot(ctx, &hubv1.GetSnapshotRequest{})
	if err != nil {
		return 0, err
	}
	var data []byte
	for {
		c, err := s.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, err
		}
		data = append(data, c.GetData()...)
	}
	return strconv.ParseUint(strings.TrimPrefix(string(data), "snapshot "), 10, 64)
}

// head is the seq of the head the hub returns this node.
func (a *agent) head(ctx context.Context) (uint64, error) {
	env, err := a.client.GetHead(ctx, &hubv1.GetHeadRequest{})
	if err != nil {
		return 0, err
	}
	var h signv1.SignedHead
	if err := proto.Unmarshal(env.GetPayload(), &h); err != nil {
		return 0, err
	}
	return h.GetSeq(), nil
}

type received struct {
	m  *hubv1.HubMessage
	at time.Time
}

// control is one Control stream of a node: it keeps what the hub sent and, when asked, goes on sending Heartbeats.
type control struct {
	a      *agent
	st     grpc.BidiStreamingClient[hubv1.NodeMessage, hubv1.HubMessage]
	cancel context.CancelFunc

	send sync.Mutex // a gRPC stream takes one Send at a time

	mu    sync.Mutex
	got   []received
	ended error
}

// open opens a Control stream and reads it. It does not wait for the hub to take it.
func (a *agent) open(t *testing.T) *control {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	st, err := a.client.Control(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	c := &control{a: a, st: st, cancel: cancel}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			m, err := st.Recv()
			c.mu.Lock()
			if err != nil {
				c.ended = err
				c.mu.Unlock()
				return
			}
			c.got = append(c.got, received{m: m, at: time.Now()})
			c.mu.Unlock()
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	return c
}

// failure is what ended the stream, nil while it is open.
func (c *control) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ended
}

func (c *control) messages() []received {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]received(nil), c.got...)
}

func (c *control) say(m *hubv1.NodeMessage) error {
	c.send.Lock()
	defer c.send.Unlock()
	return c.st.Send(m)
}

// heartbeat is a Heartbeat that its mark tells from every other one.
func (f *fleet) heartbeat(now func() time.Time) (*hubv1.Heartbeat, string) {
	mark := "m" + strconv.FormatUint(f.marks.Add(1), 10)
	return &hubv1.Heartbeat{NodeTime: now().Unix(), NodeVersion: mark, BlobMajorMax: 1}, mark
}

// beat sends a Heartbeat and returns its mark. A send that fails shows as the stream's failure.
func (c *control) beat() string {
	hb, mark := c.a.r.f.heartbeat(c.a.r.now)
	_ = c.say(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb}})
	return mark
}

// taken says whether the hub's trackers hold the Heartbeat with this mark, which only the reader of an admitted stream gives them.
func (c *control) taken(mark string) bool {
	hb, _, ok := c.a.r.hub.Trackers().Latest(c.a.id)
	return ok && hb.GetNodeVersion() == mark
}

// keepBeating sends a Heartbeat every 5 s, as an agent does, until the test ends.
func (c *control) keepBeating(t *testing.T) {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			for range 50 {
				select {
				case <-stop:
					return
				default:
				}
				time.Sleep(100 * time.Millisecond)
			}
			c.beat()
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
}

// control opens the node's Control stream and returns once the hub has taken it, trying again while the hub says it is not ready
// (before its start event).
func (a *agent) control(t *testing.T) *control {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		c := a.open(t)
		mark := c.beat()
		testwait.Until(t, 20*time.Second, "the hub to take or refuse a Control stream", func() bool { return c.taken(mark) || c.failure() != nil })
		if c.taken(mark) {
			return c
		}
		if err := c.failure(); status.Code(err) != codes.Unavailable || ctx.Err() != nil {
			t.Fatalf("node %d got no Control stream: %v", a.n, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// exhaust holds take connections of a pool inside open transactions until release is closed, as work of the hub that does not end
// would, and checks the pool has none left, so a test that passes has really met it full. take is the pool's size less what the
// test already holds of it.
func exhaust(t *testing.T, name string, st *store.Store, take int, release <-chan struct{}, wg *sync.WaitGroup) {
	t.Helper()
	in := make(chan struct{}, take)
	for range take {
		wg.Add(1)
		go func() {
			defer wg.Done()
			held := false
			// A pass of the hub may have the connection for a moment: ask again until it is this test's.
			for !held {
				_ = st.WithGlobal(context.Background(), store.TxOpts{ReadOnly: true}, func(store.GlobalTx) error {
					held = true
					in <- struct{}{}
					<-release
					return nil
				})
				select {
				case <-release:
					return
				default:
				}
			}
		}()
	}
	for range take {
		testwait.Receive(t, in, 10*time.Second, "a connection of the "+name+" pool to be held")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := st.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(store.GlobalTx) error { return nil }); err == nil {
		t.Fatalf("the %s pool still has a free connection", name)
	}
}

// wiredPool is a pool a field of hub.Stores leads to, with the size OpenPools gave it.
type wiredPool struct {
	name string // the first field of Stores that leads to it
	st   *store.Store
	size int
}

// otherPools is every pool that a field of s other than own leads to, each once. It reads the wiring and not the fields of Pools, so
// a field wired to the wrong pool is held busy as that field's work would hold it, and a field added later is covered without an edit
// here. It fails the test when another field leads to the pool of own: that work then has no connections to itself. Every field of s
// is a *store.Store when it returns.
func otherPools(t *testing.T, p *hub.Pools, s hub.Stores, own string) (others []wiredPool) {
	t.Helper()
	sizes := map[*store.Store]int{
		p.L3: hub.PoolL3, p.L4: hub.PoolL4, p.Transfer: hub.PoolTransfer, p.Lease: hub.PoolLease, p.Telemetry: hub.PoolTelemetry,
		p.Outside: hub.PoolOutside, p.Control: hub.PoolControl, p.Enrollment: hub.PoolEnrollment, p.Ingest: hub.PoolIngest,
		p.DomainTest: hub.PoolDomainTest,
	}
	v := reflect.ValueOf(s)
	ownPool, ok := v.FieldByName(own).Interface().(*store.Store)
	if !ok {
		t.Fatalf("Stores.%s is not a pool", own)
	}
	var shared []string
	seen := map[*store.Store]bool{}
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		st, ok := v.Field(i).Interface().(*store.Store)
		if !ok || sizes[st] == 0 {
			t.Fatalf("Stores.%s is not one of the hub's pools", name)
		}
		switch {
		case name == own:
		case st == ownPool:
			shared = append(shared, name)
		case !seen[st]:
			seen[st] = true
			others = append(others, wiredPool{name: name, st: st, size: sizes[st]})
		}
	}
	if len(shared) != 0 {
		t.Fatalf("Stores.%s shares its pool with Stores.%s", own, strings.Join(shared, ", Stores."))
	}
	return others
}
