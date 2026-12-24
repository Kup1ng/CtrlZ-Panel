package hub

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// I8-r1-1: the prober and the proxy monitor are reviewed apart and meet only in proberConfig. A prober whose proxy result goes nowhere
// would leave proxy_unreachable silent for a filtered PROXY_IP while every other test stays green, so this runs real rounds of the
// configuration the hub builds, with a dialer that fails everything, and expects the third down round to raise the alert for the node.
func TestTheProbersProxyResultsReachTheMonitorThatRaisesProxyUnreachable(t *testing.T) {
	var clk atomic.Int64
	clk.Store(time.Unix(1_800_000_000, 0).UnixNano())
	now := func() time.Time { return time.Unix(0, clk.Load()) }

	node := uuid.New()
	spki := bytes.Repeat([]byte{7}, 32)
	view := hubview.New()
	view.Apply(&policyv1.ConfigEntry{Seq: 1, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY, CreatedAt: now().Unix(),
		PairTable: &policyv1.PairTable{Nodes: []*policyv1.NodeEntry{{NodeId: node[:], SpkiSha256: spki}}}})

	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.example.ir"}}
	d := Deps{Stores: Stores{Control: zs}, Now: now}
	h := &Hub{view: view, trackers: hubctl.NewTrackers(now)}

	var mu sync.Mutex
	var raised []map[string]string
	raise := func(_ string, kind store.HubAlertKind, params map[string]string, _ func()) bool {
		mu.Lock()
		defer mu.Unlock()
		if kind == store.HubAlertProxyUnreachable {
			raised = append(raised, params)
		}
		return true
	}
	cfg := h.proberConfig(d, raise, func(store.HubAlertKind, string, func()) bool { return true })
	if cfg.ReportProxy == nil {
		t.Fatal("the prober has no proxy report")
	}
	// What the test replaces is the loop (Targets and Report need a ticking failover loop, covered in hubfail) and the zone roots; the
	// proxy report, the zone and the monitor are the hub's own.
	cfg.Targets = func() []hubprobe.Target {
		return []hubprobe.Target{{ID: node, Addr: netip.MustParseAddr("192.0.2.1"), ProxyAddr: netip.MustParseAddr("192.0.2.2")}}
	}
	cfg.Report = func(hubprobe.Result) {}
	cfg.Roots = nil
	cfg.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("filtered") }
	p := hubprobe.New(cfg)

	for i := 0; i < 3; i++ {
		mu.Lock()
		n := len(raised)
		mu.Unlock()
		if n != 0 {
			t.Fatalf("raised after %d rounds, the hub's state is still unknown", i)
		}
		p.Round(context.Background())
		clk.Add(int64(5 * time.Second))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(raised) != 1 || raised[0]["key"] != node.String() || raised[0]["node_id"] != node.String() {
		t.Fatalf("proxy_unreachable raised %v after three failed connects, want one for %s", raised, node)
	}
}

// The fault tests of SC 8a.10 serve a membership whose nodes have public addresses that are not ours, so both probers of the hub take
// Deps.ProbeDial: the one of the failover rounds and the one of the role check.
//
// Mutations it catches: either prober built without the hook, which connects to the network from a test.
func TestBothProbersDialThroughDepsProbeDial(t *testing.T) {
	refused := errors.New("test: no network")
	var dials atomic.Int32
	now := func() time.Time { return time.Unix(1_800_000_000, 0) }
	d := Deps{Now: now, ProbeDial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, refused
	}}
	h := &Hub{view: hubview.New(), trackers: hubctl.NewTrackers(now)}
	addr := netip.MustParseAddr("192.0.2.1")

	cfg := h.proberConfig(d, func(string, store.HubAlertKind, map[string]string, func()) bool { return true },
		func(store.HubAlertKind, string, func()) bool { return true })
	if cfg.Dial == nil {
		t.Fatal("the prober of the failover rounds dials the network itself")
	}
	if _, err := cfg.Dial(context.Background(), "tcp", "192.0.2.1:853"); !errors.Is(err, refused) {
		t.Errorf("the prober of the failover rounds does not dial through the hook: %v", err)
	}
	before := dials.Load()
	h.roleConfig(d).Probe.Role(context.Background(), addr, "dns.example.ir", "dns", addr)
	if got := dials.Load() - before; got != 1 {
		t.Errorf("the role query dialled through the hook %d times, want 1", got)
	}
}
