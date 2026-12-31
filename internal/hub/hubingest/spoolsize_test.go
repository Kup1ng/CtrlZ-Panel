package hubingest

import (
	"bytes"
	"crypto/ecdh"
	"math/rand/v2"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// What a counter window costs in the spool of a node (p5-analytics 11.6, "Counter spool of a node": 3 days without the hub inside
// 4 GiB; T-375). The files are the node's own form: the items sorted by key as the recorder sorts them, counters first, cut at the
// item limit, sealed by the shared Sealer and marshalled as the file that is written. The ids are random, which is what compresses
// worst; the one client id of an unlabelled device and the profiles a tenant's devices share repeat, as they do on a node.

const (
	// spoolCntCap is the agent's cap on the counter files (p5-analytics 4.5).
	spoolCntCap = 4 << 30
	// spoolWindows is the windows of 3 days without the hub: 6 of 5 minutes, then 30 minute ones (4.3).
	spoolWindows = 6 + 144
	// spoolNodeKeys is the counter keys a node holds in one window (4.3).
	spoolNodeKeys = 500_000
)

// spoolShape is who the keys of a window belong to.
type spoolShape struct {
	name string
	// endpoints of the window, the clients of each, and how many Endpoints share one profile.
	endpoints, clients, perProfile int
	// labelled gives each client an id of its own; without it every Endpoint counts under the one id of the label "default".
	labelled bool
	// actions is the keys of each client (blocked, then allowed); cats the category items of each Endpoint.
	actions, cats int
}

// spoolSizes is what an item of a shape takes: in the files, and a counter key before it is compressed.
type spoolSizes struct{ counter, category, plainCounter float64 }

// sealedPerItem seals the window of a shape as the node does and returns the bytes per item.
func sealedPerItem(t *testing.T, s *spool.Sealer, o *spool.Opener, sh spoolShape, seed uint64) (out spoolSizes) {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, 1))
	newID := func() []byte {
		b := make([]byte, 16)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	eps := make([][]byte, sh.endpoints)
	for i := range eps {
		eps[i] = newID()
	}
	slices.SortFunc(eps, bytes.Compare)
	profiles := make([][]byte, max(1, sh.endpoints/sh.perProfile))
	for i := range profiles {
		profiles[i] = newID()
	}
	def := newID()
	var counters []*telemetryv1.Counter
	var cats []*telemetryv1.CategoryCounter
	for i, ep := range eps {
		// The profiles are spread over the Endpoints, so a shared one comes again far away in the sorted order.
		prof := profiles[i%len(profiles)]
		ids := make([][]byte, sh.clients)
		for c := range ids {
			if ids[c] = def; sh.labelled {
				ids[c] = newID()
			}
		}
		slices.SortFunc(ids, bytes.Compare)
		for _, client := range ids {
			for _, a := range []commonv1.Action{commonv1.Action_ACTION_BLOCK, commonv1.Action_ACTION_BYPASS}[:sh.actions] {
				counters = append(counters, &telemetryv1.Counter{EndpointId: ep, ClientId: client, ProfileId: prof,
					Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: a, Count: 1 + rng.Uint64N(300)})
			}
		}
		for c := range sh.cats {
			cats = append(cats, &telemetryv1.CategoryCounter{EndpointId: ep, ProfileId: prof,
				Action: commonv1.Action(1 + c%2), TrafficCat: uint32(1 + c/2), Count: 1 + rng.Uint64N(300)})
		}
	}
	// file seals one batch as the node writes it and opens it again: what is measured is a file the hub takes, with every item in it.
	batch := uint64(0)
	file := func(rows *telemetryv1.CounterRows) float64 {
		batch++
		b, err := s.SealCounters(batch, 1800*1_000_000, wire.CounterWindowShort, rows)
		if err != nil {
			t.Fatalf("%s: %v", sh.name, err)
		}
		opened, err := o.OpenCounters(b)
		if err != nil {
			t.Fatalf("%s: %v", sh.name, err)
		}
		if opened.Items() != len(rows.Counters)+len(rows.Categories) {
			t.Fatalf("%s: a file of %d items opened with %d", sh.name, len(rows.Counters)+len(rows.Categories), opened.Items())
		}
		data, err := proto.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return float64(len(data))
	}
	var sum float64
	for part := range slices.Chunk(counters, wire.MaxCounterRowItems) {
		rows := &telemetryv1.CounterRows{Counters: part}
		sum += file(rows)
		out.plainCounter += float64(proto.Size(rows))
	}
	out.counter = sum / float64(len(counters))
	out.plainCounter /= float64(len(counters))
	sum = 0
	for part := range slices.Chunk(cats, wire.MaxCounterRowItems) {
		sum += file(&telemetryv1.CounterRows{Categories: part})
	}
	if len(cats) > 0 {
		out.category = sum / float64(len(cats))
	}
	return out
}

// TestTheSealedBytesOfACounterKeyFitThreeDaysInTheSpool measures what one counter key and one category item take in a node's spool
// and holds the arithmetic of 11.6 to it: with at most 100,000 devices on the node, a window of 500,000 keys fits its share of
// 4 GiB whatever the devices and their clients are called. It logs the figures the spec quotes, with what is left of the share for
// category items.
//
// Mutations: the Sealer stops compressing (plain_bytes_per_counter_key in the log is what a key would then take, over the bound in
// every shape); SealCounters or the file loses items (the opened file holds fewer than were sealed).
func TestTheSealedBytesOfACounterKeyFitThreeDaysInTheSpool(t *testing.T) {
	k, err := ecdh.X25519().NewPrivateKey(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	s, err := spool.NewSealer(k.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	o, err := spool.NewOpener(k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()

	const window = spoolCntCap / spoolWindows
	budget := float64(window) / spoolNodeKeys
	for _, sh := range []spoolShape{
		// A device that names no client: two keys (blocked, allowed), a profile shared by five devices, 16 category items.
		{name: "device", endpoints: 50_000, clients: 1, perProfile: 5, actions: 2, cats: 16},
		// A router with 25 named clients behind one Endpoint.
		{name: "router", endpoints: 4_000, clients: 25, perProfile: 1, labelled: true, actions: 2, cats: 16},
		// Every device names one client and has a profile of its own: 48 bytes of random ids for every two keys.
		{name: "own_ids", endpoints: 100_000, clients: 1, perProfile: 1, labelled: true, actions: 2},
		// The node's cap reached by the input's devices: 5 named clients each, every key with a client of its own.
		{name: "node_cap", endpoints: 100_000, clients: 5, perProfile: 1, labelled: true, actions: 1},
	} {
		got := sealedPerItem(t, s, o, sh, 7)
		left := max(0, window-int(got.counter*spoolNodeKeys))
		categories := 0.0
		if got.category > 0 {
			categories = float64(left) / got.category
		}
		t.Logf("LOAD spool shape=%s sealed_bytes_per_counter_key=%.1f plain_bytes_per_counter_key=%.1f sealed_bytes_per_category_item=%.1f window_budget_bytes=%d bytes_left_at_500000_keys=%d category_items_left=%.0f",
			sh.name, got.counter, got.plainCounter, got.category, window, left, categories)
		if got.counter > budget {
			t.Errorf("%s: a counter key takes %.1f bytes, over the %.1f that let %d keys a window stay 3 days in 4 GiB",
				sh.name, got.counter, budget, spoolNodeKeys)
		}
	}
}
