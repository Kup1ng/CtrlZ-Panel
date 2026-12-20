package hubingest

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// forgeSeal seals a frame the way a node does but with whatever the hostile node wants inside it: the hub's public key is public, so a
// hostile node can build any ciphertext that opens. It is spool.sealFrame, which is not exported, written out here with the same
// primitives (P5 3.2 item 8: HPKE base mode, SHA-256 KDF, AES-256-GCM).
func forgeSeal(t *testing.T, priv []byte, info string, aad, frame []byte) (enc, sealed []byte) {
	t.Helper()
	pub, err := spool.PublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := hpke.NewDHKEMPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	enc, snd, err := hpke.NewSender(hk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err = snd.Seal(aad, frame)
	if err != nil {
		t.Fatal(err)
	}
	return enc, sealed
}

func zstdOf(t *testing.T, plain []byte) []byte {
	t.Helper()
	e, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	return e.EncodeAll(plain, nil)
}

func logAADOf(id uint64, count uint32) []byte {
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(nil, id), count)
}

func counterAADOf(id uint64, start int64, window uint32) []byte {
	b := binary.BigEndian.AppendUint64(nil, id)
	b = binary.BigEndian.AppendUint64(b, uint64(start))
	return binary.BigEndian.AppendUint32(b, window)
}

// TestAHostileNodeCostsOnlyItsOwnRowsAndTheHonestNodesRowsAreStoredExactly is P5 11.5 item 5 at the hub, with the pieces of the item a
// test can make: every forged envelope and every forged ciphertext of the list, a flood on the intake and a hostile counter file, all
// sent by one node that shares a tenant with an honest one. What must hold: no row of a foreign Endpoint, the honest node's rows are all
// stored once, the hostile node's own valid rows are stored once, the hub neither dies nor refuses the honest node, and the alert for
// refused batches is one in the hour and not one per batch.
func TestAHostileNodeCostsOnlyItsOwnRowsAndTheHonestNodesRowsAreStoredExactly(t *testing.T) {
	w := newWorld(t, nil)
	honest, hostile := node1, node2
	w.view.pair[epA] = []uuid.UUID{honest, hostile}
	// The hostile node is in no pair for epB (tenant B's Endpoint), as a node outside the Endpoint's pair is.
	w.view.pair[epB] = []uuid.UUID{honest}

	var honestRows int
	for i := uint64(1); i <= 3; i++ {
		rows := make([]*telemetryv1.LogRow, 40)
		for j := range rows {
			rows[j] = w.row(epA, ago(w, time.Minute), nil)
		}
		honestRows += len(rows)
		if a := w.sendLogs(honest, w.logBatch(i, rows...)); !a.Durable {
			t.Fatalf("the honest batch %d: %+v", i, a)
		}
	}
	honestStart := (w.clk.now().Unix() - 900) / 300 * 300
	if a := w.sendCounters(honest, w.counterBatch(1, honestStart, 300, counterRows(epA))); !a.Durable {
		t.Fatalf("the honest counters: %+v", a)
	}

	// 1. The hostile node's own valid rows, sent twice under one id: stored once.
	own := w.logBatch(1, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, 2*time.Minute), nil))
	first := w.sendLogs(hostile, own)
	again := w.sendLogs(hostile, own)
	if !first.Durable || !again.Durable {
		t.Fatalf("a valid batch and its resend: %+v %+v", first, again)
	}
	// 2. Rows for the honest node's other tenant, in a valid seal: refused at judging, never stored.
	if a := w.sendLogs(hostile, w.logBatch(2, w.row(epB, ago(w, time.Minute), nil))); !a.Durable {
		t.Fatalf("rows of a foreign Endpoint are stored sealed and refused when they are opened: %+v", a)
	}
	// 3. A flipped byte of the ciphertext, and a count that is not the one the batch was sealed with (the count is in the header that
	// the seal covers).
	flipped := w.logBatch(3, w.row(epA, ago(w, time.Minute), nil))
	flipped.Sealed[len(flipped.Sealed)-1] ^= 0xff
	w.sendLogs(hostile, flipped)
	miscount := w.logBatch(4, w.row(epA, ago(w, time.Minute), nil))
	miscount.Count = 2
	w.sendLogs(hostile, miscount)
	// 4. A 32 MiB zstd bomb that is a few hundred bytes sealed, and a plaintext of 2,000,000 empty rows in 4 MiB.
	for i, plain := range [][]byte{make([]byte, 32<<20), make([]byte, 0)} {
		if i == 1 {
			// field 1, length 0: three bytes would be one empty row; two million of them are 6 MB of plaintext.
			one := []byte{0x0a, 0x00}
			for len(plain) < 4<<20 {
				plain = append(plain, one...)
			}
		}
		id := uint64(10 + i)
		enc, sealed := forgeSeal(t, w.priv, spool.InfoLogs, logAADOf(id, 1), zstdOf(t, plain))
		if len(sealed) > 1<<20 {
			t.Fatalf("forged batch %d is %d bytes: not a bomb", i, len(sealed))
		}
		w.sendLogs(hostile, &telemetryv1.LogBatch{BatchId: id, Count: 1, EphemeralPub: enc, Sealed: sealed})
	}
	// 5. A count past the cap is refused at the door, not stored.
	over := w.logBatch(20, w.row(epA, ago(w, time.Minute), nil))
	over.Count = wire.MaxLogRowsPerBatch + 1
	if a := w.sendLogs(hostile, over); a.Durable || a.Refused != telemetryv1.AckRefusal_ACK_REFUSAL_INVALID {
		t.Fatalf("20,001 rows: %+v", a)
	}
	// 6. Rows of every bad time in one valid seal. (A row of a foreign tenant among good ones is the refusal test of ingest_test.go.)
	w.sendLogs(hostile, w.logBatch(21,
		w.row(epA, ago(w, 400*24*time.Hour), nil), w.row(epA, w.clk.now().Add(400*24*time.Hour), nil), w.row(epA, w.clk.now().Add(-time.Hour*24*40), nil)))
	// 7. Counter files: counts of 2^64 - 1, and a lost window 400 days old. Both go through the same validators the hub's telemetry
	// handler runs first, so a refused one is not appended and an accepted one is judged when it is read.
	hugeStart := (w.clk.now().Unix() - 600) / 300 * 300
	huge := counterRows(epA)
	huge.Counters[0].Count = math.MaxUint64
	plain, err := proto.MarshalOptions{Deterministic: true}.Marshal(huge)
	if err != nil {
		t.Fatal(err)
	}
	enc, sealed := forgeSeal(t, w.priv, spool.InfoCounters, counterAADOf(30, hugeStart, 300), zstdOf(t, plain))
	forged := &telemetryv1.CountersBatch{BatchId: 30, BucketStart: hugeStart, Window: 300, EphemeralPub: enc, Sealed: sealed}
	if wire.ValidateCountersBatch(forged, w.clk.now().Unix()) != nil {
		t.Fatal("the envelope of the forged counters is valid: the test is about what is inside")
	}
	if a := w.sendCounters(hostile, forged); !a.Durable {
		t.Fatalf("a sealed counters batch is stored and judged when read: %+v", a)
	}
	oldLost := &telemetryv1.CountersBatch{BatchId: 31, BucketStart: (w.clk.now().Unix() - 400*86400) / 1800 * 1800, Window: 1800, Lost: true}
	if wire.ValidateCountersBatch(oldLost, w.clk.now().Unix()) == nil {
		t.Fatal("a lost window 400 days old passes the envelope check: it would write 9,600 gaps from one message")
	}
	// It is also handed to the hub, as a node with no validator in front of it would: whatever the intake does with it, the judge may
	// not turn it into a gap for each 5-minute bucket of 400 days (checked with the gap count at the end).
	w.sendCounters(hostile, oldLost)
	// 8. The flood: a full-speed run of one-row batches, all for the foreign Endpoint. The node's own limiters answer RATE, and what gets
	// in costs only the hostile node's own WAL.
	rate, durable := 0, 0
	for i := uint64(100); i < 400; i++ {
		a := w.sendLogs(hostile, w.logBatch(i, w.row(epB, ago(w, time.Minute), nil)))
		switch {
		case a.Refused == telemetryv1.AckRefusal_ACK_REFUSAL_RATE:
			rate++
		case a.Durable:
			durable++
		}
	}
	if rate == 0 {
		t.Fatalf("300 batches in one instant met no RATE (%d durable)", durable)
	}
	// The honest node is answered at the same moment as the flood, on its own limiter and its own WAL.
	if a := w.sendLogs(honest, w.logBatch(50, w.row(epA, ago(w, time.Minute), nil))); !a.Durable {
		t.Fatalf("the honest node during the flood: %+v", a)
	}
	honestRows++

	w.step(streamLogs)
	w.step(streamCounters)

	var fromHonest, fromHostile int
	for _, r := range w.sink.raws() {
		if r.endpoint != epA || r.tenant != tenA {
			t.Fatalf("a row of endpoint %s tenant %s was stored: only tenant A's Endpoint is in this world's pairs of the hostile node", r.endpoint, r.tenant)
		}
		switch r.node {
		case honest:
			fromHonest++
		case hostile:
			fromHostile++
		}
	}
	if fromHonest != honestRows {
		t.Errorf("the honest node's %d rows are %d in ClickHouse", honestRows, fromHonest)
	}
	if fromHostile != 2 {
		t.Errorf("the hostile node's two valid rows are %d (a resend must not store them twice, a forged batch must store none)", fromHostile)
	}
	for _, c := range w.sink.counts() {
		if c.queries > 1<<32 {
			t.Fatalf("a count of %d was stored from a hostile file", c.queries)
		}
		if c.node == hostile {
			t.Fatalf("a count row of the hostile node was stored: %+v", c)
		}
	}
	var honestCounts uint64
	for _, c := range w.sink.counts() {
		honestCounts += c.queries
	}
	if honestCounts != 5+2 {
		t.Errorf("the honest node's counters are %d, want 7", honestCounts)
	}
	for _, g := range w.db.gaps {
		if g.node == honest {
			t.Errorf("the honest node got gaps: %+v", g)
		}
	}
	if w.db.gapBuckets() == 0 {
		t.Error("the forged counter file left no gap: the window it stood for would show as covered")
	}
	// The forged file stands for one window and the lost marker 400 days old for none: far under the 9,600 buckets its window would be.
	if n := w.db.gapBuckets(); n > 10 {
		t.Errorf("%d gap buckets after the hostile counter files: the lost window 400 days old was written as gaps", n)
	}
	// One alert an hour for the refused batches of one node, however many there were.
	w.amu.Lock()
	refusedAlerts := 0
	for _, k := range w.alert {
		if k == store.HubAlertLogBatchRefused {
			refusedAlerts++
		}
	}
	w.amu.Unlock()
	if refusedAlerts != 1 {
		t.Errorf("%d alerts for the refused batches of one node in one hour, want 1", refusedAlerts)
	}
	// The hub is alive and still takes batches from both.
	if a := w.sendLogs(hostile, w.logBatch(900, w.row(epA, ago(w, time.Minute), nil))); a == nil {
		t.Fatal("no answer")
	}
}

// TestAWALThatCannotStartASegmentRefusesWithFULLAndTakesTheResendOnceItCan is P5 11.5 item 4 for the WAL volume, with the cause that a
// test can make on any system: the next segment's name is taken, which fails the create the way a full inode table or a read-only remount
// does. The stated side (this node's WAL) stops and alerts, what was acknowledged is still read, another node's WAL is not touched, and
// the node's resend of the refused batch is accepted as soon as the cause is gone, with no restart. A full byte count of a disk is a
// device the server run makes (not_done of the package report).
func TestAWALThatCannotStartASegmentRefusesWithFULLAndTakesTheResendOnceItCan(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.SegmentBytes = 1 }) // every append after the first needs a new segment
	w.view.pair[epA] = []uuid.UUID{node1, node2}
	if a := w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil))); !a.Durable {
		t.Fatalf("the first batch: %+v", a)
	}
	blocker := filepath.Join(w.in.logs.root, node1.String(), "000000000002.seg")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	second := w.logBatch(2, w.row(epA, ago(w, 2*time.Minute), nil))
	if a := w.sendLogs(node1, second); a.Durable || a.Refused != telemetryv1.AckRefusal_ACK_REFUSAL_FULL {
		t.Fatalf("a batch the WAL could not take: %+v", a)
	}
	if !w.alerted(store.HubAlertWALFull) || w.in.Stats()["wal_append_failed"] != 1 {
		t.Fatalf("no alert or no count for the failed append: %v", w.in.Stats())
	}
	if a := w.sendLogs(node2, w.logBatch(3, w.row(epA, ago(w, time.Minute), nil))); !a.Durable {
		t.Fatalf("another node's WAL is on another directory: %+v", a)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if a := w.sendLogs(node1, second); !a.Durable {
		t.Fatalf("the resend after the cause is gone: %+v", a)
	}
	w.step(streamLogs)
	counts := map[uuid.UUID]int{}
	for _, r := range w.sink.raws() {
		counts[r.node]++
	}
	if counts[node1] != 2 || counts[node2] != 1 {
		t.Fatalf("rows by node %v: the acknowledged batch, the resent one and the other node's are 2 and 1", counts)
	}
}
