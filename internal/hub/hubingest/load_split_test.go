package hubingest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// What the nodes of a load run send, made apart from the hub that takes it (P5 11.6, the hub's memory apart from the generator). The
// generator can run in the test process, or in a child of it (CTRLZ_LOAD_SPLIT=1): then the test process holds what the hub holds,
// and its peak resident memory is the hub's own figure. The child gets the spool public key only, which seals and cannot open.

// loadPlan is what the generator is told.
type loadPlan struct {
	Seed                                  int64
	Rows, Names, Nodes, Window, BatchRows int
	Clients, BlockPct                     int
	Endpoints                             []uuid.UUID
	PublicKey                             []byte
}

// loadFrame is one batch of a node: a sealed log batch with the rows it holds, or a sealed counter batch.
type loadFrame struct {
	Node    int
	Rows    int
	Log     *telemetryv1.LogBatch
	Counter *telemetryv1.CountersBatch
}

// loadSummary is what the generator counted, for the checks against ClickHouse.
type loadSummary struct {
	PerEndpoint                                             map[uuid.UUID]uint64
	CountKeys, HalfHourKeys, CatKeys, Items, CounterBatches uint64
}

// produceLoad makes the run of p and hands each batch to emit in the order the nodes send them: the log batches of rows of the
// moment they are made, and after each window the counts of every node for the rows of that window.
func produceLoad(p loadPlan, emit func(loadFrame) error) (loadSummary, error) {
	sealer, err := spool.NewSealer(p.PublicKey)
	if err != nil {
		return loadSummary{}, fmt.Errorf("the sealer of the run: %w", err)
	}
	gen := newLoadGen(p.Seed, p.Names, p.Endpoints, p.Clients, p.BlockPct)
	tally := newLoadTally(p.Nodes, time.Now())
	window := windowRowsFor(p.Rows, p.Window)
	var counterBatches uint64
	// endWindow sends the counts of the open window: every node sends what it counted, under the window's bucket.
	endWindow := func() error {
		bucket, perNode := tally.flush()
		for node, batches := range perNode {
			for _, cr := range batches {
				counterBatches++
				b, err := sealer.SealCounters(counterBatches, bucket, wire.CounterWindowShort, cr)
				if err != nil {
					return fmt.Errorf("seal counters: %w", err)
				}
				if err := emit(loadFrame{Node: node, Counter: b}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	sent, counted := 0, 0
	for batchID := uint64(1); sent < p.Rows; batchID++ {
		n := min(p.BatchRows, p.Rows-sent)
		rows := gen.rows(time.Now().Unix()-1, n)
		b, err := sealer.SealLogs(batchID, rows)
		if err != nil {
			return loadSummary{}, fmt.Errorf("seal rows: %w", err)
		}
		at := int(batchID) % p.Nodes
		if err := emit(loadFrame{Node: at, Rows: n, Log: b}); err != nil {
			return loadSummary{}, err
		}
		sent += n
		tally.add(at, rows)
		if sent-counted >= window || sent == p.Rows {
			counted = sent
			if err := endWindow(); err != nil {
				return loadSummary{}, err
			}
		}
	}
	return loadSummary{PerEndpoint: tally.perEndpoint, CountKeys: tally.countKeys, HalfHourKeys: tally.halfHourKeys(),
		CatKeys: tally.catKeys, Items: tally.items, CounterBatches: counterBatches}, nil
}

// envLoadChild marks the test binary started again as the generator.
const envLoadChild = "CTRLZ_LOAD_CHILD"

// The frames of the child's standard output: a kind, the node, the rows, the length, the bytes.
const (
	frameLog byte = iota + 1
	frameCounter
	frameSummary
)

func writeFrame(w *bufio.Writer, kind byte, node, rows int, body []byte) error {
	var h [13]byte
	h[0] = kind
	binary.BigEndian.PutUint32(h[1:], uint32(node))
	binary.BigEndian.PutUint32(h[5:], uint32(rows))
	binary.BigEndian.PutUint32(h[9:], uint32(len(body)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	return w.Flush()
}

func readFrame(r io.Reader) (kind byte, node, rows int, body []byte, err error) {
	var h [13]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, 0, 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[9:])
	if n > 64<<20 {
		return 0, 0, 0, nil, errors.New("a frame past any batch: the stream is not the generator's")
	}
	body = make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, 0, 0, nil, err
	}
	return h[0], int(binary.BigEndian.Uint32(h[1:])), int(binary.BigEndian.Uint32(h[5:])), body, nil
}

// produceInChild runs produceLoad in a child of this test binary and hands its batches to emit one at a time, so no more of the run
// is held here than the batch in hand: the pipe holds the child back.
func produceInChild(t *testing.T, p loadPlan, emit func(loadFrame) error) (loadSummary, error) {
	t.Helper()
	plan, err := json.Marshal(p)
	if err != nil {
		return loadSummary{}, err
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLoadGeneratorChild$")
	cmd.Env = append(cmd.Environ(), envLoadChild+"=1")
	cmd.Stdin = bytes.NewReader(plan)
	var failed bytes.Buffer
	cmd.Stderr = &failed
	out, err := cmd.StdoutPipe()
	if err != nil {
		return loadSummary{}, err
	}
	if err := cmd.Start(); err != nil {
		return loadSummary{}, fmt.Errorf("start the generator: %w", err)
	}
	ended := false
	defer func() {
		if !ended {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	in := bufio.NewReader(out)
	var sum loadSummary
	for {
		kind, node, rows, body, err := readFrame(in)
		if err != nil {
			return loadSummary{}, fmt.Errorf("read the generator: %w (%s)", err, strings.TrimSpace(failed.String()))
		}
		switch kind {
		case frameLog:
			b := &telemetryv1.LogBatch{}
			if err := proto.Unmarshal(body, b); err != nil {
				return loadSummary{}, err
			}
			err = emit(loadFrame{Node: node, Rows: rows, Log: b})
		case frameCounter:
			b := &telemetryv1.CountersBatch{}
			if err := proto.Unmarshal(body, b); err != nil {
				return loadSummary{}, err
			}
			err = emit(loadFrame{Node: node, Counter: b})
		case frameSummary:
			if err := json.Unmarshal(body, &sum); err != nil {
				return loadSummary{}, err
			}
			// The rest is the test binary's own "PASS".
			if _, err := io.Copy(io.Discard, in); err != nil {
				return loadSummary{}, err
			}
			ended = true
			if err := cmd.Wait(); err != nil {
				return loadSummary{}, fmt.Errorf("the generator: %w (%s)", err, strings.TrimSpace(failed.String()))
			}
			return sum, nil
		default:
			return loadSummary{}, fmt.Errorf("a frame of kind %d", kind)
		}
		if err != nil {
			return loadSummary{}, err
		}
	}
}

// TestLoadGeneratorChild is the generator of a split run; run as a test of its own it does nothing.
func TestLoadGeneratorChild(t *testing.T) {
	if os.Getenv(envLoadChild) != "1" {
		return
	}
	var p loadPlan
	if err := json.NewDecoder(os.Stdin).Decode(&p); err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(os.Stdout)
	sum, err := produceLoad(p, func(f loadFrame) error {
		var m proto.Message = f.Log
		kind := frameLog
		if f.Counter != nil {
			m, kind = f.Counter, frameCounter
		}
		body, err := proto.Marshal(m)
		if err != nil {
			return err
		}
		return writeFrame(w, kind, f.Node, f.Rows, body)
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(sum)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(w, frameSummary, 0, 0, body); err != nil {
		t.Fatal(err)
	}
}

// peakResidentMiB is the largest resident memory the test process has had (VmHWM), 0 where the system does not say.
func peakResidentMiB() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			kb, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			if err != nil {
				return 0
			}
			return kb >> 10
		}
	}
	return 0
}

// TestAChildGeneratorSendsWhatAGeneratorInProcessMakes holds the split run to the run it stands for, without containers.
//
// Mutations: a frame lost, cut or read out of step; a node or a row count lost on the way; the child given another plan.
func TestAChildGeneratorSendsWhatAGeneratorInProcessMakes(t *testing.T) {
	pub, err := spool.PublicKey(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	p := loadPlan{Seed: 42, Rows: 3_500, Names: 500, Nodes: 2, Window: 1_500, BatchRows: 1_000, Clients: 5, BlockPct: 30,
		Endpoints: []uuid.UUID{id(1), id(2), id(3)}, PublicKey: pub}
	type shape struct {
		node, rows int
		counter    bool
		id         uint64
	}
	collect := func(into *[]shape) func(loadFrame) error {
		return func(f loadFrame) error {
			s := shape{node: f.Node, rows: f.Rows}
			if f.Counter != nil {
				s.counter, s.id = true, f.Counter.BatchId
			} else {
				s.id = f.Log.BatchId
				if f.Log.Count != uint32(f.Rows) {
					t.Errorf("log batch %d says %d rows and holds %d", s.id, f.Rows, f.Log.Count)
				}
			}
			*into = append(*into, s)
			return nil
		}
	}
	var here, there []shape
	want, err := produceLoad(p, collect(&here))
	if err != nil {
		t.Fatal(err)
	}
	got, err := produceInChild(t, p, collect(&there))
	if err != nil {
		t.Fatal(err)
	}
	if len(here) == 0 || fmt.Sprint(here) != fmt.Sprint(there) {
		t.Errorf("the child sent\n%v\nthe generator in process\n%v", there, here)
	}
	if fmt.Sprint(want) != fmt.Sprint(got) || got.CountKeys == 0 || got.CounterBatches == 0 {
		t.Errorf("the child counted %+v, the generator in process %+v", got, want)
	}
}
