package hubingest

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
)

// RingSize is how many batch ids of each node and stream the intake remembers (5.2). A node resends only unacknowledged batches and has
// at most 8 in flight, so the ring covers every honest resend.
const RingSize = 1024

// The record kinds of the WAL.
const (
	kindLogs    hubwal.Kind = 1
	kindCounter hubwal.Kind = 2 // a sealed or lost CountersBatch
)

// ringEntry is one remembered batch. done is closed when the fsync that covers it has finished, with ok set before; a duplicate that
// arrives meanwhile waits on it and gets the Ack of the first (5.2).
type ringEntry struct {
	id   uint64
	done chan struct{}
	ok   bool
}

// ring is the last RingSize batch ids of one node and stream, oldest first. The caller holds the lock of the nodeStream.
type ring struct {
	order []*ringEntry
	idx   map[uint64]*ringEntry
}

func newRing() *ring { return &ring{idx: map[uint64]*ringEntry{}} }

func (r *ring) get(id uint64) *ringEntry { return r.idx[id] }

func (r *ring) add(e *ringEntry) {
	r.idx[e.id] = e
	r.order = append(r.order, e)
	if len(r.order) > RingSize {
		old := r.order[0]
		r.order = r.order[1:]
		if r.idx[old.id] == old {
			delete(r.idx, old.id)
		}
	}
}

func (r *ring) remove(e *ringEntry) {
	if r.idx[e.id] == e {
		delete(r.idx, e.id)
	}
	for i, o := range r.order {
		if o == e {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
}

// ids are the batch ids whose fsync is done, for the checkpoint.
func (r *ring) ids() []uint64 {
	out := make([]uint64, 0, len(r.order))
	for _, e := range r.order {
		select {
		case <-e.done:
			if e.ok {
				out = append(out, e.id)
			}
		default:
		}
	}
	return out
}

// seed adds ids that were already durable (a checkpoint's ring, or what a WAL holds from the read position on).
func (r *ring) seed(id uint64) {
	if r.idx[id] != nil {
		return
	}
	e := &ringEntry{id: id, done: make(chan struct{}), ok: true}
	close(e.done)
	r.add(e)
}

// nodeStream is the WAL of one node and stream with its ring.
type nodeStream struct {
	node  uuid.UUID
	log   *hubwal.Log
	quota int64

	mu   sync.Mutex // serialises the intake of this node and stream, and guards ring
	ring *ring
	// rd is the writer's reader, and pos where it stands (what the checkpoint holds). Only the writer of the stream touches them.
	rd  *hubwal.Reader
	pos hubwal.Pos
}

// walSet is the WALs of one stream, one directory for each node under root.
type walSet struct {
	root   string
	opt    hubwal.Options
	quota  int64
	mu     sync.Mutex
	byNode map[uuid.UUID]*nodeStream
}

func newWALSet(root string, quota int64, opt hubwal.Options) *walSet {
	return &walSet{root: root, opt: opt, quota: quota, byNode: map[uuid.UUID]*nodeStream{}}
}

// open opens the WAL of a node, creating it when create is set.
func (s *walSet) open(node uuid.UUID, create bool) (*nodeStream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ns := s.byNode[node]; ns != nil {
		return ns, nil
	}
	dir := join(s.root, node.String())
	if !create && !exists(dir) {
		return nil, os.ErrNotExist
	}
	l, err := hubwal.Open(dir, s.opt)
	if err != nil {
		return nil, err
	}
	ns := &nodeStream{node: node, log: l, quota: s.quota, ring: newRing()}
	s.byNode[node] = ns
	return ns, nil
}

// nodes lists the nodes that have a directory, open or not.
func (s *walSet) nodes() ([]uuid.UUID, error) {
	ents, err := os.ReadDir(s.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []uuid.UUID
	for _, e := range ents {
		if id, err := uuid.Parse(e.Name()); err == nil && e.IsDir() {
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *walSet) all() []*nodeStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*nodeStream, 0, len(s.byNode))
	for _, ns := range s.byNode {
		out = append(out, ns)
	}
	return out
}

// drop deletes the WAL of a node unread and says how many records it held from its read position on.
func (s *walSet) drop(node uuid.UUID) (records int, err error) {
	s.mu.Lock()
	ns := s.byNode[node]
	delete(s.byNode, node)
	s.mu.Unlock()
	if ns == nil {
		l, oerr := hubwal.Open(join(s.root, node.String()), s.opt)
		if oerr != nil {
			return 0, os.RemoveAll(join(s.root, node.String()))
		}
		ns = &nodeStream{node: node, log: l}
	}
	if ns.rd != nil {
		ns.rd.Close()
	}
	records = ns.log.CountFrom(ns.pos)
	return records, ns.log.Remove()
}

// syncLoop is the group fsync of 5.2: every 20 ms the WALs that have an append waiting are synced once for all of them.
func (s *walSet) syncLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, ns := range s.all() {
				if ns.log.Dirty() {
					_ = ns.log.Sync()
				}
			}
		}
	}
}

func (s *walSet) closeAll() {
	for _, ns := range s.all() {
		if ns.rd != nil {
			ns.rd.Close()
		}
		_ = ns.log.Close()
	}
}

// batchIDOf reads the batch_id (field 1, a varint) of a marshalled LogBatch or CountersBatch without decoding the rest.
func batchIDOf(b []byte) (uint64, bool) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return 0, false
		}
		b = b[n:]
		if num == 1 && typ == protowire.VarintType {
			v, m := protowire.ConsumeVarint(b)
			return v, m >= 0
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return 0, false
		}
		b = b[m:]
	}
	return 0, false
}

// seedRing makes the ring of a node and stream at start: the checkpoint's ids plus every batch id the WAL holds from the read position
// on (5.2). A batch that was fsynced and not acknowledged is in one of the two.
func (ns *nodeStream) seedRing(fromCheckpoint []uint64, from hubwal.Pos) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	for _, id := range fromCheckpoint {
		ns.ring.seed(id)
	}
	// Only the start of each record is read: the batch id is the first field, and the hub may start with a WAL of gigabytes (ClickHouse down
	// for days) that it must not read in full and check before it serves anything. A record whose start does not give an id is the reader's
	// business later; its id is lost to the ring, which costs at most one duplicate.
	ns.log.EachHead(from, seedHeadBytes, func(head []byte) {
		if id, ok := batchIDOf(head); ok {
			ns.ring.seed(id)
		}
	})
}

// seedHeadBytes is how much of a record's batch is read to find its batch id: the tag and a varint of at most ten bytes come first.
const seedHeadBytes = 32

// get returns the open WAL of a node, or nil.
func (s *walSet) get(node uuid.UUID) *nodeStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byNode[node]
}
