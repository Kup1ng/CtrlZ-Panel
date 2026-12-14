package hubingest

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
)

// checkpoint.json (5.3): per stream the last seq and the piece in flight, per node and stream the read position and the dedupe ring,
// and the attempts of the records an opening has killed the process on. It is written by a temporary file, an fsync and a rename.
type cpFile struct {
	Streams map[string]*cpStream `json:"streams"`
	Nodes   map[string]*cpNode   `json:"nodes"`
	// Attempts counts the starts that found the file `opening` set for a record: key "stream/node/seg/off" (5.4).
	Attempts map[string]int `json:"attempts,omitempty"`
}

type cpStream struct {
	LastSeq uint64   `json:"last_seq"`
	Piece   *cpPiece `json:"piece,omitempty"`
}

// cpPiece is the piece whose blocks were written to its file: where each node's read position is when the piece is stored, the first
// seq and the number of blocks, and when the maps it was judged with were read.
type cpPiece struct {
	Ends     map[string]hubwal.Pos `json:"ends"`
	FirstSeq uint64                `json:"first_seq"`
	Blocks   int                   `json:"blocks"`
	MapsAt   int64                 `json:"maps_at"`
}

type cpNode struct {
	Logs     cpPos `json:"logs"`
	Counters cpPos `json:"counters"`
}

type cpPos struct {
	Pos  hubwal.Pos `json:"pos"`
	Ring []uint64   `json:"ring,omitempty"`
}

type checkpoint struct {
	mu   sync.Mutex
	path string
	d    cpFile
	// fresh is true when no checkpoint was readable at start; lost is true when that was not the first start of the hub.
	lost bool
	// unsaved is true while the in-memory state is ahead of the file: the last write failed. The writers save again before they build or
	// insert anything, so a piece is never inserted under a file that does not name it (B2-r2-5).
	unsaved bool
}

func newCheckpoint(path string) *checkpoint {
	return &checkpoint{path: path, d: cpFile{Streams: map[string]*cpStream{}, Nodes: map[string]*cpNode{}}}
}

// load reads the file. ok is false when there is none that can be read, and the caller decides whether that is a first start or a lost
// checkpoint by looking for WAL directories.
func (c *checkpoint) load() (ok bool) {
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return false
	}
	var d cpFile
	if json.Unmarshal(raw, &d) != nil {
		return false
	}
	if d.Streams == nil {
		d.Streams = map[string]*cpStream{}
	}
	if d.Nodes == nil {
		d.Nodes = map[string]*cpNode{}
	}
	c.mu.Lock()
	c.d = d
	c.mu.Unlock()
	return true
}

func (d *cpFile) stream(name string) *cpStream {
	s := d.Streams[name]
	if s == nil {
		s = &cpStream{}
		d.Streams[name] = s
	}
	return s
}

func (d *cpFile) node(id string) *cpNode {
	n := d.Nodes[id]
	if n == nil {
		n = &cpNode{}
		d.Nodes[id] = n
	}
	return n
}

func (n *cpNode) of(stream string) *cpPos {
	if stream == "logs" {
		return &n.Logs
	}
	return &n.Counters
}

// update runs f under the lock and writes the file (with an fsync) when f says to.
func (c *checkpoint) update(f func(d *cpFile)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(&c.d)
	return c.saveLocked()
}

func (c *checkpoint) saveLocked() error {
	raw, err := json.Marshal(&c.d)
	if err == nil {
		err = writeFileAtomic(c.path, raw, true)
	}
	c.unsaved = err != nil
	return err
}

// flush writes the file again when the last write failed, and does nothing otherwise.
func (c *checkpoint) flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.unsaved {
		return nil
	}
	return c.saveLocked()
}

// read runs f under the lock without writing.
func (c *checkpoint) read(f func(d *cpFile)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(&c.d)
}

var errNoCheckpoint = errors.New("hubingest: no checkpoint")

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func join(elem ...string) string { return filepath.Join(elem...) }

// pruneAttempts drops the attempts of a node's stream that the position has passed: a record before the position is stored or skipped for
// good, so its count is never read again, and without this the file grows with every panic or killed start for the life of the hub
// (B2-r3-3). With drop set, every attempt of the node's stream goes (its WAL is gone).
func (d *cpFile) pruneAttempts(stream string, node string, pos hubwal.Pos, drop bool) {
	prefix := stream + "/" + node + "/"
	for k := range d.Attempts {
		rest, ok := strings.CutPrefix(k, prefix)
		if !ok {
			continue
		}
		if drop {
			delete(d.Attempts, k)
			continue
		}
		seg, off, ok := strings.Cut(rest, "/")
		if !ok {
			continue
		}
		sg, e1 := strconv.ParseUint(seg, 10, 64)
		of, e2 := strconv.ParseInt(off, 10, 64)
		if e1 != nil || e2 != nil || sg > pos.Seg || (sg == pos.Seg && of >= pos.Off) {
			continue
		}
		delete(d.Attempts, k)
	}
}
