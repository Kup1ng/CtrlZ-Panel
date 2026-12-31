package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
	"time"
)

// MemRevisions is Revisions over memory: the gzip files of a source by id. The gate command and the tests use it, and so can an
// importer's test of a whole run.
type MemRevisions struct {
	Sources map[string]MemSource
}

// MemSource is one accepted revision held in memory.
type MemSource struct {
	// Files are gzip files in registry order.
	Files    [][]byte
	Modified time.Time
}

// Files implements Revisions.
func (m *MemRevisions) Files(_ context.Context, id string) ([]io.ReadCloser, bool, error) {
	s, ok := m.Sources[id]
	if !ok {
		return nil, false, nil
	}
	out := make([]io.ReadCloser, len(s.Files))
	for i, f := range s.Files {
		out[i] = io.NopCloser(bytes.NewReader(f))
	}
	return out, true, nil
}

// LastModified implements Revisions.
func (m *MemRevisions) LastModified(id string) time.Time { return m.Sources[id].Modified }

// MemTables is a TableStore over memory. A table is named by its SHA-256 as on disk (3.3), so equal content is one table.
type MemTables struct {
	mu     sync.Mutex
	Tables map[[32]byte][]byte
}

type memWriter struct {
	st  *MemTables
	buf bytes.Buffer
}

// Create implements TableStore.
func (m *MemTables) Create() (TableWriter, error) { return &memWriter{st: m}, nil }

// Open implements TableStore.
func (m *MemTables) Open(hash []byte) ([]byte, error) {
	var h [32]byte
	if copy(h[:], hash) != 32 || len(hash) != 32 { // a short hash must not pad to a zero table name
		return nil, errors.New("a table hash is 32 bytes")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.Tables[h]
	if !ok {
		return nil, errors.New("no such table")
	}
	return b, nil
}

func (w *memWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }

func (w *memWriter) Commit() ([]byte, int64, error) {
	b := append([]byte(nil), w.buf.Bytes()...)
	h := sha256.Sum256(b)
	w.st.mu.Lock()
	defer w.st.mu.Unlock()
	if w.st.Tables == nil {
		w.st.Tables = map[[32]byte][]byte{}
	}
	w.st.Tables[h] = b
	return h[:], int64(len(b)), nil
}

func (w *memWriter) Abort() { w.buf.Reset() }
