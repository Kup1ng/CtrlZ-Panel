//go:build unix

package hubcatalog_test

import (
	"crypto/sha256"
	"syscall"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// A FIFO that the worker plants in place of a table must not hang the hub: the open is non-blocking and the fstat refuses it.
func TestAFifoInPlaceOfATableDoesNotHangTheHub(t *testing.T) {
	v := newVol(t)
	sum := sha256.Sum256([]byte("fifo"))
	if err := syscall.Mkfifo(v.path(sum[:]), 0o644); err != nil {
		t.Skipf("no fifo here: %v", err)
	}
	st := &fakeStore{}
	st.set(store.HubCatalogServed{Released: 1, Files: []store.HubCatalogFile{{Hash: sum[:], Size: 1, Version: 1}}}, nil)
	x := index(t, v, st)
	done := make(chan error, 1)
	go func() {
		f, _, err := x.Open(sum[:])
		if f != nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was opened as a table")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the hub hangs on a FIFO")
	}
}
