//go:build linux

package hostops

import (
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// A FIFO where the window expects a file is refused while somebody is awake, and it is never opened: an open would wait for a writer
// for ever. Mutations: `check` looking at sizes alone, so that the copy of step 2 is the first to meet it; reading before looking at
// the kind.
func TestAdoptCheckRefusesAFIFOAmongTheHostFiles(t *testing.T) {
	h := newAdoptRig(t)
	dir := filepath.Dir(h.env.Host.HostTool.FallbackFile)
	writeAt(t, filepath.Join(dir, "beside"), "x")
	// The host's mkfifo and not syscall, which a test file may not import (internal/lint/dockerexec_test.go).
	if out, err := exec.Command("mkfifo", filepath.Join(dir, "pipe")).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo: %v\n%s", err, out)
	}
	done := make(chan *AdoptReport, 1)
	go func() { done <- h.check() }()
	select {
	case r := <-done:
		if got := words(r); !slices.Equal(got, []string{AdoptHostFile}) {
			t.Errorf("refused %+v", r.Refused)
		}
	case <-time.After(time.Minute):
		t.Fatal("the check did not return: it opened the FIFO")
	}
}
