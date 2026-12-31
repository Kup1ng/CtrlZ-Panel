package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// NodesFileForTest is one step of the node file loop over dir with the test's clock, or nil when startWorker would run none.
func NodesFileForTest(env Env, dir string, st *store.Store, log *slog.Logger, now appclock.Func) func(context.Context) {
	n := newNodesFile(env, dir, st, log)
	if n == nil {
		return nil
	}
	n.now = now
	return n.step
}

// NodesFilePutForTest is the write half of one step over dir, and returns the time the loop kept for that write.
func NodesFilePutForTest(dir string) func(content string, now time.Time) (time.Time, error) {
	n := &nodesFile{dir: dir}
	return func(content string, now time.Time) (time.Time, error) {
		err := n.put([]byte(content), []byte(content), now)
		return n.wroteAt, err
	}
}
