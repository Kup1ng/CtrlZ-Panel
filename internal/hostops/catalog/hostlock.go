package catalog

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// FileLock is the catalog lock of the host: hostlock's flock on /var/lib/ctrlz-ops/catalog.lock, with the holder's command in the
// file so an operator sees who has it. The lock is held for the time of one append or one deletion, so a wait of two minutes only
// ever ends in a stuck holder, which is then named.
type FileLock struct {
	Path    string
	Command string
}

// catalogWait is how long a writer waits for the catalog lock.
const catalogWait = 2 * time.Minute

// Lock takes the lock.
func (f FileLock) Lock(ctx context.Context) (func(), error) {
	cmd := f.Command
	if cmd == "" {
		cmd = "ctrlz catalog"
	}
	l, err := hostlock.Acquire(ctx, f.Path, cmd, catalogWait)
	if err != nil {
		return nil, err
	}
	return func() { _ = l.Release() }, nil
}
