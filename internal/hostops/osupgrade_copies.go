package hostops

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The copies of os sets under <state>/os (p6-ops 7.3). A copy is built under a name of its own and takes its version's name only once
// it has verified: that name is what the commands the script prints give to root, and what the apt of an unfinished run may still be
// reading. So nothing unverified ever stands there, and what stands there goes only when a verified copy replaces it.

// sweepOSCopies removes what a cut run left half made. A copy that was set aside for one that never took the name goes back.
func sweepOSCopies(base string) {
	ents, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range ents {
		name := e.Name()
		p := filepath.Join(base, name)
		switch {
		case strings.HasPrefix(name, ".new-"), strings.HasPrefix(name, ".unpack-"): // .unpack- is the name an older build used
			_ = os.RemoveAll(p)
		case strings.HasPrefix(name, ".old-"):
			dst := filepath.Join(base, strings.TrimPrefix(name, ".old-"))
			if _, err := os.Lstat(dst); errors.Is(err, fs.ErrNotExist) {
				_ = os.Rename(p, dst)
				continue
			}
			_ = os.RemoveAll(p)
		}
	}
}

// replaceOSCopy gives the verified copy fresh the name dst. The copy that had it is set aside first and removed only once the new one
// stands there, so a cut between the two leaves one of them (sweepOSCopies).
func replaceOSCopy(fresh, dst string) error {
	old := filepath.Join(filepath.Dir(dst), ".old-"+filepath.Base(dst))
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	if err := os.Rename(dst, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(fresh, dst); err != nil {
		_ = os.Rename(old, dst)
		return err
	}
	_ = os.RemoveAll(old)
	return nil
}

// pruneOSCopies removes every copy but keep. One that cannot be removed only takes disk.
func pruneOSCopies(base, keep string) {
	ents, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.Name() != keep {
			_ = os.RemoveAll(filepath.Join(base, e.Name()))
		}
	}
}

// DefaultDpkgWait is how long a run waits for another apt or dpkg to be done with the package lock: the wait of apply-debs.sh and of
// the nodes.
const DefaultDpkgWait = 300 * time.Second

// awaitDpkg waits until no other apt or dpkg run holds the package lock. The host's own unattended upgrade is the usual holder.
func (c OSUpgradeConfig) awaitDpkg(ctx context.Context) error {
	if c.DpkgBusy == nil {
		return nil
	}
	wait, sleep := c.DpkgWait, c.Sleep
	if wait == 0 {
		wait = DefaultDpkgWait
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	for waited := time.Duration(0); ; waited += time.Second {
		if err := ctx.Err(); err != nil {
			return err
		}
		busy, err := c.DpkgBusy()
		if err != nil {
			return fmt.Errorf("the package lock could not be tested: %w", err)
		}
		if !busy {
			return nil
		}
		if waited >= wait {
			return fmt.Errorf("another apt or dpkg run holds the package lock (waited %s): nothing was changed, try again when it is done", wait)
		}
		if waited == 0 {
			fmt.Fprintln(c.Out, "os upgrade: waiting for another apt or dpkg run to finish")
		}
		sleep(time.Second)
	}
}
