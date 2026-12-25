package hostops

// chrony reads the NTS leaf only at its start, and the hub writes one only once it runs, so `install` and `adopt` restart chrony
// behind the hub and leave the mark that ends the hub's alert nts_leaf_written (P4 7.10).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// ntsMarkInRelease is the mark's place in a release. It is the one file written into a release after its unpack, which VerifyKept
// has to know.
const ntsMarkInRelease = "deploy/chrony/nts-mark/.chrony-started"

// ntsMark is the mark of the release in the directory release.
func ntsMark(release string) string {
	return filepath.Join(release, filepath.FromSlash(ntsMarkInRelease))
}

type ntsStart struct {
	Run Runner
	// Chrony is /etc/chrony and Release the directory of the release whose hub runs.
	Chrony, Release string
	Now             func() time.Time
	// The leaf is looked for every Every, for Wait at most.
	Every, Wait time.Duration
	Sleep       func(context.Context, time.Duration) error
}

// restart says what was not done, for the operator, or nothing. It is no error: NTS is no part of the health of the stack, and the
// hub's alert stands for what is missing.
func (n ntsStart) restart(ctx context.Context) string {
	leaf := filepath.Join(n.Chrony, "ctrlz-nts", "nts.crt")
	for waited := time.Duration(0); ; waited += n.Every {
		if fi, err := os.Lstat(leaf); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 {
			break
		}
		if waited >= n.Wait || ctx.Err() != nil || n.Sleep(ctx, n.Every) != nil {
			return "the hub has written no NTS leaf yet; restart chrony when its alert asks for it"
		}
	}
	if _, err := n.Run.Run(ctx, "systemctl", "restart", "chrony.service"); err != nil {
		return "chrony did not restart on the NTS leaf; restart it by hand"
	}
	mark := ntsMark(n.Release)
	if err := errors.Join(os.MkdirAll(filepath.Dir(mark), 0o755), touchMark(mark, n.Now())); err != nil {
		return "the mark of chrony's start was not written; close the NTS alert by hand"
	}
	return ""
}
