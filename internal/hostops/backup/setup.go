package backup

import (
	"errors"
	"os"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// The timers of 9.1 run from the minute a panel is installed, and `backup init` is typed whenever the owner gets to it. These two
// tell the states in which a run finds no catalog key apart: one is the normal state of a new panel and must be quiet, the other is
// a repository that has stopped growing and must not be.

// NeverInitialised reports a server `backup init` has not run on: no catalog key and no catalog. A run there has nothing to do but
// record the status (9.1). Anything that cannot be read counts as initialised, so that the run goes on and says what is wrong.
func (e *Env) NeverInitialised() bool {
	if _, err := os.Lstat(e.Paths.signKey()); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	names, err := catalog.ListFiles(e.Paths.Repo)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	return len(names) == 0
}

// KeyLost reports a repository that holds a catalog on a server that no longer has its key: nothing can be added to it. An open
// restore is not this case, since it copies the catalog before the secrets bring the key (9.6 step 3).
func (e *Env) KeyLost() bool {
	if e.restoreOpen() || e.NeverInitialised() {
		return false
	}
	_, err := e.loadSigner()
	return errors.Is(err, ErrNotInitialised)
}
