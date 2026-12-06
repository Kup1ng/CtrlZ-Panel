//go:build unix

package hubtrust

import (
	"os"
	"path/filepath"
	"syscall"
)

// groupOf is the group id of a file; false where it cannot be read.
func groupOf(path string) (int, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

// keepGroup gives the new file the group of the one it replaces and says whether it could. A process may hand a file only to a
// group it belongs to, and the hub in its container (USER 65532, no group_add) belongs to none but its own, so a group an operator
// gave chrony is lost at the first renewal; the caller says so in the log, because the next thing that happens is chrony failing
// to read the key after its restart. The setgid bit of the directory is what survives: a new file takes its group (deploy/chrony/panel.conf).
//
// In a setgid directory the group is the directory's, and the old file's group does not override it (O2b-r2-4): a key moved in from
// the pre-P6 location (deploy/chrony/nts, group 65532) keeps that group, and handing it on would give the renewed key the hub's group
// instead of _chrony, which the hub may always do (it belongs to its own group), so no warning would be logged and chrony would fail
// to read the key after the restart.
func keepGroup(chown func(string, int, int) error, old, fresh string) (kept bool) {
	if fi, err := os.Stat(filepath.Dir(fresh)); err == nil && fi.Mode()&os.ModeSetgid != 0 {
		return true
	}
	gid, ok := groupOf(old)
	if !ok {
		return true // a first write: there is no group to keep
	}
	return chown(fresh, -1, gid) == nil
}
