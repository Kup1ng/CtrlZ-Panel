//go:build !linux

package hostlock

import "errors"

// DpkgLock is the frontend lock that apt and dpkg hold for as long as they run.
const DpkgLock = "/var/lib/dpkg/lock-frontend"

// DpkgBusy has no answer off Linux, where the panel host runs.
func DpkgBusy(string) (bool, error) {
	return false, errors.New("hostlock: the package lock is read on Linux only")
}
