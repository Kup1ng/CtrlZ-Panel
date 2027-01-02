//go:build !linux

package updates

import "errors"

// statfsSpace is unknown off Linux; the engine then refuses to import without a configured Space function, which a developer's test gives.
func statfsSpace(string) (uint64, uint64, error) {
	return 0, 0, errors.New("updates: free space is read on Linux only")
}
