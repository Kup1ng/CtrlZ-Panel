//go:build linux

package geoip

import (
	"os"
	"strconv"
)

// mapPath names the file that is already open and checked, not the name it was found under. The
// library opens its argument again by path, and a second open by name is a second look at a
// directory the worker writes: it can have a FIFO there by then, whose open never returns, or a
// larger file. /proc/self/fd/N is the same inode as f whatever the name has become, with no walk
// of the worker's tree and no symlink to follow.
func mapPath(f *os.File, _, _ string) string {
	return "/proc/self/fd/" + strconv.Itoa(int(f.Fd()))
}
