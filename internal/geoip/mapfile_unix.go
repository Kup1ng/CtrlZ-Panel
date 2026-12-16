//go:build unix

package geoip

import (
	"os"
	"syscall"

	"github.com/oschwald/maxminddb-golang/v2"
)

// mapFile maps the checked descriptor itself, at the size the fstat of openRegular judged, and
// hands the bytes to the library. The library's own Open would stat the inode again and map
// whatever size it finds, so a worker that grows the file in place between the two could make it
// map and scan terabytes; here the cap holds whatever the inode does later. A file shrunk later is
// a fault on read, which runKept turns into an error (SetPanicOnFault).
func mapFile(f *os.File, size int64, _, _ string) (rd *maxminddb.Reader, unmap func() error, err error) {
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, nil, err
	}
	// A panic inside OpenBytes (a hostile file, or a fault on a shrunk one) leaves rd nil, and
	// the mapping must not outlive it.
	defer func() {
		if rd == nil {
			_ = syscall.Munmap(data)
		}
	}()
	rd, err = maxminddb.OpenBytes(data)
	if err != nil {
		rd = nil
		return nil, nil, err
	}
	return rd, func() error { return syscall.Munmap(data) }, nil
}
