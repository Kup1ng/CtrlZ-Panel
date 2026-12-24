package geoip

import (
	"os"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/Kup1ng/CtrlZ-Panel/internal/mmapfile"
)

// mapFile maps the checked descriptor itself, at the size the fstat of openRegular judged, and
// hands the bytes to the library. The library's own Open would stat the inode again and map
// whatever size it finds, so a worker that grows the file in place between the two could make it
// map and scan terabytes; here the cap holds whatever the inode does later. A file shrunk later is
// a fault on read, which runKept turns into an error (SetPanicOnFault). OpenBytes is called and
// not Open, so the library never opens the file by name a second time.
func mapFile(f *os.File, size int64, _, _ string) (rd *maxminddb.Reader, unmap func() error, err error) {
	data, release, err := mmapfile.Map(f, size)
	if err != nil {
		return nil, nil, err
	}
	// A panic inside OpenBytes (a hostile file, or a fault on a shrunk one) leaves rd nil, and
	// the mapping must not outlive it.
	defer func() {
		if rd == nil {
			_ = release()
		}
	}()
	rd, err = maxminddb.OpenBytes(data)
	if err != nil {
		rd = nil
		return nil, nil, err
	}
	return rd, release, nil
}
