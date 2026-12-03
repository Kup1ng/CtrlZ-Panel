//go:build !unix

package geoip

import (
	"io"
	"os"

	"github.com/oschwald/maxminddb-golang/v2"
)

// mapFile reads the checked descriptor into memory where there is no mmap to call. The panel runs
// on Unix only; this is for a developer's machine. The read stops at the size the fstat of
// openRegular judged, so a file grown later costs nothing more, and OpenBytes is called and not
// Open, so the library never opens the file by name a second time.
func mapFile(f *os.File, size int64, _, _ string) (*maxminddb.Reader, func() error, error) {
	data, err := io.ReadAll(io.LimitReader(f, size))
	if err != nil {
		return nil, nil, err
	}
	rd, err := maxminddb.OpenBytes(data)
	if err != nil {
		return nil, nil, err
	}
	return rd, nil, nil
}
