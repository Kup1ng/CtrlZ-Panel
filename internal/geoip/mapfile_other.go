//go:build !unix

package geoip

import (
	"os"
	"path/filepath"

	"github.com/oschwald/maxminddb-golang/v2"
)

// mapFile opens the file by name where there is no mmap to call. The panel runs on Unix only;
// this is for a developer's machine, where the size of the file is not bounded after the check.
func mapFile(_ *os.File, _ int64, dir, name string) (*maxminddb.Reader, func() error, error) {
	rd, err := maxminddb.Open(filepath.Join(dir, name))
	if err != nil {
		return nil, nil, err
	}
	return rd, nil, nil
}
