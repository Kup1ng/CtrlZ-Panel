//go:build !unix

package mmapfile

import (
	"io"
	"math"
	"os"
)

// Map reads the first size bytes of f into memory where there is no mmap to call. The panel runs on Linux only; this is for a
// developer's machine, where the bytes are on the heap. It stops at size, so a file grown after the check costs nothing more.
func Map(f *os.File, size int64) (data []byte, unmap func() error, err error) {
	if size <= 0 || size > math.MaxInt {
		return nil, nil, errSize
	}
	data = make([]byte, size)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, nil, err
	}
	return data, func() error { return nil }, nil
}
