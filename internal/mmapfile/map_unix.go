//go:build unix

package mmapfile

import (
	"math"
	"os"
	"syscall"
)

// Map maps the first size bytes of f read-only and returns them with the function that ends the mapping. The descriptor may be
// closed as soon as Map returned: the mapping holds the file by itself, a removed or renamed name included.
func Map(f *os.File, size int64) (data []byte, unmap func() error, err error) {
	if size <= 0 || size > math.MaxInt {
		return nil, nil, errSize
	}
	data, err = syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, nil, err
	}
	return data, func() error { return syscall.Munmap(data) }, nil
}
