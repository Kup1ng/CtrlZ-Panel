package domainapply

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// maxSnippet is the size above which a file in the snippet's place is not a snippet of ours: ours are a few hundred bytes.
const maxSnippet = 16 << 10

// maxPairFile is the same for the certificate and key files of the directory: a chain and a P-256 key are a few kilobytes.
const maxPairFile = 64 << 10

// fileState says what stands at a name of the Caddy directory.
type fileState uint8

const (
	fileMissing fileState = iota
	// fileForeign is anything that is not a small regular file of the directory: a link, a device, a FIFO, a file too large.
	fileForeign
	fileRegular
)

// readBounded reads the file at name in dir for a comparison. Caddy runs as the same user as this tool and writes in the
// directory, so nothing standing there is trusted: a link to /dev/zero or to a secret must not be followed, an endless
// file must not be read to its end, and a FIFO must not block the open, because the unattended one-shot holds the host lock
// while it reads (a read that never ends would hold it for ever). Anything that is not a small regular file comes back as
// fileForeign with no bytes, and the caller treats it as a file that is not ours. An error is an I/O fault, which no caller
// may take for "missing".
func readBounded(dir, name string, limit int64) ([]byte, fileState, error) {
	fi, err := os.Lstat(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fileMissing, nil
	}
	if err != nil {
		return nil, fileMissing, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, fileForeign, nil
	}
	// os.Root refuses a name that leaves the directory, so a swap to a link after the Lstat reads nothing outside it, and
	// O_NONBLOCK makes the open of a FIFO swapped in at that moment return at once; the fstat below then refuses it.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fileMissing, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fileMissing, nil
	}
	if err != nil {
		return nil, fileMissing, err
	}
	defer f.Close()
	if st, serr := f.Stat(); serr != nil || !st.Mode().IsRegular() {
		return nil, fileForeign, nil
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fileMissing, err
	}
	if int64(len(b)) > limit {
		return nil, fileForeign, nil
	}
	return b, fileRegular, nil
}
