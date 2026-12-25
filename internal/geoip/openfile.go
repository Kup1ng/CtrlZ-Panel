package geoip

import (
	"errors"
	"io"
	"os"
	"regexp"
	"sync"

	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

// maxFileSize is the cap on one mmdb file by fstat (D31, 10.1: the importer decompresses under
// 256 MiB), so a file a worker wrote cannot ask a reader for more address space than that.
const maxFileSize = 256 << 20

// hashRE is a file's name part: 64 lowercase hex digits of a SHA-256. Every file name is built
// from one, so no name comes from a row or from the contents of a file (3.3).
var hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Kind says which of the three files is meant.
type Kind string

// The three files. The values are the words of DatabaseType, "DBIP-City-Lite" and so on.
const (
	KindCity    Kind = "City"
	KindCountry Kind = "Country"
	KindASN     Kind = "ASN"
)

// Valid reports membership.
func (k Kind) Valid() bool {
	switch k {
	case KindCity, KindCountry, KindASN:
		return true
	}
	return false
}

// prefixOf is the first part of a file name of the kind: "city-<sha256>.mmdb".
func (k Kind) prefixOf() string {
	switch k {
	case KindCity:
		return "city-"
	case KindCountry:
		return "country-"
	case KindASN:
		return "asn-"
	}
	return ""
}

// FileName is the name of the mmdb file of a kind and a hash, or "" when the hash is not 64 hex
// digits, so a caller cannot build a name from anything else.
func FileName(k Kind, hash string) string {
	if !k.Valid() || !hashRE.MatchString(hash) {
		return ""
	}
	return k.prefixOf() + hash + ".mmdb"
}

// NamesFileName is the name of the network names file made from the ASN file with this hash.
func NamesFileName(asnHash string) string {
	if !hashRE.MatchString(asnHash) {
		return ""
	}
	return "asn-names-" + asnHash + ".tsv"
}

var (
	errNotRegular = errors.New("geoip: not a regular file or outside the size cap")
	errPanic      = errors.New("geoip: the reader panicked on the file")
)

// openRegular opens name below root with no symlink and without blocking, and returns the file
// when it is a regular file of 1 to limit bytes by fstat (OPS 6.2 item 8). O_NONBLOCK keeps a
// FIFO planted in the directory from hanging the open; the fstat refuses it after.
func openRegular(root *os.Root, name string, limit int64) (*os.File, os.FileInfo, error) {
	// OpenFile and not Open: the keyring lint reads a selector called Open on a std type as a
	// possible Ring.Open.
	f, err := root.OpenFile(name, os.O_RDONLY|openExtra, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > limit {
		_ = f.Close()
		return nil, nil, errNotRegular
	}
	return f, st, nil
}

// Mapped is an open mmdb file: the reader and the mapping it reads. Close ends both, once.
//
// Reader is a named field and not an embedded one. The repository's lints type-check with the
// maxminddb package stubbed, and a struct that embeds a stubbed type looks to them like a net.Addr,
// so every use of a file was judged as the address of a client.
type Mapped struct {
	Reader *maxminddb.Reader
	unmap  func() error
	once   sync.Once
	size   int64 // the size the check judged, which is the size mapped
}

// Close closes the reader and unmaps the file.
func (m *Mapped) Close() error {
	var err error
	m.once.Do(func() {
		err = m.Reader.Close()
		if m.unmap != nil {
			if uerr := m.unmap(); err == nil {
				err = uerr
			}
		}
	})
	return err
}

// openMMDB opens one mmdb file of dir by name and returns its reader, memory mapped. The file is
// checked through the root, and the mapping is then made from that same descriptor at the size
// that was checked (mapFile), so what is mapped is what was checked: nothing the worker does to
// the name or to the length of the file after the check reaches it. The library parses the
// metadata under safego.Run, so a file that makes it panic is an error.
func openMMDB(root *os.Root, dir, name string) (*Mapped, error) {
	return openMMDBAfterCheck(root, dir, name, nil)
}

// openMMDBAfterCheck is openMMDB with a step run between the check and the open, which is where
// a test puts the swap of the name that the descriptor must make harmless.
func openMMDBAfterCheck(root *os.Root, dir, name string, between func()) (*Mapped, error) {
	f, st, err := openRegular(root, name, maxFileSize)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if between != nil {
		between()
	}
	var rd *maxminddb.Reader
	var unmap func() error
	var openErr error
	if panicked := runKept(func() { rd, unmap, openErr = mapFile(f, st.Size(), dir, name) }); panicked {
		return nil, errPanic
	}
	if openErr != nil {
		return nil, openErr
	}
	return &Mapped{Reader: rd, unmap: unmap, size: st.Size()}, nil
}

// readSmall reads a whole file of at most limit bytes through the root.
func readSmall(root *os.Root, name string, limit int64) ([]byte, error) {
	f, _, err := openRegular(root, name, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errNotRegular
	}
	return b, nil
}
