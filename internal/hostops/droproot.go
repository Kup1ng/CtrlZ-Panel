package hostops

import "os"

// dropRoot is what sweep (a) of the drop directory of one-time passwords calls on the *os.Root it opens (adminotp.go). The lint of
// the keyring's seals does not type-check the standard library, so on a bare *os.Root it cannot tell that the Open which lists the
// directory is not the keyring's Open; a type the repository declares tells it.
type dropRoot interface {
	Open(name string) (*os.File, error)
	Lstat(name string) (os.FileInfo, error)
	Remove(name string) error
	Close() error
}
