package backup

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// AckLine is the form the off-site machine sends and the gate writes: `ack <line number> <line hash>` (9.5 step 4).
func AckLine(n int64, hash string) string { return fmt.Sprintf("ack %d %s", n, hash) }

// ParseAck reads that form and nothing else.
func ParseAck(text string) (int64, string, error) {
	f := strings.Split(strings.TrimSuffix(text, "\n"), " ")
	if len(f) != 3 || f[0] != "ack" || len(f[1]) == 0 || len(f[1]) > 12 || len(f[2]) != 64 {
		return 0, "", errors.New("backup: not an ack")
	}
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != f[1] {
		return 0, "", errors.New("backup: not an ack")
	}
	for _, c := range f[2] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return 0, "", errors.New("backup: not an ack")
		}
	}
	return n, f[2], nil
}

// maxAck is the most root reads of the ack file: the account is not trusted to write anything longer.
const maxAck = 100

// ReadAck opens the pull account's ack file without following a link (at most 100 bytes) and counts it only when the catalog has that
// line with that hash, so a pull that starts and never ends counts for nothing (9.5). It returns the acknowledged line, or false.
func ReadAck(path string, chain *catalog.Chain) (catalog.Line, bool) {
	text, err := readNoLink(path)
	if err != nil {
		return catalog.Line{}, false
	}
	n, hash, err := ParseAck(text)
	if err != nil {
		return catalog.Line{}, false
	}
	for i, l := range chain.Lines {
		if l.N == n {
			if chain.Hashes[i] == hash {
				return l, true
			}
			return catalog.Line{}, false
		}
	}
	return catalog.Line{}, false
}

// readNoLink reads a small file through a root on its directory. The file is opened first and its name looked at again afterwards: a
// link at the name, put there before or after the open, is refused, and what was read is the file that was opened. The account can
// write that directory, so a swap is the attack to expect.
func readNoLink(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer root.Close()
	name := filepath.Base(path)
	// The flags keep a FIFO that the account put there from holding the open until a writer comes, which is never (the minute run would hang
	// until systemd ends it). A link is refused by the look below.
	f, err := root.OpenFile(name, os.O_RDONLY|untrustedOpenFlags, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return "", err
	}
	named, err := root.Lstat(name)
	if err != nil {
		return "", err
	}
	if !named.Mode().IsRegular() || !opened.Mode().IsRegular() || !os.SameFile(opened, named) {
		return "", errors.New("backup: the ack file is not the regular file at its name")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxAck+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxAck {
		return "", errors.New("backup: the ack file is over its limit")
	}
	return string(b), nil
}
