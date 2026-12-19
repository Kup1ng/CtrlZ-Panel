package restore

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Limits of an extraction. The base came from a repository whose lines were verified, but the tar inside is still read as hostile
// input: a stranger can make an age object for a public recipient, and only the catalog says this one is ours, so the tar is read by
// an exact list and into an os.Root that no name can leave.
const (
	maxEntries   = 5_000_000
	maxTotalSize = 4 << 40 // 4 TiB
)

// ErrTar is returned for a tar that is not what pg_basebackup writes.
var ErrTar = errors.New("restore: the base object holds something pg_basebackup does not write")

// ExtractBase reads the plain bytes of a base object (the outer tar of 9.2: base.tar, pg_wal.tar, backup_manifest) and writes the
// cluster into dataDir: base.tar at its root, pg_wal.tar below pg_wal/, the manifest at its root. Only regular files and directories
// are written, with modes of 0600 and 0700 whatever the tar says (PostgreSQL refuses a data directory that others can read, and no
// setuid bit is ever made), and nothing is written outside dataDir.
func ExtractBase(plain io.Reader, dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return err
	}
	defer root.Close()
	outer := tar.NewReader(plain)
	seen := map[string]bool{}
	want := []string{"base.tar", "pg_wal.tar", "backup_manifest"}
	for i := 0; ; i++ {
		h, err := outer.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrTar, err)
		}
		if i >= len(want) || h.Name != want[i] || h.Typeflag != tar.TypeReg {
			return ErrTar
		}
		seen[h.Name] = true
		switch h.Name {
		case "base.tar":
			if err := extractInner(outer, root, ""); err != nil {
				return err
			}
		case "pg_wal.tar":
			if err := root.MkdirAll("pg_wal", 0o700); err != nil {
				return err
			}
			if err := extractInner(outer, root, "pg_wal"); err != nil {
				return err
			}
		default:
			if err := writeFile(root, "backup_manifest", outer, h.Size); err != nil {
				return err
			}
		}
	}
	for _, n := range want {
		if !seen[n] {
			return ErrTar
		}
	}
	return nil
}

func extractInner(r io.Reader, root *os.Root, prefix string) error {
	tr := tar.NewReader(r)
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrTar, err)
		}
		if n > maxEntries {
			return ErrTar
		}
		name, ok := cleanName(h.Name)
		if !ok {
			return fmt.Errorf("%w: a name outside the data directory", ErrTar)
		}
		if prefix != "" {
			name = path.Join(prefix, name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if name == "." {
				continue
			}
			if err := root.MkdirAll(name, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			total += h.Size
			if h.Size < 0 || total > maxTotalSize {
				return ErrTar
			}
			if d := path.Dir(name); d != "." {
				if err := root.MkdirAll(d, 0o700); err != nil {
					return err
				}
			}
			if err := writeFile(root, name, tr, h.Size); err != nil {
				return err
			}
		default:
			// A link, a device, a FIFO: pg_basebackup writes none of them to a cluster without tablespaces, and each is a way out.
			return fmt.Errorf("%w: an entry that is not a file or a directory", ErrTar)
		}
	}
}

// cleanName takes a tar entry name to a clean relative slash path inside the root, or refuses it.
func cleanName(n string) (string, bool) {
	n = strings.TrimPrefix(n, "./")
	if n == "" || n == "." {
		return ".", true
	}
	if strings.HasPrefix(n, "/") || strings.Contains(n, "\\") || strings.ContainsRune(n, 0) {
		return "", false
	}
	c := path.Clean(n)
	if c == ".." || strings.HasPrefix(c, "../") || !fs.ValidPath(c) {
		return "", false
	}
	return c, true
}

func writeFile(root *os.Root, name string, r io.Reader, size int64) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, size))
	if err == nil && n != size {
		err = io.ErrUnexpectedEOF
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// BaseObjectPath is the repository path of the base a plan chose.
func BaseObjectPath(p Plan) string { return catalog.ObjectPath(p.Base) }
