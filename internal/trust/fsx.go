package trust

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// writeAtomic puts data at dir/name so that a reader sees the old file or the whole new one, never half: a
// temporary file in the same directory, flushed, then a rename. The trust directory is read by hub, worker and admin
// at their start, and a power cut in the middle of a root install must leave a root those three can read.
func writeAtomic(dir, name string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	// The temporary file is gone on every path that does not end in the rename.
	defer func() {
		if tmp != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	tmp = nil
	syncDir(dir)
	return nil
}

// syncDir makes a rename durable. A directory that cannot be opened or flushed (some file systems, and Windows) does
// not undo the rename, and the next run of the command is idempotent, so the error is not an error of the write.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// readCapped reads a file of at most limit bytes. A larger one is an error, not a cut: a cut root would parse as
// something else.
func readCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrFileTooBig
	}
	return b, nil
}

// ReadKeyFile reads a key file (a private or a public half) with its size capped.
func ReadKeyFile(path string) ([]byte, error) { return readCapped(path, maxKeyFile) }

// ReadRootFile reads a root.json.
func ReadRootFile(path string) (*signv1.Root, error) {
	b, err := readCapped(path, maxRootFile)
	if err != nil {
		return nil, err
	}
	return DecodeRoot(b)
}

// ReadEnvelopeFile reads the file of an envelope, size capped.
func ReadEnvelopeFile(path string) (*signv1.Envelope, error) {
	b, err := readCapped(path, maxEnvelopeFile)
	if err != nil {
		return nil, err
	}
	return DecodeEnvelope(b)
}

// ReadManifestFile reads the envelope file of a bundle manifest. A manifest names every file of its bundle, so it is no root
// envelope: that of the os_debs set has hundreds of packages, that of the panel every file of the release. Its bound is the one
// that every reader of a bundle file holds it to (manifest.MaxArchiveManifest).
func ReadManifestFile(path string) (*signv1.Envelope, error) {
	b, err := readCapped(path, manifest.MaxArchiveManifest)
	if err != nil {
		return nil, err
	}
	return decodeEnvelope(b)
}

// isNotExist reports a missing file.
func isNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }

// WriteNew creates path with data and mode, and fails if path exists. The file appears whole or not at all: it is
// written under a temporary name and linked into place, and a link cannot replace what is there. It is how keys are
// made (`ctrlz root init`, `ctrlz-host keys`): a key that already exists must never be overwritten, because a key
// replaced is a new identity (scripts/gen-secrets.sh keeps the same rule), and a half-written key must not be left where
// a script's `-s` test would take it for a good one.
func WriteNew(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// Replace puts data at path over what is there, atomically, with mode.
func Replace(path string, data []byte, mode os.FileMode) error {
	return writeAtomic(filepath.Dir(path), filepath.Base(path), data, mode)
}

// ReadEnvelopeFileBytes reads the raw bytes of an envelope file, size capped. The install judges the bytes as the operator
// has them and keeps them as roots/<n>.json.
func ReadEnvelopeFileBytes(path string) ([]byte, error) { return readCapped(path, maxEnvelopeFile) }
