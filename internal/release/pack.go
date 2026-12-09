package release

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// PackOptions are the inputs of Pack.
type PackOptions struct {
	// Dir is the bundle directory Build wrote.
	Dir string
	// ManifestPath is the signed envelope; empty means Dir/manifest.json (where the signing step of ctrlz-bundle
	// writes it).
	ManifestPath string
	// RootPath is root.json, the trust root the file must verify against.
	RootPath string
	// Out is the .ctrlz file to write; it must not exist.
	Out string
	// Now is the clock, unix seconds.
	Now int64
	// Highest is the highest version of this kind the caller knows of; 0 holds none.
	Highest uint64
}

// Packed is the result: the verified manifest and the SHA-256 of the file, which the owner copies next to it.
type Packed struct {
	Manifest *signv1.Manifest
	SHA256   string
	Size     int64
}

const maxBuildRootFile = 1 << 20

// Pack writes the bundle file of a directory and its signed manifest, and proves the result by reading it
// back with the same reader a panel uses (manifest.ReadArchive) against root.json. A file that Pack wrote and
// the reader refuses is removed, so what the owner copies to a server is a file a server will accept.
func Pack(o PackOptions) (*Packed, error) {
	root, err := readRoot(o.RootPath)
	if err != nil {
		return nil, err
	}
	mp := o.ManifestPath
	if mp == "" {
		mp = filepath.Join(o.Dir, ManifestFile)
	}
	env, err := readEnvelope(mp)
	if err != nil {
		return nil, err
	}
	kind, ok := manifest.KindOfPayloadType(env.PayloadType)
	if !ok {
		return nil, manifest.ErrPayloadType
	}
	m, err := manifest.VerifyManifest(env, root, kind, o.Now)
	if err != nil {
		return nil, fmt.Errorf("release: the manifest does not verify against root.json: %w", err)
	}
	if err := manifest.CheckManifestFresh(m, o.Now, o.Highest); err != nil {
		return nil, fmt.Errorf("release: the manifest is not fresh: %w", err)
	}
	if kind == signv1.Kind_KIND_DNSROOT {
		if err := manifest.CheckNodeFiles(m); err != nil {
			return nil, fmt.Errorf("release: a dnsroot bundle holds root.zone alone: %w", err)
		}
	}
	if err := checkExactDir(o.Dir, m); err != nil {
		return nil, err
	}
	switch kind {
	case signv1.Kind_KIND_NODE, signv1.Kind_KIND_UNBOUND, signv1.Kind_KIND_OS_DEBS:
		// Package sets: the root KSK of dns-root-data, and which kind may carry the three Unbound packages (8.1, 7.3).
		if _, err := CheckDebs(kind, o.Dir); err != nil {
			return nil, err
		}
	}
	part := o.Out + ".part"
	_ = os.Remove(part)
	size, sum, err := writeArchiveFile(part, o.Dir, env, m)
	if err == nil {
		err = verifyArchiveFile(part, root, kind, o.Now, m)
	}
	if err != nil {
		_ = os.Remove(part)
		return nil, err
	}
	if _, err := os.Lstat(o.Out); err == nil {
		_ = os.Remove(part)
		return nil, errors.New("release: the output file exists")
	}
	if err := os.Rename(part, o.Out); err != nil {
		return nil, err
	}
	return &Packed{Manifest: m, SHA256: sum, Size: size}, nil
}

func writeArchiveFile(path, dir string, env *signv1.Envelope, m *signv1.Manifest) (int64, string, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(f, h)}
	err = manifest.WriteArchive(cw, env, m, func(p string) (io.ReadCloser, error) {
		return os.Open(filepath.Join(dir, filepath.FromSlash(p)))
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, "", err
	}
	return cw.n, hex.EncodeToString(h.Sum(nil)), nil
}

// verifyArchiveFile reads the file as a server would: with the real reader, the root, the clock, and nothing
// held. It also holds the manifest it returns to the one that was signed, so the reader and the writer cannot
// disagree about what the file says.
func verifyArchiveFile(path string, root *signv1.Root, kind signv1.Kind, now int64, want *signv1.Manifest) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	got, err := manifest.ReadArchive(f, root, kind, now,
		func(signv1.Kind) uint64 { return 0 },
		func(string, uint64) (io.WriteCloser, error) { return discard{}, nil })
	if err != nil {
		return fmt.Errorf("release: the written file is refused by the reader: %w", err)
	}
	if !proto.Equal(got, want) {
		return errors.New("release: the written file holds another manifest than the signed one")
	}
	return nil
}

// checkExactDir holds the directory to the manifest: every listed file is there at its size, and nothing else
// is, but the manifest. Hashes are checked when WriteArchive reads each file, once.
func checkExactDir(dir string, m *signv1.Manifest) error {
	listed := map[string]uint64{}
	for _, f := range m.Files {
		listed[f.Path] = f.Size
	}
	have, err := CollectDir(dir)
	if err != nil {
		return err
	}
	seen := 0
	for _, in := range have {
		if in.Path == ManifestFile {
			continue
		}
		want, ok := listed[in.Path]
		if !ok {
			return fmt.Errorf("release: %s is in the directory and not in the manifest", in.Path)
		}
		fi, err := os.Stat(in.Src)
		if err != nil {
			return err
		}
		if uint64(fi.Size()) != want {
			return fmt.Errorf("release: %s differs in size from the manifest", in.Path)
		}
		seen++
	}
	if seen != len(listed) {
		return errors.New("release: the manifest lists a file the directory does not hold")
	}
	return nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
func (discard) Close() error                { return nil }

func readRoot(path string) (*signv1.Root, error) {
	b, err := readCapped(path, maxBuildRootFile)
	if err != nil {
		return nil, err
	}
	r := &signv1.Root{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, r); err != nil {
		return nil, errors.New("release: root.json does not decode")
	}
	return r, nil
}

func readEnvelope(path string) (*signv1.Envelope, error) {
	b, err := readCapped(path, manifest.MaxArchiveManifest)
	if err != nil {
		return nil, err
	}
	e := &signv1.Envelope{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, e); err != nil {
		return nil, errors.New("release: the manifest does not decode")
	}
	return e, nil
}

// readCapped reads a regular file of at most limit bytes, judged by Lstat before a byte is read.
func readCapped(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("release: %s is not a regular file", filepath.Base(path))
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("release: %s is over %d bytes", filepath.Base(path), limit)
	}
	return os.ReadFile(path)
}
