package release

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// UnsignedSuffix names the unsigned manifest beside a bundle directory, the same name ctrlz-bundle of the
// node repository uses, so one offline signing step takes the output of both builders. It is not inside the
// directory: the directory holds what the signed manifest lists and manifest.json, nothing else.
const UnsignedSuffix = ".manifest.unsigned.json"

// ManifestFile is the signed manifest at the root of a bundle directory.
const ManifestFile = "manifest.json"

const (
	dataDays  = 90
	otherDays = 365
	daySecs   = 86_400
)

// UnsignedPath is where Build writes the unsigned manifest of the directory dir.
func UnsignedPath(dir string) string { return filepath.Clean(dir) + UnsignedSuffix }

// NextVersion is the version of a build made at now (unix seconds) when the kind's highest known version is
// highest: the digits YYYYMMDDHHMM of now, or highest plus one when that is greater (p6-ops 4.3). A build
// machine with a clock that is behind therefore still rises, and one with a clock that is ahead is stopped by
// CheckManifestFresh a day out, at pack and at every reader.
func NextVersion(now int64, highest uint64) uint64 {
	v := manifest.VersionNumber(now)
	if v <= highest {
		return highest + 1
	}
	return v
}

// ExpiryFor is expires_at of a build made at created: 90 days for the data kinds of the catalog role, 365 for
// every other kind (4.3).
func ExpiryFor(kind signv1.Kind, created int64) int64 {
	role, _ := manifest.RoleFor(manifest.ManifestPayloadType(kind))
	if role == signv1.Role_ROLE_CATALOG {
		return created + dataDays*daySecs
	}
	return created + otherDays*daySecs
}

// Params are the header of a manifest.
type Params struct {
	Kind                 signv1.Kind
	Version, MinVersion  uint64
	CreatedAt, ExpiresAt int64
	Tag                  string
}

func (p Params) check() error {
	switch p.Kind {
	case signv1.Kind_KIND_UNSPECIFIED, signv1.Kind_KIND_CERTS, signv1.Kind_KIND_IMAGES:
		// certs and images are reserved and refused on import (p6-ops 1.2); a file nobody can import is no build.
		return errors.New("release: this kind is not built")
	}
	if p.Version == 0 || p.MinVersion > p.Version {
		return errors.New("release: a version and a min_version not above it are required")
	}
	if p.CreatedAt <= 0 || p.ExpiresAt <= p.CreatedAt {
		return errors.New("release: created and expires are required, expires after created")
	}
	if len(p.Tag) > 64 {
		return errors.New("release: tag is over 64 bytes")
	}
	return nil
}

// Input is one file of a bundle: its path inside it and where it is read from.
type Input struct {
	Path string
	Src  string
	// Data is the content of a generated file (release.json); Src is then empty.
	Data []byte
}

// CollectDir lists the regular files under root as inputs, sorted by path. A link, a device or any other
// non-regular entry is an error: a link in a tree would put another file's bytes into the bundle under this
// name, and the manifest hashes what is read, not what the tree meant.
func CollectDir(root string) ([]Input, error) {
	var out []Input
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("release: %s is not a regular file", p)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, Input{Path: filepath.ToSlash(rel), Src: p})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// BuildDir writes the bundle directory out (which must not exist) from inputs, hashes every file as it is
// copied, and writes the unsigned manifest beside it. It signs nothing. The files are written as they are
// read once: the hash in the manifest is of the bytes in the directory, not of a second read.
func BuildDir(out string, p Params, in []Input) (*signv1.Manifest, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	if len(in) == 0 {
		return nil, errors.New("release: a bundle has at least one file")
	}
	if _, err := os.Lstat(out); err == nil {
		return nil, errors.New("release: the output directory exists")
	}
	// An unsigned manifest left from an earlier run may be the one the owner is about to sign: refuse before
	// anything is written, so a failure below never has a file of someone else's to clean up.
	if _, err := os.Lstat(UnsignedPath(out)); err == nil {
		return nil, errors.New("release: the unsigned manifest of the output exists; move it away first")
	}
	entries := make([]*signv1.FileEntry, 0, len(in))
	for _, f := range in {
		if err := manifest.CheckPath(f.Path); err != nil {
			return nil, fmt.Errorf("release: %s: %w", f.Path, err)
		}
		if strings.EqualFold(f.Path, ManifestFile) {
			return nil, errors.New("release: no input may be named manifest.json")
		}
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	fail := func(err error) (*signv1.Manifest, error) {
		_ = os.RemoveAll(out)
		return nil, err
	}
	for _, f := range in {
		e, err := copyHashed(filepath.Join(out, filepath.FromSlash(f.Path)), f)
		if err != nil {
			return fail(err)
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	m := &signv1.Manifest{
		Kind: p.Kind, Version: p.Version, MinVersion: p.MinVersion,
		CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt, Tag: p.Tag, Files: entries,
	}
	if err := manifest.CheckManifest(m); err != nil {
		return fail(err)
	}
	if err := writeUnsigned(UnsignedPath(out), m); err != nil {
		return fail(err)
	}
	return m, nil
}

func copyHashed(dst string, f Input) (*signv1.FileEntry, error) {
	var src io.Reader = bytes.NewReader(f.Data)
	if f.Src != "" {
		// A link is refused, not followed: the input list was made from names (a glob of debs/, images/), and a
		// link retargeted after the checks would put another file's bytes under the checked name. The Lstat and
		// the open must name the same file, or the path was swapped between them.
		li, err := os.Lstat(f.Src)
		if err != nil {
			return nil, err
		}
		fh, err := os.Open(f.Src)
		if err != nil {
			return nil, err
		}
		defer fh.Close()
		fi, err := fh.Stat()
		if err != nil {
			return nil, err
		}
		if !li.Mode().IsRegular() || !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
			return nil, fmt.Errorf("release: %s is not a regular file", f.Path)
		}
		src = fh
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(src, manifest.MaxFileSize+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if n > manifest.MaxFileSize {
		return nil, fmt.Errorf("release: %s is over the file size cap", f.Path)
	}
	return &signv1.FileEntry{Path: f.Path, Sha256: h.Sum(nil), Size: uint64(n)}, nil
}

// writeUnsigned writes the manifest as an Envelope with no signature, in the protojson form of manifest.json.
func writeUnsigned(path string, m *signv1.Manifest) error {
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return err
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(m.Kind), Payload: payload}
	raw, err := protojson.MarshalOptions{Multiline: true}.Marshal(env)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err // not ours: it exists, so it is left alone
	}
	_, err = f.Write(append(raw, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path) // this call made it, and it is partial
	}
	return err
}
