package release

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/rootzone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/rootkey"
)

// The three packages that move only by an `unbound` bundle or the node bundle, whose checks and rollback the
// `os` class does not have (p6-ops 7.3). A set for the os class that holds one of them is refused at build, so
// it never reaches a node, which refuses it again.
func unboundPackages() []string { return []string{"unbound", "libunbound8", "dns-root-data"} }

// RootKeyTag is the key tag of the root KSK that signs since 2026-10-11 (p6-ops finding 5): a dns-root-data
// without it does not validate the root, so no bundle that carries one ships.
const RootKeyTag = rootkey.CurrentTag

// rootTrust names one key the builder accepts as a root trust anchor: the DS (digest type 2) IANA publishes.
// The tag alone is 16 bits and names no key, so a tag test would pass a DS of this tag for another key.
type rootTrust struct {
	Tag       uint16
	Algorithm uint8
	Digest    string
}

// rootKSKs is the allowlist: the current root KSK and the one before it, which dns-root-data may still list
// while IANA publishes both. The list itself is internal/rootkey, the one the panel worker proves root zones
// with. It is a function and not a variable so no code can widen it at run time; tests give the checks a list
// of their own, because a test key cannot have the real digest.
func rootKSKs() []rootTrust {
	var out []rootTrust
	for _, k := range rootkey.KSKs() {
		out = append(out, rootTrust{Tag: k.Tag, Algorithm: k.Algorithm, Digest: k.Digest})
	}
	return out
}

// anchorDigest is the SHA-256 DS digest of an anchor, in hex. A DS anchor carries it; a DNSKEY anchor (the form
// of root.key, the file Unbound trusts) is hashed the way RFC 4034 5.1.4 says, with the root's owner name.
func anchorDigest(a rootzone.Anchor) (string, bool) {
	if len(a.Digest) > 0 {
		return hex.EncodeToString(a.Digest), a.DigestType == 2
	}
	// The protocol of a DNSKEY anchor is 3: ParseAnchors refuses any other.
	rdata := append([]byte{byte(a.Flags >> 8), byte(a.Flags), 3, a.Algorithm}, a.PublicKey...)
	sum := sha256.Sum256(append([]byte{0}, rdata...))
	return hex.EncodeToString(sum[:]), true
}

// checkRootAnchors holds a list of anchors to the allowlist. Every anchor must be on it, not just one: a file
// that carries the real key plus another is a file in which a zone signed by the other key proves, and
// rootzone.Check trusts every anchor it is given. The key of tag 38696 must be there as well.
func checkRootAnchors(anchors []rootzone.Anchor, trust []rootTrust) error {
	haveKSK := false
	for _, a := range anchors {
		d, ok := anchorDigest(a)
		known := false
		for _, t := range trust {
			known = known || (ok && t.Tag == a.Tag && t.Algorithm == a.Algorithm && t.Digest == d)
		}
		if !known {
			return fmt.Errorf("release: an anchor of tag %d is not a root KSK that IANA publishes", a.Tag)
		}
		haveKSK = haveKSK || a.Tag == RootKeyTag
	}
	if !haveKSK {
		return fmt.Errorf("release: the anchors hold no DS of the root KSK (tag %d, with its published digest)", RootKeyTag)
	}
	return nil
}

const (
	maxDebMember  = 4 << 30
	maxTarScan    = 256 << 20
	maxSmallFile  = 64 << 10
	rootDSPath    = "usr/share/dns/root.ds"
	rootKeyPath   = "usr/share/dns/root.key"
	arMagic       = "!<arch>\n"
	arHeaderBytes = 60
)

// Deb is what the builder reads of a package file.
type Deb struct {
	Package, Version, Architecture string
}

// ReadDeb reads the control fields of a .deb.
func ReadDeb(path string) (*Deb, error) {
	b, err := debEntry(path, "control.tar", "control", maxSmallFile)
	if err != nil {
		return nil, err
	}
	d := &Deb{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, " ") {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			d.Package = v
		case "Version":
			d.Version = v
		case "Architecture":
			d.Architecture = v
		}
	}
	if d.Package == "" || d.Version == "" {
		return nil, fmt.Errorf("release: %s has no Package or Version", filepath.Base(path))
	}
	return d, nil
}

// CheckRootData holds a dns-root-data package to 8.1: root.ds, and root.key when the package has one, hold the
// root KSK of tag 38696 and no key that is not on the allowlist. Unbound trusts root.key and the dnsroot proof
// trusts root.ds, so both are read; a good file next to a bad one must not pass.
func CheckRootData(path string) error { return checkRootData(path, rootKSKs()) }

func checkRootData(path string, trust []rootTrust) error {
	for _, f := range []struct {
		name     string
		optional bool
	}{{rootDSPath, false}, {rootKeyPath, true}} {
		b, err := debEntry(path, "data.tar", f.name, maxSmallFile)
		var missing entryMissing
		if f.optional && errors.As(err, &missing) {
			continue
		}
		if err != nil {
			return err
		}
		anchors, err := rootzone.ParseAnchors(b)
		if err != nil {
			return fmt.Errorf("release: %s: %s does not parse: %w", filepath.Base(path), filepath.Base(f.name), err)
		}
		if err := checkRootAnchors(anchors, trust); err != nil {
			return fmt.Errorf("release: %s: %s: %w; the key has rolled or the file is not the root's, and this package does not validate", filepath.Base(path), filepath.Base(f.name), err)
		}
	}
	return nil
}

// CheckDebs judges the .deb files of a bundle directory (debs/*.deb) for its kind: the os class holds none of
// the three Unbound packages, the unbound class holds all three, and every dns-root-data carries the current
// anchor. It returns the packages it read, sorted by name, which is the package list of the bundle.
func CheckDebs(kind signv1.Kind, dir string) ([]Deb, error) {
	names, err := filepath.Glob(filepath.Join(dir, "debs", "*.deb"))
	if err != nil {
		return nil, err
	}
	var list []Deb
	have := map[string]bool{}
	for _, p := range names {
		d, err := ReadDeb(p)
		if err != nil {
			return nil, err
		}
		if d.Package == "dns-root-data" {
			if err := CheckRootData(p); err != nil {
				return nil, err
			}
		}
		have[d.Package] = true
		list = append(list, *d)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Package != list[j].Package {
			return list[i].Package < list[j].Package
		}
		return list[i].Version < list[j].Version
	})
	switch kind {
	case signv1.Kind_KIND_OS_DEBS:
		if len(list) == 0 {
			return nil, errors.New("release: an os_debs bundle holds no package")
		}
		for _, n := range unboundPackages() {
			if have[n] {
				return nil, fmt.Errorf("release: an os_debs bundle may not hold %s: it moves by the unbound bundle", n)
			}
		}
	case signv1.Kind_KIND_UNBOUND:
		for _, n := range unboundPackages() {
			if !have[n] {
				return nil, fmt.Errorf("release: an unbound bundle holds no %s", n)
			}
		}
	}
	return list, nil
}

// debEntry returns the file `name` of the member of the .deb whose name starts with `member` (control.tar or
// data.tar, in any compression of dpkg). The read is bounded at every step: the ar member, the decompressed
// tar scan and the one file.
func debEntry(path, member, name string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	magic := make([]byte, len(arMagic))
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != arMagic {
		return nil, fmt.Errorf("release: %s is not a .deb", filepath.Base(path))
	}
	for {
		hdr := make([]byte, arHeaderBytes)
		if _, err := io.ReadFull(r, hdr); err != nil {
			return nil, fmt.Errorf("release: %s has no %s member", filepath.Base(path), member)
		}
		if string(hdr[58:60]) != "`\n" {
			return nil, fmt.Errorf("release: %s: a bad ar header", filepath.Base(path))
		}
		mname := strings.TrimRight(string(hdr[:16]), " /")
		size, err := strconv.ParseInt(strings.TrimSpace(string(hdr[48:58])), 10, 64)
		if err != nil || size < 0 || size > maxDebMember {
			return nil, fmt.Errorf("release: %s: a bad ar member size", filepath.Base(path))
		}
		pad := size % 2
		if !strings.HasPrefix(mname, member) {
			if _, err := io.CopyN(io.Discard, r, size+pad); err != nil {
				return nil, fmt.Errorf("release: %s is truncated", filepath.Base(path))
			}
			continue
		}
		return tarEntry(io.LimitReader(r, size), strings.TrimPrefix(mname, member), name, limit)
	}
}

// entryMissing is the error of a package that has no file of the name, as against one that could not be read.
type entryMissing struct{ name string }

func (e entryMissing) Error() string { return "release: the package has no " + e.name }

// tarEntry reads file `name` from a possibly compressed tar stream.
func tarEntry(src io.Reader, ext, name string, limit int64) ([]byte, error) {
	var rd io.Reader
	switch ext {
	case "":
		rd = src
	case ".gz":
		g, err := gzip.NewReader(src)
		if err != nil {
			return nil, err
		}
		defer g.Close()
		rd = g
	case ".xz":
		x, err := xz.NewReader(src)
		if err != nil {
			return nil, err
		}
		rd = x
	case ".zst":
		z, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err
		}
		defer z.Close()
		rd = z
	default:
		return nil, fmt.Errorf("release: a .deb member compressed as %q is not read here", ext)
	}
	tr := tar.NewReader(io.LimitReader(rd, maxTarScan))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, entryMissing{name}
		}
		if err != nil {
			return nil, fmt.Errorf("release: the package archive is damaged: %w", err)
		}
		if strings.TrimPrefix(filepath.ToSlash(h.Name), "./") != name {
			continue
		}
		// A link of this name would point the reader of the package at a file that no check here read.
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("release: %s in the package is not a regular file", name)
		}
		if h.Size > limit {
			return nil, fmt.Errorf("release: %s is over %d bytes", name, limit)
		}
		b := make([]byte, h.Size)
		if _, err := io.ReadFull(tr, b); err != nil {
			return nil, err
		}
		return b, nil
	}
}
