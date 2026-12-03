// Package base reads the base of the catalogue (p6-catalog.md 8.1): the directory `base/` of a services bundle, made from
// catalog-data in the workspace, which holds the services, the Iranian lists, the sentinels and the rewrites.
//
// The base is hostile input until it is judged: it arrives in a signed bundle, but a signature says who sent a file, not that the
// file is right. So the reader is closed (a fixed list of file names, no directory, no link), bounded in files and bytes while it
// streams, and strict (unknown fields in the JSON are refused), and Judge applies the lines of 8.7 that decide whether a base is
// accepted. Nothing here opens a database or a socket.
package base

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
)

// The files of a base (8.1). The list is closed: a file that is not named here is a refusal, so a bundle cannot carry a file
// that some later reader would pick up by accident.
const (
	FileServices       = "services.json"
	FileLosses         = "accepted-losses.txt"
	FileNoRedirect     = "no-redirect.txt"
	FileNoRedirectDeny = "no-redirect-deny.txt"
	FileProtected      = "protected.txt"
	FileSentinels      = "sentinels.yaml"
	FileDenylist       = "infra-denylist.txt"
	FileParents        = "parent-domains.txt"
	FileRewrites       = "rewrites.json"
	FileCommon         = "common-domains.txt"
	FileGovernment     = "government.txt"
	FileClickbait      = "clickbait.txt"
	FileDrugs          = "drugs.txt"
)

// Names returns the closed list of file names, in the order a tar holds them.
func Names() []string {
	n := []string{FileServices, FileLosses, FileNoRedirect, FileNoRedirectDeny, FileProtected, FileSentinels, FileDenylist,
		FileParents, FileRewrites, FileCommon, FileGovernment, FileClickbait, FileDrugs}
	sort.Strings(n)
	return n
}

func known(name string) bool {
	for _, n := range Names() {
		if n == name {
			return true
		}
	}
	return false
}

// The bounds of one base. The revision keeps the whole tar in a column of at most 16 MiB (3.2 item 2), so a base that does not fit
// there could not be accepted anyway; the unpacked bound stops a gzip bomb before it is held.
const (
	limitPacked   = 16 << 20
	limitUnpacked = 64 << 20
)

// Files is the content of a base by file name. A missing file is an empty one, because a list may be empty; services.json is the
// only file Parse insists on.
type Files map[string][]byte

// ErrBase is wrapped by every refusal of the reader, so a caller can tell a bad base from a failed disk.
var ErrBase = errors.New("base refused")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBase, fmt.Sprintf(format, a...))
}

// fileOpener is the one method of fs.FS that ReadFS uses. The keyring lint reads every call named Open and wants the receiver's
// type to be one the repository declares (it cannot resolve io/fs), so the reader names its own.
type fileOpener interface {
	Open(name string) (fs.File, error)
}

// ReadFS reads a directory of a base. Only the closed list of names is read, each as a regular file, and the whole stays within
// the unpacked bound.
func ReadFS(fsys fs.FS) (Files, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("base directory: %w", err)
	}
	var opener fileOpener = fsys
	out := Files{}
	total := 0
	for _, e := range entries {
		if !known(e.Name()) {
			return nil, refuse("unexpected entry %q", e.Name())
		}
		if !e.Type().IsRegular() {
			return nil, refuse("%q is not a regular file", e.Name())
		}
		f, err := opener.Open(e.Name())
		if err != nil {
			return nil, fmt.Errorf("base file %s: %w", e.Name(), err)
		}
		b, err := io.ReadAll(io.LimitReader(f, int64(limitUnpacked-total)+1))
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("base file %s: %w", e.Name(), err)
		}
		total += len(b)
		if total > limitUnpacked {
			return nil, refuse("more than %d bytes", limitUnpacked)
		}
		out[e.Name()] = b
	}
	return out, nil
}

// ReadTar reads the gzip tar a base revision keeps in its `body` column. It refuses a name outside the closed list, a name twice, a
// file that is not regular, a path, and more bytes than the unpacked bound, counted as they stream.
func ReadTar(r io.Reader) (Files, error) {
	zr, err := gzip.NewReader(io.LimitReader(r, limitPacked+1))
	if err != nil {
		return nil, refuse("not a gzip file")
	}
	defer zr.Close()
	tr := tar.NewReader(io.LimitReader(zr, limitUnpacked+1))
	out := Files{}
	total := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, refuse("unreadable tar")
		}
		switch {
		case h.Typeflag != tar.TypeReg:
			return nil, refuse("%q is not a regular file", h.Name)
		case !known(h.Name):
			return nil, refuse("unexpected entry %q", h.Name)
		case out[h.Name] != nil:
			return nil, refuse("%q appears twice", h.Name)
		case h.Size < 0 || h.Size > limitUnpacked:
			return nil, refuse("%q is too large", h.Name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, int64(limitUnpacked-total)+1))
		if err != nil {
			return nil, refuse("unreadable tar")
		}
		total += len(b)
		if total > limitUnpacked {
			return nil, refuse("more than %d bytes", limitUnpacked)
		}
		if b == nil {
			b = []byte{}
		}
		out[h.Name] = b
	}
	return out, nil
}

// WriteTar packs a base as the gzip tar the revision keeps. The bytes are a function of the content alone (sorted names, no
// time, no owner), so the same base always has the same body and two imports of one directory give one SHA-256.
func WriteTar(f Files) ([]byte, error) {
	for n := range f {
		if !known(n) {
			return nil, refuse("unexpected entry %q", n)
		}
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	for _, n := range Names() {
		b, ok := f[n]
		if !ok {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(b); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > limitPacked {
		return nil, refuse("the packed base is %d bytes, over %d", buf.Len(), limitPacked)
	}
	return buf.Bytes(), nil
}
