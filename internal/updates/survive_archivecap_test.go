package updates_test

import (
	"errors"
	"fmt"
	"io"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// countingReader counts the bytes the archive reader takes from its source.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// ustarHeader is one 512-byte USTAR header for a regular file called name, with the size field written as the caller says (so a size above what the
// format's twelve digits hold can be tried too) and a checksum that is right, so the reader gets as far as the size.
func ustarHeader(name, sizeField string) []byte {
	b := make([]byte, 512)
	copy(b[0:], name)
	copy(b[100:], "0000644\x00")
	copy(b[124:136], sizeField)
	b[156] = '0'
	copy(b[257:], "ustar\x00")
	copy(b[263:], "00")
	for i := 148; i < 156; i++ {
		b[i] = ' '
	}
	var sum uint64
	for _, c := range b {
		sum += uint64(c)
	}
	copy(b[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

// T-361 (D1), p6-ops 4.3 and 11.4: the manifest entry of a bundle file is capped at MaxArchiveManifest (6 MiB), and the cap is checked from the header,
// before one byte of the entry is read or allocated. ReadArchive of shared/manifest is called through its exported API on a reader that holds one header
// and nothing else, counting what it reads:
//   - a size of MaxArchiveManifest+1 and the largest size the twelve octal digits of USTAR hold (2^36-1) are ErrTooLarge, and exactly 512 bytes (the
//     header) were read;
//   - a size of 1<<40 does not fit the field at all and is a malformed archive, still after the header alone. It pins the parser's refusal of base-256 and
//     does not test the cap (it passes with the cap removed). D1 asked for ErrTooLarge at 1<<40, which a USTAR header cannot express; it is met
//     through the 2^36-1 case above, the largest size the header can say;
//   - a size of exactly MaxArchiveManifest passes the cap: the error is ErrBadArchive and not ErrTooLarge (the entry is then read, and the reader holds nothing, so the
//     archive is truncated).
//
// The cap is also pinned by its number, written here as the literal 6 MiB (spec 4.3), not through the constant: a case built from the constant follows
// an edit of the constant and cannot see it.
//
// Mutations that fail it: the cap removed (the first two are no ErrTooLarge, and the reader asks for the entry's bytes or allocates a gigabyte); the cap
// constant raised (to 64 MiB, say) or lowered: the assertion on its value fails, and so does the literal 6 MiB + 1 case (raised) or the literal exact-6 MiB
// case (lowered); the cap checked after the entry is read (more than 512 bytes are read); `>` turned into `>=` (the exact-cap case becomes ErrTooLarge).
func TestTheManifestEntryOfABundleFileIsCappedFromItsHeader(t *testing.T) {
	if manifest.MaxArchiveManifest != 6<<20 {
		t.Fatalf("MaxArchiveManifest is %d, the spec (4.3) says 6 MiB = %d", int64(manifest.MaxArchiveManifest), 6<<20)
	}
	read := func(header []byte) (int, error) {
		t.Helper()
		src := &countingReader{r: bytesReader(header)}
		_, err := manifest.ReadArchive(src, &signv1.Root{}, signv1.Kind_KIND_UNSPECIFIED, 1,
			func(signv1.Kind) uint64 { return 0 },
			func(string, uint64) (io.WriteCloser, error) { return nil, errors.New("open must not be called") })
		return src.n, err
	}
	octal := func(n uint64) string { return fmt.Sprintf("%011o", n) }

	for _, tc := range []struct {
		name  string
		field string
	}{
		{"one byte over the cap", octal(manifest.MaxArchiveManifest + 1)},
		{"the largest size the field holds", octal(1<<36 - 1)},
	} {
		n, err := read(ustarHeader(manifest.ArchiveManifestName, tc.field))
		if !errors.Is(err, manifest.ErrTooLarge) {
			t.Errorf("%s: error %v, want ErrTooLarge", tc.name, err)
		}
		if n != 512 {
			t.Errorf("%s: %d bytes were read, want only the 512 of the header", tc.name, n)
		}
	}

	// The same two edges written as the literal 6 MiB (not the constant): one byte over is refused from the header, exactly 6 MiB is not.
	if n, err := read(ustarHeader(manifest.ArchiveManifestName, octal(6<<20+1))); !errors.Is(err, manifest.ErrTooLarge) || n != 512 {
		t.Errorf("a size of 6 MiB + 1: error %v after %d bytes, want ErrTooLarge after the header", err, n)
	}
	if _, err := read(ustarHeader(manifest.ArchiveManifestName, octal(6<<20))); errors.Is(err, manifest.ErrTooLarge) {
		t.Errorf("a size of exactly 6 MiB is refused as too large: %v", err)
	}

	// 1<<40 does not fit twelve octal digits. The only way a tar writer can say it is the base-256 form of GNU tar (a high bit, then a big-endian
	// number), which this reader does not take: it is refused as malformed from the header alone, whatever the cap says. This sub-case therefore pins
	// the parser's refusal of base-256 and does not test the cap: it passes with the cap removed. The cap is carried by the two cases above.
	huge := make([]byte, 12)
	huge[0] = 0x80
	huge[6] = 1 // the 11 bytes after the flag are 0x01 followed by five zero bytes: 1<<40
	n, err := read(ustarHeader(manifest.ArchiveManifestName, string(huge)))
	if !errors.Is(err, manifest.ErrBadArchive) || errors.Is(err, manifest.ErrTooLarge) || n != 512 {
		t.Errorf("a size of 1<<40: error %v after %d bytes, want ErrBadArchive after the header", err, n)
	}

	// Exactly the cap is allowed: the entry is asked for, the reader holds nothing after the header, and the refusal is the truncated body (ErrBadArchive),
	// not ErrTooLarge. Fails on a cap lowered by one (a ">=" for the ">"), which gives ErrTooLarge here.
	_, err = read(ustarHeader(manifest.ArchiveManifestName, octal(manifest.MaxArchiveManifest)))
	if !errors.Is(err, manifest.ErrBadArchive) || errors.Is(err, manifest.ErrTooLarge) {
		t.Errorf("a size of exactly the cap: error %v, want ErrBadArchive (a truncated body) and not ErrTooLarge", err)
	}
}

func bytesReader(b []byte) io.Reader { return &sliceReader{b: b} }

type sliceReader struct{ b []byte }

func (s *sliceReader) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.b)
	s.b = s.b[n:]
	return n, nil
}
