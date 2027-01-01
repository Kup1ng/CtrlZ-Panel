package importer

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// scanned is what one pass over the files of a revision learned (6.3): the entry keys of the revision under the key of this accept, its counts, the
// dates of its header and the digest that names it.
type scanned struct {
	// keys are the 8-byte keys of the entries, sorted and without repeats: two revisions are compared by them, under one key, and no name is held.
	keys []uint64
	// perFile are the sorted keys of each file of a source of several files (New Domains), for the check that no name is in two of them.
	perFile [][]uint64
	stats   parse.Stats
	// modes are the entries per mode of a source with `expect_modes` (New Domains).
	modes map[string]int64
	// stamps are the Version and Last modified of the first file's header; same says the Versions of a source of several files are of one
	// generation (check.OneGeneration).
	stamps parse.Stamps
	same   bool
	// sha names the revision: the SHA-256 of the decompressed bytes of the files in registry order and then the licence text. Computed here from
	// what was parsed, not from what a manifest claims.
	sha   []byte
	bytes int64
	// lists is the number of lists of a geosite export.
	lists int64
}

// failure carries the code a source fails with. A source that fails keeps its accepted revision, the others go on (6.1).
type failure struct {
	code updates.Code
	// reason is the `last_error` text the row keeps when it is not an OPS code: `empty`, `held_*`. Never a message from a file.
	reason string
}

func (f *failure) Error() string { return string(f.code) + "/" + f.reason }

func badFile(reason string) *failure { return &failure{code: updates.CodeBadFile, reason: reason} }

// codeOf maps a parse error to the code of the source.
func codeOf(err error) error {
	if err == nil {
		return nil
	}
	var pe *parse.Error
	if errors.As(err, &pe) {
		switch pe.Code {
		case parse.CodeTooLarge:
			return &failure{code: updates.CodeTooLarge, reason: "too_large"}
		case parse.CodeTimeout:
			return err
		}
		return badFile(string(pe.Code))
	}
	return err
}

// scan reads the gzip files of one source. For a cut of the export it reads the export's file and keeps the cut's list; for the export itself it reads
// every list. key is the 16 bytes this accept compares under. licence is hashed after the files.
func scan(ctx context.Context, reg *source.Registry, src source.Source, files []io.Reader, licence []byte, key []byte) (*scanned, error) {
	var k [16]byte
	if len(key) != 16 {
		return nil, errors.New("importer: the compare key is 16 bytes")
	}
	copy(k[:], key)
	h := sha256.New()
	out := &scanned{same: true}
	emit := func(dst *[]uint64) parse.EmitFunc {
		return func(e *parse.Entry) error {
			*dst = append(*dst, e.Key(&k))
			return nil
		}
	}
	specs := parse.SpecForFiles(src)
	switch {
	case src.Cut != nil && src.Cut.List != "":
		parent, ok := reg.Get(src.Cut.From)
		if !ok || len(files) != 1 {
			return nil, badFile("cut_parent")
		}
		zr, err := parse.Gunzip(files[0])
		if err != nil {
			return nil, codeOf(err)
		}
		st, err := parse.Cut(ctx, io.TeeReader(zr, h), parse.SpecFor(parent), parse.SpecFor(src), src.Cut.List, emit(&out.keys))
		if st != nil {
			out.stats = *st
		}
		if err != nil {
			return nil, codeOf(err)
		}
	case src.Format == source.FormatGeositePlan:
		if len(files) != 1 {
			return nil, badFile("files")
		}
		zr, err := parse.Gunzip(files[0])
		if err != nil {
			return nil, codeOf(err)
		}
		st, err := parse.Geosite(ctx, io.TeeReader(zr, h), specs[0], func(_ string, r *parse.GeoRule) error {
			if r == nil || r.Bad || (r.Kind != parse.GeoDomain && r.Kind != parse.GeoFull) {
				return nil
			}
			hh := names.Hash64(k, r.Name.Wire())
			if r.Kind == parse.GeoFull {
				out.keys = append(out.keys, names.ExactKey(hh))
			} else {
				out.keys = append(out.keys, names.SuffixKey(hh))
			}
			return nil
		})
		if st != nil {
			out.stats = *st
			out.lists = st.Lists
		}
		if err != nil {
			return nil, codeOf(err)
		}
	default:
		if len(files) != len(specs) {
			return nil, badFile("files")
		}
		var versions []time.Time
		for i, f := range files {
			zr, err := parse.Gunzip(f)
			if err != nil {
				return nil, codeOf(err)
			}
			var fk []uint64
			st, err := parse.Parse(ctx, io.TeeReader(zr, h), specs[i], emit(&fk))
			if err != nil {
				return nil, codeOf(err)
			}
			out.stats.Bytes += st.Bytes
			out.stats.Lines += st.Lines
			out.stats.Names += st.Names
			out.stats.Entries += st.Entries
			out.stats.Bad += st.Bad
			out.stats.Exceptions += st.Exceptions
			out.stats.UnreadExceptions += st.UnreadExceptions
			out.stats.PatternRemoved += st.PatternRemoved
			for d, n := range st.Drops {
				if out.stats.Drops == nil {
					out.stats.Drops = map[parse.Drop]int64{}
				}
				out.stats.Drops[d] += n
			}
			if len(src.Header.Required) > 0 || src.Header.DateForm != "" {
				sp, err := st.Header.Stamps(src.Header.DateForm, src.Header.Required)
				if err != nil {
					return nil, codeOf(err)
				}
				if i == 0 {
					out.stamps = sp
				}
				versions = append(versions, sp.Version)
			}
			if i == 0 {
				out.stats.Header = st.Header
			}
			slices.Sort(fk)
			out.perFile = append(out.perFile, fk)
			out.keys = append(out.keys, fk...)
		}
		out.same = check.OneGeneration(versions)
		if len(files) > 1 {
			out.modes = map[string]int64{}
			for mode := range src.ExpectModes {
				for _, i := range build.ModeFiles(src, mode, len(files)) {
					out.modes[mode] += int64(len(out.perFile[i]))
				}
			}
		}
	}
	h.Write(licence)
	out.sha = h.Sum(nil)
	slices.Sort(out.keys)
	out.keys = slices.Compact(out.keys)
	out.bytes = out.stats.Bytes
	return out, nil
}

// overlap reports whether a name is in two files of a source of several (7 item 2), over the sorted keys of each.
func overlap(perFile [][]uint64) bool {
	for i := 0; i < len(perFile); i++ {
		for j := i + 1; j < len(perFile); j++ {
			a, b := perFile[i], perFile[j]
			x, y := 0, 0
			for x < len(a) && y < len(b) {
				switch {
				case a[x] == b[y]:
					return true
				case a[x] < b[y]:
					x++
				default:
					y++
				}
			}
		}
	}
	return false
}

// diffCounts counts the keys of next that old lacks and the keys of old that next lacks, over two sorted unique lists.
func diffCounts(old, next []uint64) (added, removed int) {
	i, j := 0, 0
	for i < len(old) && j < len(next) {
		switch {
		case old[i] == next[j]:
			i++
			j++
		case old[i] < next[j]:
			removed++
			i++
		default:
			added++
			j++
		}
	}
	removed += len(old) - i
	added += len(next) - j
	return added, removed
}

// pct says part is more than percent of whole, rounded the way the spec's "30% of the accepted count" reads: strictly more.
func pct(part, whole int64, percent int) bool { return part*100 > whole*int64(percent) }

// errorf wraps with context and never with file content.
func errorf(format string, a ...any) error { return fmt.Errorf("importer: "+format, a...) }

// eachName calls fn with each entry of the files of a source, in file order: the walk that namesOf and the count of 6.8 share, so a cut of the export
// is read the way scan reads it. It returns an error when a file cannot be opened or parsed or the context ends, and for the export itself, whose
// rules are not names. For a cut a parse error that comes after some entries is returned too; namesOf, which wants what it could read, ignores it.
func eachName(ctx context.Context, reg *source.Registry, src source.Source, files []io.Reader, fn func(*parse.Entry)) error {
	emit := func(e *parse.Entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		fn(e)
		return nil
	}
	switch {
	case src.Cut != nil && src.Cut.List != "":
		parent, ok := reg.Get(src.Cut.From)
		if !ok || len(files) != 1 {
			return badFile("cut_parent")
		}
		zr, err := parse.Gunzip(files[0])
		if err != nil {
			return codeOf(err)
		}
		_, err = parse.Cut(ctx, zr, parse.SpecFor(parent), parse.SpecFor(src), src.Cut.List, emit)
		return codeOf(err)
	case src.Format == source.FormatGeositePlan:
		return badFile("files")
	}
	specs := parse.SpecForFiles(src)
	if len(files) != len(specs) {
		return badFile("files")
	}
	for i, f := range files {
		zr, err := parse.Gunzip(f)
		if err != nil {
			return codeOf(err)
		}
		if _, err := parse.Parse(ctx, zr, specs[i], emit); err != nil {
			return codeOf(err)
		}
	}
	return nil
}

// namesOf is the second pass of 6.3: it reads the files again under the same key and returns the names behind the wanted keys, sorted, at most
// sampleMax. The export itself has none (its rules are not names a person reads as a list); a failed read gives no sample, and a sample never fails a run.
func namesOf(ctx context.Context, reg *source.Registry, src source.Source, files []io.Reader, key []byte, want map[uint64]struct{}) []string {
	var k [16]byte
	if len(key) != 16 || len(want) == 0 {
		return nil
	}
	copy(k[:], key)
	var got []string
	err := eachName(ctx, reg, src, files, func(e *parse.Entry) {
		if _, ok := want[e.Key(&k)]; ok && len(got) < sampleMax {
			got = append(got, e.Name.String())
		}
	})
	// A cut keeps what it read before an error, as it always did; any other source gives no sample on one.
	if err != nil && !(src.Cut != nil && src.Cut.List != "") {
		return nil
	}
	slices.Sort(got)
	return got
}
