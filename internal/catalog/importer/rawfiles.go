package importer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// fileOpener is the one method of fs.FS the importer opens a fetched directory with. The keyring lint reads every call named Open and wants the
// receiver's type to be one the repository declares (it cannot resolve io/fs), so the package names its own.
type fileOpener interface {
	Open(name string) (fs.File, error)
}

func openIn(fsys fs.FS, name string) (fs.File, error) {
	var o fileOpener = fsys
	return o.Open(name)
}

// dataNames are the names of the data files of a source in its directory: `<n>.gz` for the n-th URL, from 0, as the fetch function writes them.
func dataNames(src source.Source) []string {
	n := len(src.URLs)
	if n == 0 {
		n = 1
	}
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%d.gz", i)
	}
	return out
}

// ownsFiles says a source has raw files of its own on disk: a cut of the export keeps the export's files (in the parent's directory, 6.3), a cut of the
// base has none (its file is in the base's body), and the base keeps its body in the database.
func (c *Catalog) ownsFiles(src source.Source) bool {
	return src.Format != source.FormatBase && !(src.Cut != nil && src.Cut.File != "") && src.ID != "base"
}

// filesDir is the directory of the raw tree whose files a source's revisions use: its own, or its parent's for a cut of the export.
func (c *Catalog) filesDir(src source.Source) string {
	if src.Cut != nil && src.Cut.From != "" && src.Cut.File == "" {
		if p, ok := c.cfg.Reg.Get(src.Cut.From); ok {
			return p.Dir()
		}
	}
	return src.Dir()
}

// fileNamesOf are the files of a revision on disk, licence included. A cut's files are its parent's.
func (c *Catalog) fileNamesOf(src source.Source) []string {
	if src.Cut != nil && src.Cut.From != "" && src.Cut.File == "" {
		if p, ok := c.cfg.Reg.Get(src.Cut.From); ok {
			return append(dataNames(p), fetcher.LicenceFile)
		}
	}
	return append(dataNames(src), fetcher.LicenceFile)
}

// openData opens the data files of a stored revision, in registry order; the caller closes them.
func (c *Catalog) openData(src source.Source, sha []byte) ([]io.ReadCloser, error) {
	names := dataNames(src)
	if src.Cut != nil && src.Cut.From != "" && src.Cut.File == "" {
		if p, ok := c.cfg.Reg.Get(src.Cut.From); ok {
			names = dataNames(p)
		}
	}
	dir := c.filesDir(src)
	out := make([]io.ReadCloser, 0, len(names))
	for _, n := range names {
		f, err := c.cfg.Disk.OpenRaw(dir, sha, n)
		if err != nil {
			for _, o := range out {
				_ = o.Close()
			}
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// hasFiles says the raw files of a stored revision are all on disk (3.3: "a source whose accepted revision misses a raw file" is the case that
// loses its etag and blocks the build). A base and a cut of the base have none on disk by design, so they always count as present.
func (c *Catalog) hasFiles(src source.Source, sha []byte) bool {
	if !c.ownsFiles(src) {
		return true
	}
	return c.cfg.Disk.HasRaw(c.filesDir(src), sha, c.fileNamesOf(src))
}

// entryDir is the directory of a fetched entry inside the fetched tree: its source's, by Source.Dir (the registry id with '/' as '~').
func (c *Catalog) entryDir(e fetcher.Entry) string {
	if s, ok := c.cfg.Reg.Get(e.ID); ok {
		return s.Dir()
	}
	return ""
}

// revisionWindow is how many of a source's newest revisions a check of "who still names this hash" reads. A source keeps five sets of raw files and the
// newest ten rejected rows (6.3), so this is above anything that names files.
const revisionWindow = 200

// dropRaw removes the raw directory of a revision whose row has just gone or been rejected, unless another row still names it. The export and its cuts
// keep their files in one directory under one hash (a cut's SHA-256 is the export's, 6.3), so the revision of one is not the only reader of the directory:
// category-ir may be accepted on a hash that the export has just rejected, and a held cut may have the hash the export now keeps as `previous`. The rows of
// every source that shares the directory are read, after the transaction that changed the row has committed, and only a hash that no accepted, previous or
// held row names is removed. A rejected row names no files (6.3). A read that fails leaves the files to the sweep of 3.3, which works from all rows.
func (c *Catalog) dropRaw(ctx context.Context, src source.Source, sha []byte) {
	if !c.ownsFiles(src) {
		return
	}
	dir := c.filesDir(src)
	var sharing []string
	for _, s := range c.cfg.Reg.Sources() {
		if c.ownsFiles(s) && c.filesDir(s) == dir {
			sharing = append(sharing, s.ID)
		}
	}
	used := false
	if err := c.do(ctx, func(tx Tx) error {
		used = false
		for _, id := range sharing {
			rs, err := tx.CatalogRevisionsOf(id, revisionWindow)
			if err != nil {
				return err
			}
			for _, r := range rs {
				if r.State != revRejected && bytes.Equal(r.SHA256, sha) {
					used = true
					return nil
				}
			}
		}
		return nil
	}); err != nil || used {
		return
	}
	_ = c.cfg.Disk.RemoveRaw(dir, sha)
}
