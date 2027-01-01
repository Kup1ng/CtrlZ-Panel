// Package offline is the build machine's half of the data bundles (p6-catalog 13). `ctrlz-release` runs the same fetch functions the worker
// runs online (internal/catalog/fetcher) and writes the directory that the importers read, so a bundle and an online run reach one parser, one
// accept rule and one builder. What this package adds is only what a bundle needs and an online run does not:
//
//   - the base of a `services` bundle (8.1), which comes from a bundle and nowhere else, judged here with the same base.Judge the importer
//     uses, so a base that the panel would hold or refuse is stopped before anyone signs it;
//   - a check of the finished directory, which is the check of the importer's reader (fetcher.ReadManifest) plus two things the importer does
//     not need to repeat on every run: the hash of each stored file against sources.json, and the absence of any file the manifest does not
//     name. A bundle is signed once and read for years, so a byte that changed between the fetch and the signature, or a stray file that
//     rides in under the signature, is found here and not on a panel.
//
// A `services` bundle may also hold the base alone (Check.BaseOnly, D100): no source is asked, sources.json lists none, and the judged
// base is all there is to sign.
//
// It never signs, never packs and starts no process: `build dir` and `pack` of internal/release do that, and the signature is
// `ctrlz root sign-manifest` with `catalog_offline`. It opens no connection either: every byte comes through the fetch.Getter it is given
// (K4), which is a fake in every test.
package offline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sort"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// BaseDir is the directory of a services bundle that holds the base (8.1), the name the importer reads.
const BaseDir = "base"

// bundleManifest is the name of the signed manifest inside a staged bundle.
const bundleManifest = "manifest.json"

// dirMode and fileMode: the directory is a staging directory of the build machine and is read by the user who made it.
const (
	dirMode  = 0o700
	fileMode = 0o600
)

// Classes are the three classes that have a bundle (13). The order is the one of the table there.
func Classes() []source.Class {
	return []source.Class{source.ClassFilters, source.ClassServices, source.ClassGeoIP}
}

func validClass(c source.Class) bool {
	for _, k := range Classes() {
		if k == c {
			return true
		}
	}
	return false
}

// Check is what the directory is judged against.
type Check struct {
	Class    source.Class
	Registry *source.Registry
	// Now is the build machine's clock. The importer judges the age of a recorded domain answer of the base against the database clock;
	// this is the same rule with the clock the bundle is made on.
	Now func() time.Time
	// Previous is the base this one replaces, optional. Offline it is the only record of the slugs and wire ids that existed before, so
	// without it the rule "an id never names another slug" (SC 9.5) cannot fire here and is left to the panel, which has the whole history.
	Previous fs.FS
	// AllowFailed lets a directory pass in which a source failed. A failed source is recorded in sources.json with its code and no file, and
	// the importer leaves that source's accepted revision alone, so such a bundle is safe; it is refused by default because it is almost
	// never what the person who ran the fetch wanted to sign.
	AllowFailed bool
	// BaseOnly is a services bundle of the base alone (the first catalogue, D100). The person asks for it and it is never guessed from an
	// empty list, because an empty list is otherwise the sign of a fetch that asked nobody. With it the directory must list no source and must
	// hold a base that passes; without it a directory with no source is refused.
	BaseOnly bool
}

// baseOnlyFits refuses BaseOnly for a class that has no base, where it would mean a bundle of nothing.
func (c Check) baseOnlyFits() error {
	if c.BaseOnly && c.Class != source.ClassServices {
		return errors.New("offline: a bundle of the base alone is of the class services")
	}
	return nil
}

// SourceLine is one source of the directory, for the report. It carries closed values only: an id, a result and counts.
type SourceLine struct {
	ID     string
	Result fetcher.Result
	Files  int
}

// Report says what a directory holds.
type Report struct {
	Class   source.Class
	Sources []SourceLine
	// BaseServices is the number of services of the base of a services bundle, 0 for another class.
	BaseServices int
}

// Failed lists the ids of the sources that did not end `ok`. A source that answered not_modified counts as failed here too: this tool sends
// no validator, so such an answer would mean a server that does not follow the protocol, and the fetcher has already refused it.
func (r Report) Failed() []string {
	var out []string
	for _, s := range r.Sources {
		if s.Result != fetcher.ResultOK {
			out = append(out, s.ID)
		}
	}
	return out
}

// Directory judges a finished directory the way the importer will read it, and a little more (see the package comment). It returns the
// report and the first rule that broke. The error text names a rule and an id of the registry, never a value from a file.
func Directory(fsys fs.FS, c Check) (Report, error) {
	if c.Registry == nil || c.Now == nil || !validClass(c.Class) {
		return Report{}, errors.New("offline: a registry, a clock and one of the three classes are required")
	}
	if err := c.baseOnlyFits(); err != nil {
		return Report{}, err
	}
	mf, err := fetcher.ReadManifest(fsys, c.Registry, c.Class)
	if err != nil {
		return Report{}, fmt.Errorf("offline: %w", err)
	}
	rep := Report{Class: c.Class}
	// manifest.json is the signed envelope that a staged bundle holds beside its files (p6-ops 4.3); the importer reads the directory with it
	// there. `build dir` refuses an input of that name, so a directory that is still to be bundled cannot smuggle one in.
	named := map[string]bool{fetcher.ManifestName: true, bundleManifest: true}
	for _, e := range mf.Sources {
		src, _ := c.Registry.Get(e.ID)
		rep.Sources = append(rep.Sources, SourceLine{ID: e.ID, Result: e.Result, Files: len(e.Files)})
		if e.Result.Failed() {
			continue
		}
		dir := src.Dir() + "/"
		if e.Licence != nil {
			named[dir+e.Licence.Name] = true
			if err := verifyBlob(fsys, dir, e.Licence, false, parse.MaxLicenceText); err != nil {
				return rep, fmt.Errorf("offline: %s: licence: %w", e.ID, err)
			}
		}
		for i := range e.Files {
			named[dir+e.Files[i].Name] = true
			if err := verifyBlob(fsys, dir, &e.Files[i], src.Format == source.FormatMMDB, src.MaxBytes); err != nil {
				return rep, fmt.Errorf("offline: %s: %s: %w", e.ID, e.Files[i].Name, err)
			}
		}
	}
	switch {
	case c.BaseOnly && len(rep.Sources) > 0:
		return rep, fmt.Errorf("offline: the directory lists %d source(s), and a bundle of the base alone lists none", len(rep.Sources))
	case !c.BaseOnly && len(rep.Sources) == 0:
		return rep, errNoSource()
	}
	if failed := rep.Failed(); len(failed) > 0 && !c.AllowFailed {
		return rep, fmt.Errorf("offline: %d source(s) did not end ok (first: %s); a bundle without them is allowed only with AllowFailed", len(failed), failed[0])
	}
	if c.Class == source.ClassServices {
		sub, err := fs.Sub(fsys, BaseDir)
		if err != nil {
			return rep, errors.New("offline: a services bundle needs its base/ directory (8.1)")
		}
		files, b, err := judgeBase(sub, c)
		if err != nil {
			return rep, err
		}
		rep.BaseServices = len(b.Services)
		for n := range files {
			named[BaseDir+"/"+n] = true
		}
	}
	return rep, noStrays(fsys, named)
}

// verifyBlob checks one stored file against its entry. A list is stored as gzip of the bytes the upstream sent and its hash is of those
// bytes; a GeoIP file is stored as published and its hash is of the stored bytes (fetcher.Blob). The decompressed length is bounded by
// max, the source's own max_bytes, so a gzip bomb in a hand-edited directory costs a bounded read.
func verifyBlob(fsys fs.FS, dir string, b *fetcher.Blob, stored bool, max int64) error {
	f, err := fs.Stat(fsys, dir+b.Name)
	if err != nil || !f.Mode().IsRegular() {
		return errors.New("the file is not there")
	}
	var opener fileOpener = fsys
	rd, err := opener.Open(dir + b.Name)
	if err != nil {
		return errors.New("the file cannot be opened")
	}
	defer rd.Close()
	var src io.Reader = rd
	if !stored {
		if src, err = parse.Gunzip(rd); err != nil {
			return errors.New("the file is not gzip")
		}
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(src, max+1))
	if err != nil {
		return errors.New("the file cannot be read")
	}
	if n > max {
		return errors.New("the file is above max_bytes")
	}
	if n != b.Size || hex.EncodeToString(h.Sum(nil)) != b.SHA256 {
		return errors.New("the bytes are not the ones sources.json names")
	}
	return nil
}

// noStrays fails on any regular file that the manifest and the base do not name. The bundle's manifest hashes every file it is given, so a
// stray file would be signed like the rest.
func noStrays(fsys fs.FS, named map[string]bool) error {
	var stray []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("offline: the directory holds an entry that is not a regular file")
		}
		if !named[p] {
			stray = append(stray, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(stray) > 0 {
		sort.Strings(stray)
		// The path of a stray file is a name made on this machine, not upstream data, so it is safe to show.
		return fmt.Errorf("offline: %d file(s) that no source or base file names (first: %s)", len(stray), stray[0])
	}
	return nil
}

// judgeBase reads a base directory and judges it as the importer does (importer.acceptBase): the shape of the files, then base.Judge. A
// base refused by a Required line or by the limits of 14 is refused here too. The lines that need a built version (S8, S9, S10) are the
// gate's (`scripts/service-gate`), which a person runs on the release candidate; this is the floor that the panel enforces on its own.
func judgeBase(fsys fs.FS, c Check) (base.Files, *base.Base, error) {
	files, err := base.ReadFS(fsys)
	if err != nil {
		return nil, nil, fmt.Errorf("offline: the base: %w", err)
	}
	b, err := base.Parse(files)
	if err != nil {
		return nil, nil, fmt.Errorf("offline: the base: %w", err)
	}
	var hist []check.HistoryEntry
	if c.Previous != nil {
		pf, err := base.ReadFS(c.Previous)
		if err != nil {
			return nil, nil, fmt.Errorf("offline: the previous base: %w", err)
		}
		pb, err := base.Parse(pf)
		if err != nil {
			return nil, nil, fmt.Errorf("offline: the previous base: %w", err)
		}
		for _, s := range pb.Services {
			hist = append(hist, check.HistoryEntry{Slug: s.Slug, WireID: s.WireID})
		}
	}
	// A sentinel may name a filter only if the registry has it (6.4 item 1), as the gate reads the same list.
	var filters []string
	seen := map[string]bool{}
	for _, m := range c.Registry.Modes() {
		if f := m.Key.Filter(); !seen[f] {
			seen[f] = true
			filters = append(filters, f)
		}
	}
	j := base.Judge(base.JudgeInput{Base: b, History: hist, Now: c.Now(), Filters: filters})
	if j.Refused() {
		var ids []string
		for _, l := range j.Lines {
			if l.Failed() && (l.Required || l.ID == "limits") {
				ids = append(ids, l.ID)
			}
		}
		return nil, nil, fmt.Errorf("offline: the base fails %v", ids)
	}
	return files, b, nil
}

// Fetch is the whole build-machine step of one class: it asks the registry's announced sources through g, writes the directory out (which
// must not exist), adds the base of a services bundle, and judges the result with Directory. On any failure the directory is removed, so a
// half-made bundle never sits where `build dir` would pick it up.
type Fetch struct {
	Check
	// Getter is what the sources are asked through. With BaseOnly none is asked, so none is needed and none is used.
	Getter fetch.Getter
	// Out is the new directory. It is made here, with a mode only its owner can use.
	Out string
	// Base is the directory of the base files (`catalog-data/base` in the workspace), required for a services bundle and refused for another
	// class: the base belongs to the services bundle alone (8.1).
	Base fs.FS
	// Log may be nil. Only closed values are logged.
	Log *slog.Logger
}

// Run does it.
func (f Fetch) Run(ctx context.Context) (Report, error) {
	if (f.Getter == nil && !f.BaseOnly) || f.Out == "" || f.Registry == nil || f.Now == nil || !validClass(f.Class) {
		return Report{}, errors.New("offline: a getter, a directory, a registry, a clock and one of the three classes are required")
	}
	if err := f.baseOnlyFits(); err != nil {
		return Report{}, err
	}
	if (f.Class == source.ClassServices) != (f.Base != nil) {
		return Report{}, errors.New("offline: the base directory belongs to the services bundle and to it alone")
	}
	// The base is judged before the first request: a base that the panel would refuse is no reason to spend a download.
	var baseFiles base.Files
	if f.Base != nil {
		var err error
		if baseFiles, _, err = judgeBase(f.Base, f.Check); err != nil {
			return Report{}, err
		}
	}
	if err := os.Mkdir(f.Out, dirMode); err != nil {
		return Report{}, fmt.Errorf("offline: the output directory: %w", err)
	}
	rep, err := f.run(ctx, baseFiles)
	if err != nil {
		_ = os.RemoveAll(f.Out)
		return rep, err
	}
	return rep, nil
}

func (f Fetch) run(ctx context.Context, baseFiles base.Files) (Report, error) {
	if !f.BaseOnly {
		if err := f.ask(ctx); err != nil {
			return Report{}, err
		}
	}
	root, err := os.OpenRoot(f.Out)
	if err != nil {
		return Report{}, fmt.Errorf("offline: the output directory: %w", err)
	}
	defer root.Close()
	if f.BaseOnly {
		if err := fetcher.WriteEmpty(root, f.Class); err != nil {
			return Report{}, fmt.Errorf("offline: %w", err)
		}
	}
	if f.Base != nil {
		if err := writeBase(root, baseFiles); err != nil {
			return Report{}, err
		}
	}
	return Directory(root.FS(), f.Check)
}

// ask runs the class's fetch function, which writes sources.json and the files of each source into Out.
func (f Fetch) ask(ctx context.Context) error {
	// An empty state: the build machine has no earlier run to condition on, so every announced source is asked for in full, with no
	// validator and no age skip. The bundle is meant to carry whole content.
	ft, err := fetcher.New(fetcher.Config{Registry: f.Registry, State: noState{}, Now: f.Now, Log: f.Log})
	if err != nil {
		return err
	}
	if err := ft.Func(f.Class)(ctx, f.Getter, f.Out); err != nil {
		if errors.Is(err, updates.ErrNoSource) {
			return errNoSource()
		}
		if code, ok := fetch.CodeOf(err); ok {
			return fmt.Errorf("offline: the fetch ended with %s", code)
		}
		return fmt.Errorf("offline: the fetch ended: %w", err)
	}
	return nil
}

// errNoSource is the refusal of a bundle with no source in it, said by the run that asked none and by the check of a directory that
// lists none.
func errNoSource() error {
	return errors.New("offline: the directory holds no source: nothing is announced in the registry, or the class has no online source")
}

// writeBase writes the files that were read and judged, and no other, under base/. Writing from the judged bytes and not copying from the
// source directory means that a file changed on disk between the judgement and the copy cannot get in.
func writeBase(root *os.Root, files base.Files) error {
	if err := root.Mkdir(BaseDir, dirMode); err != nil {
		return fmt.Errorf("offline: the base directory: %w", err)
	}
	return writeBaseFiles(root, BaseDir+"/", files)
}

// writeBaseFiles writes the files of a base under prefix, in the order of their names, each as a new file.
func writeBaseFiles(root *os.Root, prefix string, files base.Files) error {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, err := root.OpenFile(prefix+n, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
		if err != nil {
			return fmt.Errorf("offline: a base file: %w", err)
		}
		if _, err := w.Write(files[n]); err != nil {
			_ = w.Close()
			return fmt.Errorf("offline: a base file: %w", err)
		}
		if err := w.Close(); err != nil {
			return fmt.Errorf("offline: a base file: %w", err)
		}
	}
	return nil
}

// noState is the fetcher's State for a machine with no history.
type noState struct{}

func (noState) Source(context.Context, string) (fetcher.SourceState, error) {
	return fetcher.SourceState{}, nil
}

// fileOpener is the one method of fs.FS that verifyBlob opens with. The keyring lint reads every call named Open and wants the receiver's
// type to be one the repository declares (it cannot resolve io/fs), as the fetcher's and the base reader's own do.
type fileOpener interface {
	Open(name string) (fs.File, error)
}
