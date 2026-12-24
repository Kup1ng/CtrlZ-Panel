package realrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// ErrNothingPinned is a run before any source has a licence hash: none from the pins file, none in the registry.
var ErrNothingPinned = errors.New("realrun: no approved source is announced with a licence hash; run the licence mode and pin first")

// Summary counts what did not pass.
type Summary struct {
	// Sources are the sources and cuts that were judged.
	Sources int
	// Problems are those that failed, were refused or would be held for a person, and each reason a release built of them would be
	// refused for.
	Problems int
	// NotPinned are approved sources with no pin in this run's copy of the registry, which were therefore not fetched.
	NotPinned int
}

// onlyApproved is the fetch function's view of the store: nothing was ever fetched, and every source outside the approved list is
// off, so an announced source that is not in the owner's table is still not asked for.
type onlyApproved []string

func (o onlyApproved) Source(_ context.Context, id string) (fetcher.SourceState, error) {
	return fetcher.SourceState{Off: !slices.Contains(o, id)}, nil
}

// run is the state of one Run.
type run struct {
	Config
	now     time.Time
	work    string
	revs    *revisions
	sum     Summary
	entries map[string]fetcher.Entry
	// accepted are the sources a panel would accept as they are (S8).
	accepted map[string]bool
	// entryCount is the distinct entries of each list that parsed.
	entryCount map[string]int64
	// requests are what the fetch functions asked and got, for a source that failed.
	requests *recorder
	// explained are the parse failures already reported, by source file, code and line.
	explained map[string]string
}

// Run is the second mode: every pinned source is fetched and judged, the tables are built and the counts of 17.7 are printed. A
// source that is down, changed its licence or breaks a rule is reported and the others go on. The error is for what stops the
// whole run.
func Run(ctx context.Context, c Config) (Summary, error) {
	if err := c.check(); err != nil {
		return Summary{}, err
	}
	sources := c.approved()
	if !slices.ContainsFunc(sources, func(s source.Source) bool { return s.Fetchable() }) {
		return Summary{}, ErrNothingPinned
	}
	work, err := os.MkdirTemp(c.WorkDir, "ctrlz-r1-")
	if err != nil {
		return Summary{}, fmt.Errorf("realrun: a work directory: %w", err)
	}
	// Nothing fetched outlives the run.
	defer func() { _ = os.RemoveAll(work) }()
	r := &run{Config: c, now: c.Now(), work: work, revs: newRevisions(), entries: map[string]fetcher.Entry{}, accepted: map[string]bool{},
		entryCount: map[string]int64{}, requests: newRecorder(c.Getter, sources), explained: map[string]string{}}
	if err := r.fetchAll(ctx); err != nil {
		return r.sum, err
	}
	r.peakMemory("fetch")
	start := appclock.Now()
	for _, s := range sources {
		if err := r.source(ctx, s); err != nil {
			return r.sum, err
		}
	}
	judged := appclock.Now().Sub(start)
	r.peakMemory("judge")
	if err := r.tables(ctx, judged); err != nil {
		return r.sum, err
	}
	r.peakMemory("tables")
	r.line("summary", "mode", "run", "sources", r.sum.Sources, "problems", r.sum.Problems, "not_pinned", r.sum.NotPinned)
	return r.sum, nil
}

func (r *run) classDir(class source.Class) string { return filepath.Join(r.work, string(class)) }

// fetchAll runs the product's fetch function of each class into its own directory. A class that cannot go on (the clock, the disk)
// does not stop the others.
func (r *run) fetchAll(ctx context.Context) error {
	f, err := fetcher.New(fetcher.Config{Registry: r.Registry, State: onlyApproved(r.Approved), Now: r.Now})
	if err != nil {
		return err
	}
	for _, class := range []source.Class{source.ClassFilters, source.ClassServices, source.ClassGeoIP} {
		dir := r.classDir(class)
		if err := os.Mkdir(dir, 0o700); err != nil {
			return fmt.Errorf("realrun: a class directory: %w", err)
		}
		start := appclock.Now()
		err := f.Func(class)(ctx, r.requests, dir)
		seconds := int(appclock.Now().Sub(start).Seconds())
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Nothing of the class is announced in this run's copy of the registry, so nothing was asked for. Each such source has its own
		// not_pinned line, and a reader of the log must not take the class for a fetch that failed.
		if errors.Is(err, updates.ErrNoSource) {
			r.line("fetch", "class", class, "seconds", seconds, "result", "no_source")
			continue
		}
		if err != nil {
			// The error's text can name a URL or a path; only its code is printed.
			code := "failed"
			if c, ok := fetch.CodeOf(err); ok {
				code = string(c)
			}
			r.line("fetch", "class", class, "seconds", seconds, "result", code)
			continue
		}
		m, err := fetcher.ReadManifest(os.DirFS(dir), r.Registry, class)
		if err != nil {
			return err
		}
		r.line("fetch", "class", class, "seconds", seconds, "result", "ok", "sources", len(m.Sources))
		for _, e := range m.Sources {
			r.entries[e.ID] = e
		}
	}
	return nil
}

// source reports one approved source, and the cuts read from it.
func (r *run) source(ctx context.Context, s source.Source) error {
	if !s.Fetchable() {
		r.sum.NotPinned++
		r.line("source", "id", s.ID, "result", "not_pinned")
		// Its licence line is printed here too, so that it can be pinned without another run of the licence mode.
		if a := getLicence(ctx, r.Getter, s.LicenceURL); a.code == "" {
			r.printLicence(s, a.text)
		} else {
			r.line("licence", "id", s.ID, "result", a.code, "status", a.status, "url", s.LicenceURL)
		}
		return nil
	}
	e, ran := r.entries[s.ID]
	switch {
	case !ran:
		r.problem(s.ID, "not_run")
		r.printRequests(s)
		return nil
	case e.Result != fetcher.ResultOK:
		r.problem(s.ID, string(e.Result))
		r.printRequests(s)
		return nil
	}
	dir := filepath.Join(r.classDir(s.Class), s.Dir())
	text, err := readLicence(filepath.Join(dir, fetcher.LicenceFile))
	if err != nil {
		r.problem(s.ID, "bad_file")
		return nil
	}
	sum := sha256.Sum256(text)
	licence := "pinned"
	if want, ok := s.LicenceHash(); !ok || hex.EncodeToString(want) != hex.EncodeToString(sum[:]) {
		licence = "changed"
		hash := hex.EncodeToString(sum[:])
		r.line("licence", "id", s.ID, "result", "changed", "bytes", len(text), "declared", s.Licence, "looks", licenceFamily(text), "url", s.LicenceURL, "sha256", hash)
		r.printText(hash, text)
	}
	if s.Format == source.FormatMMDB {
		return r.geoip(ctx, s, e, licence)
	}
	var paths []string
	raw := int64(0)
	for _, f := range e.Files {
		paths = append(paths, filepath.Join(dir, f.Name))
		raw += f.Size
	}
	if err := r.list(ctx, s, paths, text, licence, raw); err != nil {
		return err
	}
	for _, cut := range r.Registry.Sources() {
		if cut.Cut != nil && cut.Cut.From == s.ID {
			if err := r.list(ctx, cut, paths, text, licence, -1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *run) problem(id, result string) {
	r.sum.Sources++
	r.sum.Problems++
	r.line("source", "id", id, "result", result)
}

// list judges a text source or a cut of the export as the importer judges its first revision, and prints what was measured.
// raw is the size of the fetched body, negative for a cut.
func (r *run) list(ctx context.Context, s source.Source, paths []string, text []byte, licence string, raw int64) error {
	files, closeAll, err := openAll(paths)
	if err != nil {
		return err
	}
	defer closeAll()
	readers := make([]io.Reader, len(files))
	for i, f := range files {
		readers[i] = f
	}
	got, err := importer.JudgeFirst(ctx, r.Registry, s, readers, text, r.now)
	if err != nil {
		return err
	}
	if got.Refused != "" {
		r.problem(s.ID, "refused_"+got.Refused)
		return r.tryExplain(ctx, s, paths, got.Refused)
	}
	r.sum.Sources++
	result := "ok"
	if len(got.Holds) > 0 {
		result = "held"
		r.sum.Problems++
	}
	kv := []any{"id", s.ID, "result", result, "licence", licence, "entries", got.Entries, "lines", got.Lines, "bad", got.Bad,
		"holds", words(got.Holds), "sha256", hex.EncodeToString(got.Digest)}
	// A cut reads the export, so the sizes are the export's and are printed on its line alone.
	if raw >= 0 {
		kv = append(kv, "bytes", got.Bytes, "max_bytes", s.MaxBytes, "raw_bytes", raw)
	}
	if len(s.ExpectModes) == 0 && s.Expect.Max > 0 {
		kv = append(kv, "expect_min", s.Expect.Min, "expect_max", s.Expect.Max, "expect", within(s.Expect, got.Entries))
	}
	if got.Lists > 0 {
		kv = append(kv, "lists", got.Lists)
	}
	if got.Addresses > 0 {
		kv = append(kv, "addresses", got.Addresses)
	}
	if got.UnreadExceptions > 0 {
		kv = append(kv, "exceptions", got.Exceptions, "unread_exceptions", got.UnreadExceptions)
	}
	// Said even when it is 0: a run that accepts a list with allow rules must show what its wildcard rules took.
	if got.Exceptions > 0 {
		kv = append(kv, "removed_by_pattern", got.PatternRemoved)
	}
	if !got.Version.IsZero() {
		kv = append(kv, "version", stamp(got.Version))
	}
	if !got.Modified.IsZero() {
		age := r.now.Sub(got.Modified)
		kv = append(kv, "modified", stamp(got.Modified), "age_hours", int(age.Hours()))
		if s.MaxAge.Std() > 0 {
			kv = append(kv, "stale", yes(age > s.MaxAge.Std()))
		}
	}
	r.line("source", kv...)
	for _, mode := range sortedKeys(s.ExpectModes) {
		e, n := s.ExpectModes[mode], got.Modes[mode]
		r.line("source-mode", "id", s.ID, "mode", mode, "entries", n, "expect_min", e.Min, "expect_max", e.Max, "expect", within(e, n), "near_max", yes(e.NearMax(n)))
	}
	// Every source that parsed goes into the tables, held or not: the run measures the tables of what a person would then accept.
	r.revs.add(s.ID, paths, got.Modified)
	r.entryCount[s.ID] = got.Entries
	if len(got.Holds) == 0 && licence == "pinned" {
		r.accepted[s.ID] = true
	}
	// A list with many bad lines is read again for their form, held or not: a short list holds up to five before parse_rate. So is
	// one with allow rules left out, whose form is what a person needs to read them.
	switch {
	case parseBadly(got.Bad, got.Lines-got.Addresses):
		return r.tryExplain(ctx, s, paths, "parse_rate")
	case got.UnreadExceptions > 0:
		return r.tryExplain(ctx, s, paths, string(parse.CodeException))
	}
	return nil
}

// geoip judges the three DB-IP files with the importer's own staging and checks (10.1).
func (r *run) geoip(ctx context.Context, s source.Source, e fetcher.Entry, licence string) error {
	work := filepath.Join(r.work, "geoip-staged")
	if err := os.Mkdir(work, 0o700); err != nil {
		return fmt.Errorf("realrun: the geoip directory: %w", err)
	}
	raw := int64(0)
	for _, f := range e.Files {
		raw += f.Size
	}
	start := appclock.Now()
	got, err := geoipimport.JudgeFirst(ctx, r.Registry, os.DirFS(r.classDir(s.Class)), e, work, r.now)
	if err != nil {
		return err
	}
	seconds := int(appclock.Now().Sub(start).Seconds())
	r.knownMismatch(got.KnownMismatch)
	if got.Refused != "" {
		r.problem(s.ID, "refused_"+got.Refused)
		return nil
	}
	r.sum.Sources++
	result := "ok"
	if len(got.Holds) > 0 {
		result = "held"
		r.sum.Problems++
	}
	v4, v6 := s.ExpectModes["ir_ipv4"], s.ExpectModes["ir_ipv6_64s"]
	r.line("source", "id", s.ID, "result", result, "licence", licence, "holds", words(got.Holds), "month", e.Month, "raw_bytes", raw, "bytes", got.Bytes,
		"max_bytes", s.MaxBytes, "built", stamp(got.Built), "seconds", seconds, "city_nodes", got.CityNodes, "asn_nodes", got.ASNNodes,
		"country_nodes", got.CountryNodes, "asn_names", got.ASNNames, "ir_ipv4", got.IRv4, "ir_ipv4_expect", within(v4, int64(got.IRv4)),
		"ir_ipv6_64s", got.IRv6, "ir_ipv6_64s_expect", within(v6, int64(got.IRv6)))
	return nil
}

// tryExplain is explain without the power to end the run: what it says is help for a person, and the other sources and the
// tables are worth more than it. Only the context ends the run.
func (r *run) tryExplain(ctx context.Context, s source.Source, paths []string, word string) error {
	if err := r.explain(ctx, s, paths, word); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.line("explain", "id", s.ID, "result", "failed")
	}
	return nil
}

// knownMismatch prints every address of the compiled list of 10.1 that the Country file places elsewhere. The address and the
// expected country are this repository's constants; the found one is a country code of the file.
func (r *run) knownMismatch(list []geoipimport.KnownMismatch) {
	for _, k := range list {
		r.line("known-mismatch", "kind", geoip.KindCountry, "check", geoip.ReasonKnown, "addr", k.Addr, "expected", k.Want, "found", k.Got)
	}
}

func readLicence(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	zr, err := parse.Gunzip(f)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(zr, parse.MaxLicenceText+1))
	if err != nil {
		return nil, err
	}
	if err := parse.CheckLicenceText(b); err != nil {
		return nil, err
	}
	return b, nil
}

func openAll(paths []string) ([]io.ReadCloser, func(), error) {
	var files []io.ReadCloser
	closeAll := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("realrun: a fetched file: %w", err)
		}
		files = append(files, f)
	}
	return files, closeAll, nil
}

func within(e source.Expect, n int64) string {
	switch {
	case n < e.Min:
		return "below"
	case n > e.Max:
		return "above"
	}
	return "within"
}

func words(w []string) string {
	if len(w) == 0 {
		return "none"
	}
	return strings.Join(w, ",")
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04Z") }
