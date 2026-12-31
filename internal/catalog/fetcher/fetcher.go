// Package fetcher is the online half of the catalogue's three update classes (p6-catalog 6.1, 6.2): the FetchFunc that OPS's scheduler
// calls for `filters`, `services` and `geoip`. It asks the sources of the registry for their files through the one fetch client
// (internal/fetch, p6-ops 6.5) and writes the directory that CAT's importer reads: `sources.json`, `<source>/<n>.gz` and
// `<source>/licence.gz`. A bundle holds the same directory, so one parser and one builder serve both paths, and `ctrlz-release` runs
// these same functions on the build machine.
//
// What it does not do. It never parses a list (the importer does, with the limits of 14, while it streams), never compares a
// revision with the accepted one (6.3) and never decides what a failed source means for a class: it records the source's code and goes
// on. It opens no connection: every byte comes through the fetch.Getter it is handed, which is a fake in every test, so no test of
// this package can reach the internet (K4).
//
// Nothing is fetched until the owner has been told (fixed rule 4, p6-catalog 17.7): a source whose `announced` is empty is skipped by
// a class run and refused by fetchOne, so the day the registry gains a date is the day the first byte moves, and not before. A class
// with no such source gets no fetch function in the worker (Fetches), and a run that asks no source is an error and never an empty
// directory (p6-ops 6.7), so nothing that was not fetched is recorded as fetched.
package fetcher

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"log/slog"
	"net/url"
	"os"
	"path"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// ErrNotAnnounced is what fetchOne answers for a source the owner was not told about. A class run skips such a source instead, so a
// registry that is mostly unannounced does not make every run fail.
var ErrNotAnnounced = errors.New("fetcher: the source is not announced")

const (
	// hostsAtOnce bounds the requests in flight (6.2: "at most 4 hosts at once"); with a turn for each host (pace.go) it also
	// holds "one request a host".
	hostsAtOnce = 4
	// checksumBytes is the cap of a published checksum file: a hash, a name and a newline. manifestBytes is the cap of the
	// manifest of a split list, a few names.
	checksumBytes = 4096
	manifestBytes = 4096
	// periodSlackDiv: a source is skipped only when it is younger than its period less a tenth of it. The scheduler tries a class an
	// interval after its last try began, and a source's last success lands minutes after that, so the same interval later the source
	// is a few minutes younger than its period; without the slack it would be skipped every second run and fetched every second day.
	periodSlackDiv = 10
	// fileMode and dirMode: the directory is the staging directory of one run and is read by the process that wrote it.
	fileMode = 0o600
	dirMode  = 0o700
)

// SourceState is what the fetch needs to know of a source's history, from the store (3.2 item 1 and 2). The zero value is a source
// that is on and was never fetched.
type SourceState struct {
	// Off is the admin's switch (5.5): an off source is not fetched, and its modes are built from the others.
	Off bool
	// LastSuccess is `last_success_at`: the time of the newest content that passed 6.2, a 304 included. Zero when there is none.
	LastSuccess time.Time
	// ETag is the validator of the last body fetched online, which the store clears when a bundle brings other content and on a
	// reopen (6.2).
	ETag string
	// LicenceSHA256 is the hash of the licence text of the newest revision. The validator is sent only while the text at the
	// licence URL still has this hash, so a changed licence arrives with a body even when the body is the same (6.2).
	LicenceSHA256 []byte
}

// State is the seam to the store. S2's importer implements it over `catalog_sources` and `catalog_revisions`; a test gives a map.
// It is read once for each source at the start of a run.
type State interface {
	Source(ctx context.Context, id string) (SourceState, error)
}

// Config is what the fetch functions are built from.
type Config struct {
	Registry *source.Registry
	State    State
	// Now is the panel clock. It names the month of a GeoIP file and stamps each entry; no decision about a revision uses it.
	Now func() time.Time
	// Log may be nil. Only closed values are logged (a unit name, never a URL, a header or a body).
	Log *slog.Logger
	// RawLimit is the budget of the compressed files of one run; zero means source.MaxRawBytes. A test lowers it.
	RawLimit int64
	// Wait sits out the pauses of the pacing (pace.go); nil waits for real. A test records them.
	Wait func(context.Context, time.Duration) error
}

// Fetcher builds the fetch functions of the three classes.
type Fetcher struct {
	reg   *source.Registry
	state State
	now   func() time.Time
	log   *slog.Logger
	raw   int64
	wait  func(context.Context, time.Duration) error
}

// New checks the configuration. A fetcher with no registry, store or clock would fetch the wrong thing quietly.
func New(cfg Config) (*Fetcher, error) {
	if cfg.Registry == nil || cfg.State == nil || cfg.Now == nil {
		return nil, errors.New("fetcher: registry, state and clock are required")
	}
	raw := cfg.RawLimit
	if raw <= 0 {
		raw = source.MaxRawBytes
	}
	wait := cfg.Wait
	if wait == nil {
		wait = sleep
	}
	return &Fetcher{reg: cfg.Registry, state: cfg.State, now: cfg.Now, log: cfg.Log, raw: raw, wait: wait}, nil
}

// Func is the fetch function of one class, to register with the engine.
func (f *Fetcher) Func(class source.Class) updates.FetchFunc {
	return func(ctx context.Context, g fetch.Getter, dir string) error { return f.run(ctx, g, class, dir) }
}

// Funcs are the three, keyed as the engine's Config.Fetchers is.
func (f *Fetcher) Funcs() map[updates.Class]updates.FetchFunc {
	return map[updates.Class]updates.FetchFunc{
		updates.ClassFilters:  f.Func(source.ClassFilters),
		updates.ClassServices: f.Func(source.ClassServices),
		updates.ClassGeoIP:    f.Func(source.ClassGeoIP),
	}
}

// Hosts is the list the fetch client's catalogue class is configured with: the hosts of every class's sources, since the client has one
// catalogue class for the three (fetch.ClassCatalog).
func Hosts(reg *source.Registry) []string {
	set := map[string]bool{}
	for _, c := range []source.Class{source.ClassFilters, source.ClassServices, source.ClassGeoIP} {
		for _, h := range reg.Hosts(c) {
			set[h] = true
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// unit names a goroutine for the line safego writes when one panics.
type unit string

const unitSource unit = "catalog_fetch_source"

// Valid reports membership.
func (u unit) Valid() bool { return u == unitSource }

// job is one source to fetch with the state it was read with.
type job struct {
	src source.Source
	st  SourceState
}

// Fetches says the panel may ask a source of the class: the registry is not the offline lab one, and it announces a source of the class
// that has an address. It is the one rule of which classes get a fetch function (p6-ops 6.7 rule 1); Register and the worker's geoip
// wiring both ask it. The admin's switch of a source is not part of it, because that changes while the worker runs.
func Fetches(reg *source.Registry, class source.Class) bool {
	if reg.Offline() {
		return false
	}
	for _, s := range reg.Sources() {
		if s.Class == class && s.Online() && s.Fetchable() {
			return true
		}
	}
	return false
}

// selected lists the sources a run of the class asks for, in registry order: online, announced, on, and not younger than their
// period (less the slack). on says at least one announced source of the class is switched on, young or not.
func (f *Fetcher) selected(ctx context.Context, class source.Class) (out []job, on bool, err error) {
	now := f.now()
	for _, s := range f.reg.Sources() {
		if s.Class != class || !s.Online() || !s.Fetchable() {
			continue
		}
		st, err := f.state.Source(ctx, s.ID)
		if err != nil {
			return nil, false, fmt.Errorf("fetcher: state of a source: %w", err)
		}
		if st.Off {
			continue
		}
		on = true
		p := s.Period.Std()
		if !st.LastSuccess.IsZero() && now.Sub(st.LastSuccess) < p-p/periodSlackDiv {
			continue
		}
		out = append(out, job{src: s, st: st})
	}
	return out, on, nil
}

// run is one class's FetchFunc. It returns an error for a run that asks no source (updates.ErrNoSource, updates.ErrNothingDue: nothing
// is written), and otherwise only for a run that cannot go on: the context ended, the clock is wrong (every answer of a data class
// would be refused the same way), the directory cannot be written or a source panicked. A source that failed is an entry with its
// code, and the rest go on (6.1).
func (f *Fetcher) run(ctx context.Context, g fetch.Getter, class source.Class, dir string) error {
	jobs, on, err := f.selected(ctx, class)
	switch {
	case err != nil:
		return err
	case len(jobs) == 0 && on:
		return updates.ErrNothingDue
	case len(jobs) == 0:
		return updates.ErrNoSource
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("fetcher: open the directory: %w", err)
	}
	defer root.Close()

	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r := &run{f: f, root: root, pace: newPacer(g, f.reg.Providers(), f.wait), licences: map[string]*licence{}, cancel: cancel}
	entries := make([]Entry, len(jobs))
	done := make([]bool, len(jobs))

	// Each source has a goroutine of its own, and what is bounded is the requests in flight (pacer.places). A fixed set of
	// workers would leave sources unasked while the workers sit out another provider's wait.
	var wg sync.WaitGroup
	for i := range jobs {
		wg.Add(1)
		safego.Go(f.log, unitSource, func() {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			var e Entry
			var ferr error
			if safego.Run(f.log, unitSource, func() { e, ferr = r.source(ctx, jobs[i]) }) {
				ferr = errors.New("fetcher: a source panicked")
			}
			if ferr != nil {
				r.abort(ferr)
				return
			}
			entries[i], done[i] = e, true
		})
	}
	wg.Wait()
	if err := r.err(); err != nil {
		return err
	}
	// A caller whose context ended while no source had failed: the entries are a part of the run, and a part is never written.
	if err := parent.Err(); err != nil {
		return err
	}
	m := Manifest{Version: manifestVersion, Class: class, Sources: make([]Entry, 0, len(jobs))}
	for i := range entries {
		if done[i] {
			m.Sources = append(m.Sources, entries[i])
		}
	}
	return writeManifest(root, &m)
}

// WriteEmpty writes the sources.json of a directory that lists no source: the services bundle of the base alone (p6-catalog 13.1 item 4),
// for which no source is asked. It is here because the form of the file is the fetcher's: ReadManifest reads it, and no other code writes it.
func WriteEmpty(root *os.Root, class source.Class) error {
	return writeManifest(root, &Manifest{Version: manifestVersion, Class: class, Sources: []Entry{}})
}

func writeManifest(root *os.Root, m *Manifest) error {
	b, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("fetcher: sources.json: %w", err)
	}
	if len(b) > source.MaxSourcesJSON {
		return errors.New("fetcher: sources.json is above its size limit")
	}
	f, err := root.OpenFile(ManifestName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return fmt.Errorf("fetcher: sources.json: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("fetcher: sources.json: %w", err)
	}
	return f.Close()
}

// run is the state of one class run, shared by its workers.
type run struct {
	f      *Fetcher
	root   *os.Root
	pace   *pacer
	cancel context.CancelFunc
	used   atomic.Int64 // compressed bytes on disk, against Fetcher.raw

	mu    sync.Mutex
	fatal error

	licMu    sync.Mutex
	licences map[string]*licence
}

// abort records the first reason the run cannot go on and stops the others. Later errors are the others' reaction to the cancel.
func (r *run) abort(err error) {
	r.mu.Lock()
	if r.fatal == nil {
		r.fatal = err
	}
	r.mu.Unlock()
	r.cancel()
}

func (r *run) err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fatal
}

// failure is the end of one source with a code of OPS 6.6: not an error of the run.
type failure struct {
	code updates.Code
	// status is the HTTP status behind a refusal, so the GeoIP month fallback can tell "not published yet" (404) from a refusal of this client.
	status int
}

func (f failure) Error() string { return string(f.code) }

// classify turns the error of a Get into either a failure of the source or an error of the run. sinkErr is the error of the writer the
// Get was given, which Get returns unchanged.
func classify(ctx context.Context, err, sinkErr error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if sinkErr != nil {
		// The module's own byte budget and a full disk are the same code for the operator (17.5): this source fails with no_space and the
		// run goes on, since the next source may be small enough or the space may have been freed.
		if errors.Is(sinkErr, errRawLimit) || errors.Is(sinkErr, errDiskFull()) {
			return failure{code: updates.CodeNoSpace}
		}
		return fmt.Errorf("fetcher: write: %w", sinkErr)
	}
	if code, ok := fetch.CodeOf(err); ok {
		switch code {
		case fetch.CodeClockWrong:
			return err
		case fetch.CodeTooLarge:
			return failure{code: updates.CodeTooLarge}
		case fetch.CodeRefused:
			var fe *fetch.Error
			st := 0
			if errors.As(err, &fe) {
				st = fe.Status
			}
			return failure{code: updates.CodeRefused, status: st}
		}
	}
	return failure{code: updates.CodeUnreachable}
}

// source fetches one source. The error is the run's: a failed source is an Entry with its code.
func (r *run) source(ctx context.Context, j job) (Entry, error) {
	e, err := r.fetchOne(ctx, j)
	var fl failure
	if errors.As(err, &fl) {
		return Entry{ID: j.src.ID, Result: Result(fl.code), FetchedAt: r.f.now().UTC()}, nil
	}
	return e, err
}

// fetchOne does the steps of a source in the order of 6.2: licence text, then the data, then the published checksum. A failure leaves
// no file of the source in the directory.
func (r *run) fetchOne(ctx context.Context, j job) (Entry, error) {
	s := &j.src
	if !s.Fetchable() {
		return Entry{}, ErrNotAnnounced
	}
	dirName := s.Dir()
	if err := r.root.Mkdir(dirName, dirMode); err != nil {
		return Entry{}, fmt.Errorf("fetcher: make a source directory: %w", err)
	}
	var stored atomic.Int64
	e, err := r.pull(ctx, j, dirName, &stored)
	if err != nil {
		// Whatever the cause, nothing of this source stays: a run that goes on must not leave half a source, and one that ends is
		// removed by the engine anyway.
		_ = r.root.RemoveAll(dirName)
		r.used.Add(-stored.Load())
		return Entry{}, err
	}
	return e, nil
}

func (r *run) pull(ctx context.Context, j job, dirName string, stored *atomic.Int64) (Entry, error) {
	s := &j.src
	e := Entry{ID: s.ID}

	g := r.pace.source()
	lic, err := r.licenceOf(ctx, g, s.LicenceURL)
	if err != nil {
		return Entry{}, err
	}
	licSum := sha256.Sum256(lic)
	if err := r.writeLicence(dirName, lic, stored); err != nil {
		return Entry{}, err
	}
	e.Licence = &Blob{Name: LicenceFile, SHA256: hex.EncodeToString(licSum[:]), Size: int64(len(lic))}

	// The validator goes only on a source of one data file whose licence text is still the newest revision's (6.2).
	sent := ""
	if len(s.URLs) == 1 && s.MaxParts == 0 && j.st.ETag != "" && bytes.Equal(j.st.LicenceSHA256, licSum[:]) {
		if v, ok := parse.PrintableASCII(j.st.ETag, etagLimit); ok {
			sent = v
		}
	}

	tries := []time.Time{{}}
	if monthly(s) {
		first := monthStart(r.f.now())
		tries = []time.Time{first, first.AddDate(0, -1, 0)}
	}
	for i, month := range tries {
		before := stored.Load()
		var files pulled
		status := answered
		if s.MaxParts > 0 {
			files, err = r.pullParts(ctx, g, s, dirName, stored)
		} else {
			files, status, err = r.pullFiles(ctx, g, s, month, sent, dirName, stored)
		}
		if err != nil {
			// A file that is not published yet for this month says 404: the month before is the one to take (5.4). Any other answer is
			// the source's failure.
			var fl failure
			if i+1 < len(tries) && errors.As(err, &fl) && fl.code == updates.CodeRefused && fl.status == 404 {
				r.dropData(dirName, len(s.URLs), stored, before)
				continue
			}
			return Entry{}, err
		}
		if !month.IsZero() {
			e.Month = month.Format("2006-01")
		}
		e.FetchedAt = r.f.now().UTC()
		if status == notModified {
			e.Result, e.ETag = ResultNotModified, sent
			return e, nil
		}
		e.Result, e.Files = ResultOK, files.blobs
		if len(s.URLs) == 1 {
			e.ETag = files.etag
		}
		return e, nil
	}
	return Entry{}, failure{code: updates.CodeRefused}
}

// monthly reports whether the source's URLs name a month (GeoIP).
func monthly(s *source.Source) bool {
	return len(s.URLs) > 0 && source.MonthURL(s.URLs[0], time.Unix(0, 0)) != s.URLs[0]
}

// monthStart is the first day of the panel's month, in UTC. Subtracting a month from the first day cannot land in a month that is too
// short, as it could from the 31st.
func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// dropData removes the data files of a try that is given up for the month before, keeping the licence text.
func (r *run) dropData(dirName string, n int, stored *atomic.Int64, before int64) {
	for i := 0; i < n; i++ {
		_ = r.root.Remove(dirName + "/" + fmt.Sprintf("%d.gz", i))
	}
	// What the dropped files took goes back to the budget of the run, so a fallback does not count one month twice.
	r.used.Add(-(stored.Load() - before))
	stored.Store(before)
}

const (
	answered    = 200
	notModified = 304
)

type pulled struct {
	blobs []Blob
	etag  string
}

// pullFiles fetches the data files of one try, then the published checksum.
func (r *run) pullFiles(ctx context.Context, g fetch.Getter, s *source.Source, month time.Time, sent, dirName string, stored *atomic.Int64) (pulled, int, error) {
	var out pulled
	var total int64
	var sum []byte
	for i, raw := range s.URLs {
		u := raw
		if !month.IsZero() {
			u = source.MonthURL(raw, month)
		}
		left := s.MaxBytes - total
		if left <= 0 {
			return pulled{}, 0, failure{code: updates.CodeTooLarge}
		}
		name := fmt.Sprintf("%d.gz", i)
		sk := &sink{raw: s.Format == source.FormatMMDB, h: sha256.New(), run: r, stored: stored, name: dirName + "/" + name}
		req := fetch.Request{URL: u, MaxBytes: left, WantHeaders: []string{"Last-Modified"}}
		if len(s.URLs) == 1 {
			req.ETag = sent
		}
		resp, err := g.Get(ctx, req, sk)
		if err != nil {
			sk.discard()
			return pulled{}, 0, classify(ctx, err, sk.err)
		}
		if resp.NotModified {
			sk.discard()
			if req.ETag == "" {
				// A 304 to a request with no validator is a server that does not follow the protocol, not an unchanged file.
				return pulled{}, 0, failure{code: updates.CodeUnreachable}
			}
			return pulled{}, notModified, nil
		}
		if err := sk.finish(); err != nil {
			return pulled{}, 0, classify(ctx, err, sk.err)
		}
		if s.Format == source.FormatMMDB && !sk.gzipMagic() {
			return pulled{}, 0, failure{code: updates.CodeBadFile}
		}
		total += sk.n
		sum = sk.h.Sum(nil)
		b := Blob{Name: name, SHA256: hex.EncodeToString(sum), Size: sk.n}
		if v, ok := parse.PrintableASCII(resp.Headers["Last-Modified"], lastModifiedLimit); ok {
			b.LastModified = v
		}
		out.blobs = append(out.blobs, b)
		if v, ok := parse.PrintableASCII(resp.ETag, etagLimit); ok && len(s.URLs) == 1 {
			out.etag = v
		}
	}
	if s.ChecksumURL != "" && len(s.URLs) == 1 {
		if err := r.checkPublished(ctx, g, s, sum); err != nil {
			return pulled{}, 0, err
		}
	}
	return out, answered, nil
}

// pullParts fetches a split list: its manifest, then the parts it names, joined into the one data file of the source, so that
// the importer and a bundle see a list of one file whose hash is of the joined bytes. No validator is sent or kept: a
// manifest does not change when a part does, so the revision is told apart by its content alone, as that of New Domains is.
func (r *run) pullParts(ctx context.Context, g fetch.Getter, s *source.Source, dirName string, stored *atomic.Int64) (pulled, error) {
	man, err := r.pullSmall(ctx, g, s.URLs[0], manifestBytes)
	if err != nil {
		return pulled{}, err
	}
	n, err := parse.Parts(man, s.PartStem(), s.MaxParts)
	if err != nil {
		return pulled{}, failure{code: updates.CodeBadFile}
	}
	const name = "0.gz"
	sk := &sink{h: sha256.New(), run: r, stored: stored, name: dirName + "/" + name}
	lastModified := ""
	for i := 1; i <= n; i++ {
		// A part that does not end its last line would otherwise run into the first line of the next one. An empty line is no
		// entry, so the newline changes nothing else.
		if sk.n > 0 && sk.last != '\n' {
			if _, err := sk.Write([]byte{'\n'}); err != nil {
				sk.discard()
				return pulled{}, classify(ctx, err, sk.err)
			}
		}
		// The parts share the source's one max_bytes, as the files of New Domains do.
		left := s.MaxBytes - sk.n
		if left <= 0 {
			sk.discard()
			return pulled{}, failure{code: updates.CodeTooLarge}
		}
		resp, err := g.Get(ctx, fetch.Request{URL: s.PartURL(i), MaxBytes: left, WantHeaders: []string{"Last-Modified"}}, sk)
		if err != nil {
			sk.discard()
			return pulled{}, classify(ctx, err, sk.err)
		}
		if resp.NotModified {
			sk.discard()
			return pulled{}, failure{code: updates.CodeUnreachable}
		}
		if v, ok := parse.PrintableASCII(resp.Headers["Last-Modified"], lastModifiedLimit); ok && i == 1 {
			lastModified = v
		}
	}
	if err := sk.finish(); err != nil {
		return pulled{}, classify(ctx, err, sk.err)
	}
	b := Blob{Name: name, SHA256: hex.EncodeToString(sk.h.Sum(nil)), Size: sk.n, LastModified: lastModified}
	return pulled{blobs: []Blob{b}}, nil
}

// pullSmall reads a file that describes a source and is not the list: a checksum file or a manifest. One above its cap is a
// bad file (5.7 item 4), not a source above its size limit: the status page must not blame max_bytes for a project that
// started answering with a page of HTML.
func (r *run) pullSmall(ctx context.Context, g fetch.Getter, rawURL string, limit int64) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := g.Get(ctx, fetch.Request{URL: rawURL, MaxBytes: limit}, &buf); err != nil {
		cerr := classify(ctx, err, nil)
		var fl failure
		if errors.As(cerr, &fl) && fl.code == updates.CodeTooLarge {
			return nil, failure{code: updates.CodeBadFile}
		}
		return nil, cerr
	}
	return buf.Bytes(), nil
}

// checkPublished compares the body with the SHA-256 the project publishes beside it (6.2).
func (r *run) checkPublished(ctx context.Context, g fetch.Getter, s *source.Source, got []byte) error {
	file, err := r.pullSmall(ctx, g, s.ChecksumURL, checksumBytes)
	if err != nil {
		return err
	}
	name := ""
	if u, err := url.Parse(s.URLs[0]); err == nil {
		name = path.Base(u.Path)
	}
	want, err := parse.Checksum(file, name)
	if err != nil || !bytes.Equal(want, got) {
		return failure{code: updates.CodeBadFile}
	}
	return nil
}

// licence is the answer for one licence URL: sources of one project share a text, and a run asks for it once. The first caller fetches
// and closes done; the others wait for it, with no lock held (the fetch takes a context, so a mutex across it is refused by the lint).
type licence struct {
	done chan struct{}
	text []byte
	err  error
}

// errLicenceUnfinished is what a waiter of a licence text gets when the fetch of it ended in a panic. It is no failure of a source: the
// run ends.
var errLicenceUnfinished = errors.New("fetcher: the licence fetch did not finish")

// licenceOf returns the text at a licence URL: UTF-8, no NUL, within the size of the column, not empty. The failure of a text is the
// failure of every source that names it.
func (r *run) licenceOf(ctx context.Context, g fetch.Getter, rawURL string) ([]byte, error) {
	r.licMu.Lock()
	l, seen := r.licences[rawURL]
	if !seen {
		l = &licence{done: make(chan struct{})}
		r.licences[rawURL] = l
	}
	r.licMu.Unlock()
	if seen {
		select {
		case <-l.done:
			return l.text, l.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	// A fetch that panics leaves no answer. Without this the waiters would read a nil text and a nil error as an empty licence that was
	// fetched; the run ends on the panic (run), and the error keeps every waiter from writing a licence file on the way.
	finished := false
	defer func() {
		if !finished {
			l.err = errLicenceUnfinished
		}
		close(l.done)
	}()
	var buf bytes.Buffer
	_, err := g.Get(ctx, fetch.Request{URL: rawURL, MaxBytes: parse.MaxLicenceText}, &buf)
	switch {
	case err != nil:
		l.err = classify(ctx, err, nil)
	case buf.Len() == 0 || parse.CheckLicenceText(buf.Bytes()) != nil:
		l.err = failure{code: updates.CodeBadFile}
	default:
		l.text = buf.Bytes()
	}
	finished = true
	return l.text, l.err
}

func (r *run) writeLicence(dirName string, text []byte, stored *atomic.Int64) error {
	sk := &sink{h: sha256.New(), run: r, stored: stored, name: dirName + "/" + LicenceFile}
	if _, err := sk.Write(text); err != nil {
		sk.discard()
		return classify(context.Background(), err, sk.err)
	}
	if err := sk.finish(); err != nil {
		return classify(context.Background(), err, sk.err)
	}
	return nil
}

// errRawLimit marks the writer that would take the run past its disk budget (14: `no_space`, the source that asks fails).
var errRawLimit = errors.New("fetcher: raw files are above their budget")

// sink is the writer a Get streams a body into. It hashes the body as the upstream sent it, gzips it into the file (a text list), or
// keeps it as it came (a GeoIP .gz, which is already gzip), and counts the bytes it puts on disk against the run's budget. The file is
// created when the first byte arrives or at finish, so a 304 leaves none.
type sink struct {
	run    *run
	stored *atomic.Int64
	raw    bool
	h      hash.Hash
	n      int64
	first  []byte
	// last is the newest byte written, which says whether a part of a split list ended its line.
	last byte
	f    *os.File
	gz   *gzip.Writer
	err  error
	// name is the path of the file inside the root, fixed when the sink is made.
	name string
}

// counting adds what reaches the disk to the budget of the run and fails the write that passes it.
type counting struct{ s *sink }

func (c counting) Write(p []byte) (int, error) {
	if c.s.run.used.Add(int64(len(p))) > c.s.run.f.raw {
		c.s.run.used.Add(-int64(len(p)))
		return 0, errRawLimit
	}
	c.s.stored.Add(int64(len(p)))
	return c.s.f.Write(p)
}

// open creates the file the sink writes. The path is built from a registry id and a number, never from upstream data.
func (s *sink) open() error {
	if s.f != nil {
		return nil
	}
	f, err := s.run.root.OpenFile(s.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		s.err = err
		return err
	}
	s.f = f
	if !s.raw {
		gz, err := gzip.NewWriterLevel(counting{s}, gzip.BestSpeed)
		if err != nil {
			s.err = err
			return err
		}
		s.gz = gz
	}
	return nil
}

// Write streams one chunk of the body: hash, then file.
func (s *sink) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if s.f == nil {
		if err := s.open(); err != nil {
			return 0, err
		}
	}
	if len(s.first) < 2 {
		s.first = append(s.first, p[:min(len(p), 2-len(s.first))]...)
	}
	s.h.Write(p)
	var err error
	if s.gz != nil {
		_, err = s.gz.Write(p)
	} else {
		_, err = counting{s}.Write(p)
	}
	if err != nil {
		s.err = err
		return 0, err
	}
	s.n += int64(len(p))
	if len(p) > 0 {
		s.last = p[len(p)-1]
	}
	return len(p), nil
}

// finish flushes and closes the file, creating an empty one when the body had no byte.
func (s *sink) finish() error {
	if s.f == nil {
		if err := s.open(); err != nil {
			return err
		}
	}
	if s.gz != nil {
		if err := s.gz.Close(); err != nil {
			s.err = err
			_ = s.f.Close()
			return err
		}
	}
	if err := s.f.Close(); err != nil {
		s.err = err
		return err
	}
	return nil
}

// discard closes a file a failed or unchanged request may have started. The directory of the source is removed by the caller on a
// failure, and a 304 never wrote a byte.
func (s *sink) discard() {
	if s.f != nil {
		_ = s.f.Close()
	}
}

func (s *sink) gzipMagic() bool { return len(s.first) == 2 && s.first[0] == 0x1f && s.first[1] == 0x8b }

// errDiskFull is the error a write returns when the volume has no room (ENOSPC). It is a function, not a variable, so the package
// holds no mutable state; it is the one place the package names syscall, and the test takes the value from here instead of importing
// syscall itself, because only non-test files of the listed directories may.
func errDiskFull() error { return syscall.ENOSPC }

// Register puts the online half of the catalogue on the engine's configuration: the fetch functions of the filters and services classes
// that have a source to ask (Fetches; not geoip: its fetch function is registered by the worker with the importer of the class,
// app.wireGeoIP, under the same rule) and, when any of the three classes has one, the fetch client of the catalogue class with the
// hosts of the registry. A class without a fetch function has no online source: the engine makes no try and records none, the page
// says "offline only", and the class ages from its last bundle (p6-ops 6.7). That is also what an offline registry (the lab overlay)
// gets. It announces its sources so that the importer and the offline fixture can read them, but its host never resolves, so a fetch
// function registered on it would record a failed class on a healthy lab (p6-catalog 13.2 item 6). `ctrlz-release` does not come
// through here, so the fixture is still fetched, through its fake client.
func (f *Fetcher) Register(cfg *updates.Config, proxy secret.String) error {
	filters, services := Fetches(f.reg, source.ClassFilters), Fetches(f.reg, source.ClassServices)
	if !filters && !services && !Fetches(f.reg, source.ClassGeoIP) {
		return nil
	}
	cl, err := fetch.New(fetch.Config{Class: fetch.ClassCatalog, Hosts: Hosts(f.reg), Proxy: proxy})
	if err != nil {
		return err
	}
	if cfg.Fetchers == nil {
		cfg.Fetchers = map[updates.Class]updates.FetchFunc{}
	}
	if filters {
		cfg.Fetchers[updates.ClassFilters] = f.Func(source.ClassFilters)
	}
	if services {
		cfg.Fetchers[updates.ClassServices] = f.Func(source.ClassServices)
	}
	// The hosts of the registry go to the fetch client's catalogue class, which the engine builds from Config.Catalog.
	cfg.Catalog = cl
	return nil
}
