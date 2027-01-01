package importer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/rules"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The thresholds of 6.3 (D31 for the 20). A revision is held when the difference is more than the percent AND more than the entries.
const (
	changePercent = 30
	changeMin     = 20
	sampleMax     = 100
	// maxParseTries: a body the worker died on twice is refused (6.2), so the third start on it does not parse.
	maxParseTries = 2
	// sampleBytes bounds the sample column (3.2 item 2: 64 KiB).
	sampleBytes = 60 << 10
)

// SampleMax is sampleMax for the admin route, which reads a list of exactly this length as "at least this many" (adminapi sampleListMax). A test there pins the
// two numbers together, so that a change of one alone is not silent.
const SampleMax = sampleMax

// The states of catalog_revisions.
const (
	revAccepted = "accepted"
	revPrevious = "previous"
	revHeld     = "held"
	revRejected = "rejected"
)

// The reasons of 6.3.
const (
	reasonSize        = rules.HoldSize
	reasonChurn       = rules.HoldChurn
	reasonParseRate   = rules.HoldParseRate
	reasonRange       = rules.HoldRange
	reasonLicence     = rules.HoldLicence
	reasonUncompared  = rules.HoldUncompared
	reasonBase        = rules.HoldBase
	stateOK           = "ok"
	stateFailing      = "failing"
	stateHeld         = "held"
	stateStale        = "stale"
	lastErrEmpty      = rules.SourceEmpty
	originOnline      = "online"
	originBundle      = "bundle"
	sourceBase        = "base"
	sourceBootmortis  = "bootmortis"
	sourceCategoryIR  = "geosite/category-ir"
	sourceGeositeFull = "geosite"
)

// counts is the JSON of catalog_revisions.counts.
type counts struct {
	Entries int64            `json:"entries"`
	Lines   int64            `json:"lines"`
	Bad     int64            `json:"bad"`
	Modes   map[string]int64 `json:"modes,omitempty"`
	Lists   int64            `json:"lists,omitempty"`
	// Added is how many names the revision has that the accepted one it replaced lacked. For the three sources only a person puts back (6.5) it is also
	// the never-proxied names that leave if that one comes back: it is written when the revision is judged, and Leaves, on the revision that becomes
	// `previous`, when the newer one is accepted (6.3: "with the number of never-proxied names that leave if it comes back"). Nil is unknown (the older
	// revision had no files to compare with), which a page shows as unknown and not as none.
	Added  *int64 `json:"added,omitempty"`
	Leaves *int64 `json:"leaves,omitempty"`
	// Removed is how many names the accepted revision has that this one lacks. Added and Removed are written for every revision that was compared with an
	// accepted one, so that the admin page shows the real number of a churn hold and never the length of a sample that is cut at sampleMax (6.8 item 6).
	// Nil is unknown (no compare), which a page shows as unknown and not as none.
	Removed *int64 `json:"removed,omitempty"`
	// Lacks is, for a bootmortis or geosite/category-ir revision held as `uncompared` (6.8), how many import rows of the never-proxied list neither it nor the
	// other import source's accepted revision gives: the rows an accept by a person takes away at the next build (9.1 item 4). Nil is unknown (a pass
	// failed or the other source's files are gone), and is never written for any other source or reason.
	Lacks *int64 `json:"lacks,omitempty"`
	// UnreadExceptions counts the allow rules of an adblock-dns list that could not be read and were left out, so the list blocks a little more than
	// upstream's (6.2). It is kept so that a person can see the number with the revision.
	UnreadExceptions int64 `json:"unread_exceptions,omitempty"`
	// PatternRemoved counts the blocking rules that the wildcard allow rules of an adblock-dns list took out (6.2), so that a
	// pattern that starts to take many is seen with the revision.
	PatternRemoved int64 `json:"pattern_removed,omitempty"`
}

func countsOf(sc *scanned) counts {
	return counts{Entries: int64(len(sc.keys)), Lines: sc.stats.Lines, Bad: sc.stats.Bad, Modes: sc.modes, Lists: sc.lists,
		UnreadExceptions: sc.stats.UnreadExceptions, PatternRemoved: sc.stats.PatternRemoved}
}

func parseCounts(b []byte) counts {
	var c counts
	_ = json.Unmarshal(b, &c)
	return c
}

// sample is the JSON of catalog_revisions.sample: at most 100 added and 100 removed names (6.3).
type sample struct {
	Added     []string `json:"added,omitempty"`
	Removed   []string `json:"removed,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
}

// outcome is what one pass over a manifest did, for the answer of Import.
type outcome struct {
	accepted []string // sources that have a new accepted revision
	held     []string // sources whose new revision waits for a person
	failed   int
	// reason is the first reason a revision is held for, and code the first code a source failed with: the words of the answer of Import.
	reason string
	code   updates.Code
	// pendingEtag is the validator a decision held back for its caller to write (decideIn.holdEtag): nil when there is none.
	pendingEtag *string
	// skipped lists the sources whose content a bundle brought but was older than the source's last fetch, and so was not read (13).
	skipped []string
}

func (o *outcome) merge(p outcome) {
	o.accepted = append(o.accepted, p.accepted...)
	o.held = append(o.held, p.held...)
	o.skipped = append(o.skipped, p.skipped...)
	o.failed += p.failed
	if o.reason == "" {
		o.reason = p.reason
	}
	if o.code == "" {
		o.code = p.code
	}
	if p.pendingEtag != nil {
		o.pendingEtag = p.pendingEtag
	}
}

// acceptDir takes each source of a fetched directory through 6.2 and 6.3, each in transactions of its own, so a source fails alone. contentAt is
// the bundle's `created_at` (nil: now).
func (c *Catalog) acceptDir(ctx context.Context, fsys fs.FS, m *fetcher.Manifest, origin string, contentAt *time.Time) (outcome, error) {
	var out outcome
	for _, e := range m.Sources {
		src, ok := c.cfg.Reg.Get(e.ID)
		if !ok {
			continue
		}
		// An export's validator is written after its cuts are decided (6.2). If it were written with the parent's row and the worker died before a cut,
		// the next fetch would be answered 304 and the cut would never see the new body.
		cuts := c.cutsOf(src.ID)
		failedBefore := out.failed
		o, err := c.acceptEntry(ctx, fsys, src, e, origin, contentAt, len(cuts) > 0)
		if err != nil {
			return out, err
		}
		out.merge(o)
		pending := o.pendingEtag
		// The cuts of an export follow their parent in the same pass: they have their own revision, checks and hold (6.3).
		for _, cut := range cuts {
			o, err := c.acceptEntry(ctx, fsys, cut, e, origin, contentAt, true)
			if err != nil {
				return out, err
			}
			out.merge(o)
		}
		// The validator waits for a clean pass: one cut that failed on this body would otherwise be answered 304 on the next poll and shown as ok without
		// being judged again (S2-r2-2). A bundle never leaves one (6.2: it clears the validator of what it replaces).
		if pending != nil && out.failed == failedBefore && origin != originBundle {
			if err := c.do(ctx, func(tx Tx) error { return tx.CatalogSourceEtagSet(src.ID, *pending) }); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

// cutsOf lists the cuts of the export, in registry order.
func (c *Catalog) cutsOf(parent string) []source.Source {
	var out []source.Source
	for _, s := range c.cfg.Reg.Sources() {
		if s.Cut != nil && s.Cut.From == parent && s.Cut.List != "" {
			out = append(out, s)
		}
	}
	return out
}

// acceptEntry handles one source's entry. The entry of a cut is the parent's: it has the same files and result.
// holdEtag keeps the validator out of the rows it writes and hands it back in the outcome: the entry belongs to an export and its cuts.
func (c *Catalog) acceptEntry(ctx context.Context, fsys fs.FS, src source.Source, e fetcher.Entry, origin string, contentAt *time.Time, holdEtag bool) (outcome, error) {
	var out outcome
	var row store.CatalogSource
	var found bool
	if err := c.do(ctx, func(tx Tx) (err error) {
		row, found, err = tx.CatalogSourceGet(src.ID)
		return err
	}); err != nil {
		return out, err
	}
	if !found || !row.Enabled {
		return out, nil // off: not fetched and not accepted (5.5)
	}
	switch {
	case e.Result == fetcher.ResultNotModified:
		return out, c.markChecked(ctx, row, stateOK, nil, nil, true, contentAt)
	case e.Result.Failed():
		code, _ := e.Result.Code()
		out.failed++
		out.code = code
		return out, c.markFailing(ctx, row, string(code))
	}

	// The body is about to be parsed: its claimed digest and a try count go to the row first (6.2).
	parsing := parsingDigest(e)
	tries := int16(0)
	if err := c.do(ctx, func(tx Tx) (err error) {
		tries, err = tx.CatalogSourceParsing(src.ID, parsing)
		return err
	}); err != nil {
		return out, err
	}
	if tries > maxParseTries {
		out.failed++
		return out, c.markFailing(ctx, row, string(updates.CodeImportFailed))
	}

	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return out, err
	}
	licence, ferr := c.readLicence(fsys, e)
	var sc *scanned
	if ferr == nil {
		sc, ferr = c.scanEntry(ctx, fsys, src, e, licence, key[:])
	}
	if ferr == nil {
		ferr = c.checkScan(src, sc)
	}
	if ferr != nil {
		var f *failure
		if !errors.As(ferr, &f) {
			return out, ferr // the context ended or the machinery failed: nothing is recorded, the same body is tried again
		}
		out.failed++
		out.code = f.code
		if err := c.clearParsing(ctx, src.ID); err != nil {
			return out, err
		}
		return out, c.markFailing(ctx, row, failText(f))
	}
	etag := etagOf(e)
	res, err := c.decide(ctx, decideIn{
		src: src, sc: sc, licence: licence, origin: origin, contentAt: contentAt, etag: etag, holdEtag: holdEtag,
		put: func() error { return c.putRaw(src, sc.sha, fsys, e) }, key: key[:],
		names: func(ctx context.Context, want map[uint64]struct{}) []string {
			return c.newNames(ctx, fsys, src, e, key[:], want)
		},
		eachNew: func(ctx context.Context, fn func(*parse.Entry)) error { return c.eachNewName(ctx, fsys, src, e, fn) },
	})
	if err != nil {
		return out, err
	}
	out.merge(res)
	return out, c.clearParsing(ctx, src.ID)
}

func failText(f *failure) string {
	if f.code == updates.CodeBadFile && f.reason == lastErrEmpty {
		return lastErrEmpty
	}
	return string(f.code)
}

func etagOf(e fetcher.Entry) *string {
	if e.ETag == "" {
		return nil
	}
	s := e.ETag
	return &s
}

// parsingDigest names the body being parsed before its content is known: the SHA-256 of the hashes the manifest claims. The revision's own digest is
// computed from what is parsed.
func parsingDigest(e fetcher.Entry) []byte {
	h := sha256.New()
	for _, f := range e.Files {
		h.Write([]byte(f.SHA256))
		h.Write([]byte{'\n'})
	}
	if e.Licence != nil {
		h.Write([]byte(e.Licence.SHA256))
	}
	return h.Sum(nil)
}

func (c *Catalog) clearParsing(ctx context.Context, id string) error {
	return c.do(ctx, func(tx Tx) error { return tx.CatalogSourceParsingClear(id) })
}

func (c *Catalog) markChecked(ctx context.Context, row store.CatalogSource, state string, lastErr, etag *string, success bool, contentAt *time.Time) error {
	return c.do(ctx, func(tx Tx) error {
		return tx.CatalogSourceChecked(row.ID, state, 0, lastErr, etag, success, contentAt)
	})
}

func (c *Catalog) markFailing(ctx context.Context, row store.CatalogSource, code string) error {
	return c.do(ctx, func(tx Tx) error {
		return tx.CatalogSourceChecked(row.ID, stateFailing, row.Failures+1, &code, nil, false, nil)
	})
}

// readLicence reads and checks the licence text of an entry (6.2: UTF-8, no NUL, at most 64 KiB).
func (c *Catalog) readLicence(fsys fs.FS, e fetcher.Entry) ([]byte, error) {
	if e.Licence == nil {
		return nil, badFile("licence")
	}
	f, err := openIn(fsys, c.entryDir(e)+"/"+e.Licence.Name)
	if err != nil {
		return nil, badFile("licence")
	}
	defer f.Close()
	zr, err := parse.Gunzip(f)
	if err != nil {
		return nil, badFile("licence")
	}
	b, err := io.ReadAll(io.LimitReader(zr, parse.MaxLicenceText+1))
	if err != nil || parse.CheckLicenceText(b) != nil {
		return nil, badFile("licence")
	}
	return b, nil
}

// scanEntry opens the data files of an entry and scans them.
func (c *Catalog) scanEntry(ctx context.Context, fsys fs.FS, src source.Source, e fetcher.Entry, licence, key []byte) (*scanned, error) {
	var files []io.Reader
	var closers []io.Closer
	defer func() {
		for _, cl := range closers {
			_ = cl.Close()
		}
	}()
	for _, b := range e.Files {
		f, err := openIn(fsys, c.entryDir(e)+"/"+b.Name)
		if err != nil {
			return nil, badFile("files")
		}
		closers = append(closers, f)
		files = append(files, f)
	}
	return scan(ctx, c.cfg.Reg, src, files, licence, key)
}

// checkScan applies the rules of 6.2 that need no history: a body with no entry is refused, and the four files of New Domains are of one generation
// and share no name (7 item 2).
func (c *Catalog) checkScan(src source.Source, sc *scanned) error {
	if len(sc.keys) == 0 {
		return badFile(lastErrEmpty)
	}
	if len(sc.perFile) > 1 && (!sc.same || overlap(sc.perFile)) {
		return badFile("files")
	}
	return nil
}

// putRaw stores the files of a revision under the sha of its content, before any row names them. A cut stores its parent's files under the parent's
// directory; the same hash is the same content, so the second call is a no-op.
func (c *Catalog) putRaw(src source.Source, sha []byte, fsys fs.FS, e fetcher.Entry) error {
	if !c.ownsFiles(src) {
		return nil
	}
	var files []RawFile
	for _, b := range e.Files {
		name := b.Name
		files = append(files, RawFile{Name: name, Src: func() (io.ReadCloser, error) { return openIn(fsys, c.entryDir(e)+"/"+name) }})
	}
	if e.Licence != nil {
		name := e.Licence.Name
		files = append(files, RawFile{Name: name, Src: func() (io.ReadCloser, error) { return openIn(fsys, c.entryDir(e)+"/"+name) }})
	}
	return c.cfg.Disk.PutRaw(c.filesDir(src), sha, files)
}

type decideIn struct {
	src     source.Source
	sc      *scanned
	licence []byte
	origin  string
	etag    *string
	// holdEtag says the caller writes the validator (an export, after its cuts): decide leaves it out of its rows and returns it in the outcome.
	holdEtag bool
	// contentAt is the time of the content (a bundle's created_at), nil for a fetch of now.
	contentAt *time.Time
	// put stores the raw files before the rows; nil for a source with none on disk.
	put func() error
	// body is the base's tar.
	body []byte
	// key is the compare key the revision was scanned under, and names reads the new body again for the names behind some of its keys.
	key   []byte
	names func(ctx context.Context, want map[uint64]struct{}) []string
	// eachNew walks the entries of the new body again, as names does; nil for a source that has no body to read again. It is how lacksOf reads the
	// names of the body of an `uncompared` hold (6.8).
	eachNew func(ctx context.Context, fn func(*parse.Entry)) error
	// listOthers is what the never-proxied list holds that this source does not give (9.1 item 2), counted high; listKnown is false for a source that
	// gives it no rows. See overNeverProxiedLimit.
	listOthers int64
	listKnown  bool
}

// loaded is the accepted revision of a source with what the judgement needs of it.
type loaded struct {
	rev   store.CatalogRevision
	has   bool
	files bool
	keys  []uint64
	stamp parse.Stamps
	c     counts
}

// decide judges a scanned revision against the accepted one (6.3) and writes the rows: accepted, or held with its reasons. It returns what changed.
func (c *Catalog) decide(ctx context.Context, in decideIn) (outcome, error) {
	var out outcome
	src := in.src
	var revs []store.CatalogRevision
	var now time.Time
	var lastSuccess *time.Time
	if err := c.do(ctx, func(tx Tx) (err error) {
		if revs, err = tx.CatalogRevisionsOf(src.ID, 50); err != nil {
			return err
		}
		if row, ok, err := tx.CatalogSourceGet(src.ID); err != nil {
			return err
		} else if ok {
			lastSuccess = row.LastSuccessAt
		}
		if now, err = tx.CatalogNow(); err != nil {
			return err
		}
		in.listOthers, in.listKnown, err = listOthers(tx, src.ID)
		return err
	}); err != nil {
		return out, err
	}
	var acc loaded
	var same *store.CatalogRevision
	for i := range revs {
		r := revs[i]
		if r.State == revAccepted {
			acc.rev, acc.has = r, true
		}
		if bytes.Equal(r.SHA256, in.sc.sha) {
			same = &revs[i]
		}
	}
	// A bundle made before the source's last good fetch must not take it back (13): its content is the one the accepted revision already
	// replaced (the `previous` one included), and a bundle's created_at is the only date that ties it to a time. Content equal to the accepted, a held or
	// a rejected revision is not "other content", so it is read as always, except that it must not move last_success_at back to the bundle's older date.
	older := in.origin == originBundle && in.contentAt != nil && lastSuccess != nil && in.contentAt.Before(*lastSuccess)
	moves := !older
	// The rule does not need an accepted revision: last_success_at is set only by content that passed 6.2, so a source with a held first revision
	// has it too, and an older bundle must not replace that held revision unreviewed (CB1-r1-5, r1-7).
	if older && (same == nil || same.State == revPrevious) {
		out.skipped = append(out.skipped, src.ID)
		if c.cfg.Log != nil {
			// No attribute: the source ids are in outcome.skipped, and a log line carries closed values only.
			c.cfg.Log.Warn("catalogue bundle content skipped: older than the source's last fetch")
		}
		return out, nil
	}
	if same != nil {
		switch same.State {
		case revAccepted:
			// An unchanged SHA-256: only last_success_at moves (6.3). A revision whose files went missing gets them back from this run (3.3).
			if in.put != nil && !c.hasFiles(src, same.SHA256) {
				if err := in.put(); err != nil {
					return out, err
				}
			}
			etag := in.etag
			if in.holdEtag {
				out.pendingEtag, etag = in.etag, nil
			}
			return out, c.do(ctx, func(tx Tx) error {
				return tx.CatalogSourceChecked(src.ID, stateOK, 0, nil, etag, moves, in.contentAt)
			})
		case revHeld, revRejected:
			// Held: waits for a person. Rejected: its digest is not offered again until the admin reopens it (6.3).
			st := stateOK
			if same.State == revHeld {
				st = stateHeld
			}
			return out, c.do(ctx, func(tx Tx) error {
				return tx.CatalogSourceChecked(src.ID, st, 0, nil, nil, moves, in.contentAt)
			})
		}
		// previous: judged as new below, and the row takes the result.
	}

	// The accepted revision is read again under this accept's key, so the two are compared by the same 8-byte keys (6.3).
	var cmp *scanned
	if acc.has {
		acc.c = parseCounts(acc.rev.Counts)
		acc.files = c.hasFiles(src, acc.rev.SHA256) && in.put != nil
		if acc.files {
			cmp = c.rescan(ctx, src, acc.rev, in.key)
			if cmp == nil {
				acc.files = false
			}
		}
	}
	next := in.sc
	reasons, stampErr := c.judge(in, next, acc, cmp, now)
	if stampErr != nil && in.origin == originBundle && parse.CheckStamps(now, next.stamps, parse.Stamps{}) == nil {
		// The file's own date is older than the accepted revision's (the date is not ahead of the clock, which would be a bad file): a
		// bundle that carries an upstream copy older than what the source already took brings nothing back, as an older created_at does (13).
		// The source row stays as it is, and the fetcher's own source takes no strike for a bundle's stale mirror (CB1-r1-2).
		out.skipped = append(out.skipped, src.ID)
		if c.cfg.Log != nil {
			c.cfg.Log.Warn("catalogue bundle content skipped: dated older than the accepted revision")
		}
		return out, nil
	}
	if stampErr != nil {
		out.failed++
		var row store.CatalogSource
		_ = c.do(ctx, func(tx Tx) error {
			var ok bool
			row, ok, _ = tx.CatalogSourceGet(src.ID)
			if !ok {
				row.ID = src.ID
			}
			return nil
		})
		return out, c.markFailing(ctx, row, string(updates.CodeBadFile))
	}

	if in.put != nil {
		if err := in.put(); err != nil {
			return out, err
		}
	}
	nr := store.CatalogRevisionNew{
		SourceID: src.ID, SHA256: in.sc.sha, Bytes: in.sc.bytes, Origin: in.origin, State: revAccepted, Body: in.body,
		FetchedAt: in.contentAt,
	}
	cn := countsOf(in.sc)
	// The admin's page does not show this count yet; the log is where the person who runs the panel meets it.
	if cn.UnreadExceptions > 0 && c.cfg.Log != nil {
		c.cfg.Log.Warn("catalogue list read with allow rules left out", logattr.Int("rules", int(cn.UnreadExceptions)))
	}
	if cmp != nil {
		// Both numbers for every compared revision (6.8 item 6). Added is also the `leaves` of the previous row for the three sources only a person puts
		// back; demote gates that on personOnly, so writing it for a hagezi hold gives no never-proxied number to a source that has none.
		added, removed := diffCounts(cmp.keys, next.keys)
		a, r := int64(added), int64(removed)
		cn.Added, cn.Removed = &a, &r
	}
	if slices.Contains(reasons, reasonUncompared) && slices.Contains(importSources(), src.ID) {
		// The same condition that added the reason: the sample is empty, so what the person must know is how many never-proxied rows an accept takes away.
		cn.Lacks = c.lacksOf(ctx, in)
	}
	cj, _ := json.Marshal(cn)
	nr.Counts = cj
	lic := string(in.licence)
	nr.LicenceText = &lic
	if !in.sc.stamps.Version.IsZero() {
		v := in.sc.stamps.Version.UTC().Format(time.RFC3339)
		nr.UpstreamVersion = &v
	}
	if !in.sc.stamps.Modified.IsZero() {
		t := in.sc.stamps.Modified
		nr.UpstreamTime = &t
	}
	if len(reasons) > 0 {
		nr.State = revHeld
		nr.Reasons = reasons
		nr.Sample = c.sampleOf(ctx, src, in, next, cmp)
	}
	etag := in.etag
	var pending *string
	if in.holdEtag {
		pending, etag = in.etag, nil
	}
	out, err := c.install(ctx, src, nr, same, etag, in.contentAt)
	out.pendingEtag = pending
	return out, err
}

// install writes the rows of a decided revision in one transaction: the held row a newer revision replaces goes, the accepted row it replaces becomes
// previous, and the new row is inserted (or, for a previous row of the same digest, takes the result). The raw files of a replaced held revision go after
// the commit; a crash between leaves them for the sweep of 3.3.
func (c *Catalog) install(ctx context.Context, src source.Source, nr store.CatalogRevisionNew, same *store.CatalogRevision, etag *string, contentAt *time.Time) (outcome, error) {
	var out outcome
	var replacedHeld []store.CatalogRevision
	leaves := parseCounts(nr.Counts).Added
	err := c.do(ctx, func(tx Tx) error {
		cur, err := tx.CatalogRevisionsOf(src.ID, 50)
		if err != nil {
			return err
		}
		replacedHeld = replacedHeld[:0]
		for _, r := range cur {
			// A newer revision replaces a held one (6.3).
			if r.State == revHeld && !(same != nil && r.ID == same.ID) {
				if _, err := tx.CatalogRevisionDelete(r.ID); err != nil {
					return err
				}
				replacedHeld = append(replacedHeld, r)
			}
		}
		if nr.State == revAccepted {
			for _, r := range cur {
				if r.State == revAccepted && !(same != nil && r.ID == same.ID) {
					if err := demote(tx, r, leaves); err != nil {
						return err
					}
				}
			}
		}
		if same != nil && same.State == revPrevious {
			if _, err := tx.CatalogRevisionSetState(same.ID, nr.State, nr.Reasons, uuid.Nil); err != nil {
				return err
			}
			// The row takes this judgement's counts too (6.8 item 4): a held one then shows this `added` and `lacks`, not the `leaves` of its time as previous.
			if err := tx.CatalogRevisionCountsSet(same.ID, nr.Counts); err != nil {
				return err
			}
			// And its sample (nil for an accepted result and for an uncompared hold): a row that was held before, accepted by a person and then
			// demoted still holds the sample of that earlier hold, which would sit beside counts it does not match.
			if err := tx.CatalogRevisionSampleSet(same.ID, nr.Sample); err != nil {
				return err
			}
		} else if _, err := tx.CatalogRevisionInsert(nr); err != nil {
			return err
		}
		st, lastErr := stateOK, (*string)(nil)
		if nr.State == revHeld {
			st = stateHeld
			r := nr.Reasons[0]
			lastErr = &r
		}
		if err := tx.CatalogSourceChecked(src.ID, st, 0, lastErr, etag, true, contentAt); err != nil {
			return err
		}
		// A bundle that brings the source other content ends the validator of the last online body (6.2): it would otherwise answer 304 to a fetch of
		// the body the bundle replaced.
		if nr.Origin == originBundle {
			return tx.CatalogSourceEtagClear(etagOwner(src))
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	for _, r := range replacedHeld {
		if !bytes.Equal(r.SHA256, nr.SHA256) {
			c.dropRaw(ctx, src, r.SHA256)
		}
	}
	if nr.State == revHeld {
		out.held = append(out.held, src.ID)
		out.reason = nr.Reasons[0]
	} else {
		out.accepted = append(out.accepted, src.ID)
	}
	return out, nil
}

// etagOwner is the source whose row keeps the validator of a source's body: the export's for one of its cuts, since the cut has no body of its own.
func etagOwner(src source.Source) string {
	if src.Cut != nil && src.Cut.From != "" && src.Cut.File == "" {
		return src.Cut.From
	}
	return src.ID
}

// demote makes an accepted revision `previous`. For the three sources only a person puts back it also writes, in the old revision's counts, how many
// never-proxied names leave if it comes back (6.3), which is what the page of the restore shows (6.5); leaves is nil when that is not known.
func demote(tx Tx, old store.CatalogRevision, leaves *int64) error {
	if _, err := tx.CatalogRevisionSetState(old.ID, revPrevious, nil, uuid.Nil); err != nil {
		return err
	}
	if leaves == nil || !rules.PersonOnly(old.SourceID) {
		return nil
	}
	cn := parseCounts(old.Counts)
	cn.Leaves = leaves
	b, err := json.Marshal(cn)
	if err != nil {
		return err
	}
	return tx.CatalogRevisionCountsSet(old.ID, b)
}

// rescan reads the stored accepted revision under the key of this accept. It answers nil when the files cannot be read: the revision is then
// judged as one with no files (`uncompared`).
func (c *Catalog) rescan(ctx context.Context, src source.Source, rev store.CatalogRevision, key []byte) *scanned {
	files, err := c.openData(src, rev.SHA256)
	if err != nil {
		return nil
	}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	rs := make([]io.Reader, len(files))
	for i, f := range files {
		rs[i] = f
	}
	lic := []byte(nil)
	if rev.LicenceText != nil {
		lic = []byte(*rev.LicenceText)
	}
	sc, err := scan(ctx, c.cfg.Reg, src, rs, lic, key)
	if err != nil {
		return nil
	}
	return sc
}

// judge applies the rules of 6.3 and returns the reasons that hold the revision; the error is a date that fails the source (6.2).
func (c *Catalog) judge(in decideIn, next *scanned, acc loaded, cmp *scanned, now time.Time) ([]string, error) {
	src := in.src
	var reasons []string
	add := func(r string) {
		if !slices.Contains(reasons, r) {
			reasons = append(reasons, r)
		}
	}
	if next.stats.ParseFails() {
		add(reasonParseRate)
	}
	nEntries := int64(len(next.keys))
	if !acc.has {
		// The date rule needs no accepted revision for its half about the clock: a first body dated a year ahead would otherwise be accepted and every real
		// one after it would be "older than the accepted" (6.2).
		if err := parse.CheckStamps(now, next.stamps, parse.Stamps{}); err != nil {
			return nil, err
		}
		if !inRange(src, next, nEntries) || overNeverProxiedLimit(in, nEntries) {
			add(reasonRange)
		}
		if h, ok := src.LicenceHash(); ok {
			sum := sha256.Sum256(in.licence)
			if !bytes.Equal(sum[:], h) {
				add(reasonLicence)
			}
		}
		return reasons, nil
	}
	// A new revision must not be older than the accepted one, nor lie ahead of the clock (6.2).
	accStamp := acc.stamp
	if cmp != nil {
		accStamp = cmp.stamps
	} else if acc.rev.UpstreamTime != nil {
		accStamp.Modified = *acc.rev.UpstreamTime
	}
	if err := parse.CheckStamps(now, next.stamps, accStamp); err != nil {
		return nil, err
	}
	old := acc.c
	for mode, n := range next.modes {
		if sizeChanged(old.Modes[mode], n) {
			add(reasonSize)
		}
	}
	if len(next.modes) == 0 && sizeChanged(old.Entries, nEntries) {
		add(reasonSize)
	}
	newsLic := string(in.licence)
	oldLic := ""
	if acc.rev.LicenceText != nil {
		oldLic = *acc.rev.LicenceText
	}
	if newsLic != oldLic {
		add(reasonLicence)
	}
	switch {
	case cmp == nil && (src.ID == sourceBootmortis || src.ID == sourceCategoryIR):
		add(reasonUncompared)
	case cmp == nil && c.ownsFiles(src):
		// Any other source whose accepted revision has no files is judged by size on the stored counts (above), and by range as a first one (6.3).
		if !inRange(src, next, nEntries) {
			add(reasonRange)
		}
	case cmp != nil && len(src.ExpectModes) == 0:
		added, removed := diffCounts(cmp.keys, next.keys)
		if lim := src.Limits; lim.RemovedPct > 0 || lim.AddedPct > 0 {
			if pct(int64(removed), old.Entries, lim.RemovedPct) && int64(removed) > changeMin ||
				pct(int64(added), old.Entries, lim.AddedPct) && int64(added) > changeMin {
				add(reasonChurn)
			}
		} else if pct(int64(added+removed), old.Entries, changePercent) && int64(added+removed) > changeMin {
			add(reasonChurn)
		}
	}
	if overNeverProxiedLimit(in, nEntries) {
		add(reasonRange)
	}
	return reasons, nil
}

func sizeChanged(old, next int64) bool {
	d := next - old
	if d < 0 {
		d = -d
	}
	return pct(d, old, changePercent) && d > changeMin
}

// inRange is the `range` rule for a first revision: the entries (per mode for New Domains) are inside `expect`.
func inRange(src source.Source, sc *scanned, n int64) bool {
	if len(src.ExpectModes) > 0 {
		for mode, e := range src.ExpectModes {
			if !e.Contains(sc.modes[mode]) {
				return false
			}
		}
		return true
	}
	if src.Expect.Max == 0 {
		return true
	}
	return src.Expect.Contains(n)
}

// sampleOf takes the names of at most 100 added and 100 removed entries by a second pass (6.3). A source whose entries are not names a pass can read
// again (the export) gets no sample.
func (c *Catalog) sampleOf(ctx context.Context, src source.Source, in decideIn, next, cmp *scanned) []byte {
	if cmp == nil || in.names == nil {
		return nil
	}
	wantAdded, wantRemoved := firstDiff(cmp.keys, next.keys, sampleMax)
	s := sample{}
	s.Added = in.names(ctx, wantAdded)
	s.Removed = c.oldNames(ctx, src, cmp, in.key, wantRemoved)
	b, _ := json.Marshal(s)
	if len(b) > sampleBytes {
		s.Truncated = true
		s.Added, s.Removed = nil, nil
		b, _ = json.Marshal(s)
	}
	return b
}

// firstDiff returns the first `limit` keys that next has and old lacks, and the first that old has and next lacks.
func firstDiff(old, next []uint64, limit int) (added, removed map[uint64]struct{}) {
	added, removed = map[uint64]struct{}{}, map[uint64]struct{}{}
	i, j := 0, 0
	for (i < len(old) || j < len(next)) && (len(added) < limit || len(removed) < limit) {
		switch {
		case i < len(old) && j < len(next) && old[i] == next[j]:
			i++
			j++
		case j >= len(next) || (i < len(old) && old[i] < next[j]):
			if len(removed) < limit {
				removed[old[i]] = struct{}{}
			}
			i++
		default:
			if len(added) < limit {
				added[next[j]] = struct{}{}
			}
			j++
		}
	}
	return added, removed
}

// oldNames reads the accepted revision's files for the names behind some keys.
func (c *Catalog) oldNames(ctx context.Context, src source.Source, cmp *scanned, key []byte, want map[uint64]struct{}) []string {
	if len(want) == 0 {
		return nil
	}
	files, err := c.openData(src, cmp.sha)
	if err != nil {
		return nil
	}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	rs := make([]io.Reader, len(files))
	for i, f := range files {
		rs[i] = f
	}
	return namesOf(ctx, c.cfg.Reg, src, rs, key, want)
}

// eachNewName walks the entries of the new body from the fetched directory, as newNames opens it.
func (c *Catalog) eachNewName(ctx context.Context, fsys fs.FS, src source.Source, e fetcher.Entry, fn func(*parse.Entry)) error {
	var rs []io.Reader
	for _, b := range e.Files {
		f, err := openIn(fsys, c.entryDir(e)+"/"+b.Name)
		if err != nil {
			return badFile("files")
		}
		defer f.Close()
		rs = append(rs, f)
	}
	return eachName(ctx, c.cfg.Reg, src, rs, fn)
}

// newNames reads the files of the new body again, from the fetched directory.
func (c *Catalog) newNames(ctx context.Context, fsys fs.FS, src source.Source, e fetcher.Entry, key []byte, want map[uint64]struct{}) []string {
	var rs []io.Reader
	for _, b := range e.Files {
		f, err := openIn(fsys, c.entryDir(e)+"/"+b.Name)
		if err != nil {
			return nil
		}
		defer f.Close()
		rs = append(rs, f)
	}
	return namesOf(ctx, c.cfg.Reg, src, rs, key, want)
}

// listOthers is the most that the never-proxied list can hold apart from the rows of source `id` (9.1 item 2); known is false for a source that gives it no
// rows. It is the rows in force that no import source gave (the base, the admin and the Iranian services), plus every entry of the accepted revision of the
// other import source, each counted as a row. The list in force is not enough: the other source's accepted revision may not be built yet, and the rows of the
// two import sources cannot be told apart by origin. An entry under `.ir` gives no row, so the sum is high, which is the side a hold should err on.
func listOthers(tx Tx, id string) (n int64, known bool, err error) {
	if !slices.Contains(importSources(), id) {
		return 0, false, nil
	}
	rows, err := tx.CatalogNoRedirectAll()
	if err != nil {
		return 0, false, err
	}
	for _, r := range rows {
		if r.Origin != string(check.OriginImport) {
			n++
		}
	}
	for _, other := range importSources() {
		if other == id {
			continue
		}
		// Asked by state: a source that keeps changing upstream pushes its accepted revision out of any window of the newest ones, and a missed
		// revision would make the estimate low, the side a hold must not err on (CT1-r3-2).
		r, ok, err := tx.CatalogRevisionInState(other, revAccepted)
		if err != nil {
			return 0, false, err
		}
		if ok {
			n += parseCounts(r.Counts).Entries
		}
	}
	return n, true, nil
}

// overNeverProxiedLimit says a revision of an import source could take the never-proxied list over its limit of 14 (6.3 `range`): what the list holds
// apart from this source, and this revision's entries each counted as a row. A held revision waits for a person, a failed build waits for nobody.
func overNeverProxiedLimit(in decideIn, entries int64) bool {
	return in.listKnown && in.listOthers+entries > source.MaxNoRedirect
}
