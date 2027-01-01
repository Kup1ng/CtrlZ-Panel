// Package geoipimport is the importer of the `geoip` class (p6-catalog 10.1, 10.2): it takes the directory the fetch function writes,
// or the files of a bundle, and turns the three DB-IP Lite files in it into the version the panel reads and the nodes fetch.
//
// One importer serves the online path and the offline one (p6-ops 6.3). Both give it the same directory, `sources.json` and the three
// gzip files of the source `dbip`, so a file that arrives by hand passes every check an online one does. What it does with them:
//
//	judge    each file is decompressed under a cap into a temporary file, opened with the checks of internal/geoip, and compared with the
//	         active set (node count, Iranian coverage); the first set is compared with the registry's expectation instead
//	decide   accepted, held (for a person) or refused, as a `catalog_revisions` row of the source `dbip`
//	release  one transaction makes the three rows of `geoip_versions` the active ones, then active.json is written and the panel's
//	         own signature goes on the two files nodes use (updates.Publish)
//
// The importer is the only writer of /srv/ctrlz/geoip and of the rows of geoip_versions (the worker's grants). It reads the registry's
// `dbip` entry for the Iranian totals it expects and never opens a socket: the download is the fetch function's.
package geoipimport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/rules"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// SourceID is the one source of the class (5.4).
const SourceID = source.GeoIPSourceID

// ActiveBundle is the geoip bundle the update engine has active: its version and the directory of its files.
type ActiveBundle struct {
	Version uint64
	Dir     string
}

// Published tells the importer what the engine has published, so that it can tell when the nodes' files differ from the rows (10.1:
// "at start and hourly while they differ from the active rows"). It is a seam: the engine's bundle rows are OPS's, and the adapter that
// reads them is written where the importer is registered. It is required: without it the repair of a failed publish (the same body offered
// again, the hourly Maintain) could never tell that the nodes' files differ from the rows, and would silently do nothing.
type Published interface {
	ActiveGeoip(ctx context.Context) (ActiveBundle, bool, error)
}

// Config is what New needs.
type Config struct {
	// Registry holds the source `dbip`.
	Registry *source.Registry
	DB       DB
	// Dir is the geoip directory of the panel host (/srv/ctrlz/geoip), the one place this package writes.
	Dir string
	// Publisher signs the files nodes use (updates.Engine is one).
	Publisher updates.Publisher
	// Published is required, see its type.
	Published Published
	// Now is the clock of the date checks; nil reads the application clock.
	Now func() time.Time
	Log *slog.Logger
}

// Importer implements updates.Importer for the kind geoip.
type Importer struct {
	reg    *source.Registry
	src    source.Source
	db     DB
	dir    string
	pub    updates.Publisher
	pubd   Published
	now    func() time.Time
	log    *slog.Logger
	srcDir string
	// maxFile is the cap on one decompressed file (10.1); a test makes it small.
	maxFile int64
	// names writes the names file (10.2); a test makes it fail the way a disk does.
	names func(io.Writer, []geoip.NameRow) error
}

var _ updates.Importer = (*Importer)(nil)

// New checks the registry's entry and builds the importer. The three URLs of the entry must name the city, the ASN and the country file in
// that order, because the files of a directory are told apart by their place in it.
func New(c Config) (*Importer, error) {
	if c.Registry == nil || c.DB == nil || c.Dir == "" || c.Publisher == nil || c.Published == nil {
		return nil, errors.New("geoipimport: the registry, the database, the directory, the publisher and the published-bundle reader are required")
	}
	s, ok := c.Registry.Get(SourceID)
	if !ok || s.Class != source.ClassGeoIP || len(s.URLs) != len(kinds()) {
		return nil, errors.New("geoipimport: the registry has no geoip source of three files")
	}
	for i, k := range kinds() {
		if !strings.Contains(s.URLs[i], "-"+strings.ToLower(string(k))+"-") {
			return nil, errors.New("geoipimport: the URLs of the source are not city, asn and country in that order")
		}
	}
	if _, ok := s.ExpectModes["ir_ipv4"]; !ok {
		return nil, errors.New("geoipimport: the source states no Iranian totals")
	}
	if _, ok := s.ExpectModes["ir_ipv6_64s"]; !ok {
		return nil, errors.New("geoipimport: the source states no Iranian totals")
	}
	log := c.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	now := c.Now
	if now == nil {
		now = appclock.Now
	}
	return &Importer{reg: c.Registry, src: s, db: c.DB, dir: c.Dir, pub: c.Publisher, pubd: c.Published, now: now, log: log, srcDir: s.Dir(), maxFile: maxGzip, names: geoip.WriteNames}, nil
}

// Kind is geoip.
func (*Importer) Kind() updates.Kind { return signv1.Kind_KIND_GEOIP }

// snapshot is what one decision reads of the database. Revisions are newest first.
type snapshot struct {
	src    store.CatalogSource
	revs   []store.CatalogRevision
	active map[geoip.Kind]row // nil unless all three kinds have an active row
}

func (s *snapshot) byState(state string) *store.CatalogRevision {
	for i := range s.revs {
		if s.revs[i].State == state {
			return &s.revs[i]
		}
	}
	return nil
}

func (s *snapshot) byDigest(d []byte) *store.CatalogRevision {
	for i := range s.revs {
		if bytes.Equal(s.revs[i].SHA256, d) {
			return &s.revs[i]
		}
	}
	return nil
}

// revisionsKept is how many revisions of the source one decision reads. The registry keeps the newest ten of a source (6.3), so the one an
// offered file could equal is among them.
const revisionsKept = 50

func (im *Importer) load(ctx context.Context) (snap snapshot, err error) {
	err = im.db.Do(ctx, func(tx Tx) error {
		snap = snapshot{}
		if err := tx.CatalogSourceEnsure(SourceID, string(source.ClassGeoIP)); err != nil {
			return err
		}
		src, ok, err := tx.CatalogSourceGet(SourceID)
		if err != nil || !ok {
			return errors.Join(err, errMissingSource(ok))
		}
		snap.src = src
		if snap.revs, err = tx.CatalogRevisionsOf(SourceID, revisionsKept); err != nil {
			return err
		}
		act, err := tx.GeoipVersionsActive()
		if err != nil {
			return err
		}
		snap.active = setOf(toRows(act))
		return nil
	})
	return snap, err
}

func errMissingSource(ok bool) error {
	if ok {
		return nil
	}
	return errors.New("geoipimport: the source row is missing after it was made")
}

// Import is updates.Importer. It answers Unchanged for content it holds or has judged before, Held for a revision that waits for a person,
// Failed(bad_file) for a refusal and the fetch function's code for a source that failed; the error is for what it cannot continue after.
func (im *Importer) Import(ctx context.Context, files fs.FS, m *updates.Manifest, origin updates.Origin) (updates.Result, error) {
	man, err := fetcher.ReadManifest(files, im.reg, source.ClassGeoIP)
	if err != nil {
		im.log.Warn("geoip directory refused", logattr.Enum("code", updates.CodeBadFile))
		return updates.Failed(updates.CodeBadFile), nil
	}
	var e *fetcher.Entry
	for i := range man.Sources {
		if man.Sources[i].ID == SourceID {
			e = &man.Sources[i]
		}
	}
	if e == nil {
		if origin == updates.OriginOnline && len(man.Sources) == 0 {
			// A fetch that asked no source answers so itself (p6-ops 6.7); an empty directory here would be recorded as a good fetch.
			return updates.Failed(updates.CodeImportFailed), nil
		}
		return updates.Unchanged(), nil
	}
	snap, err := im.load(ctx)
	if err != nil {
		return updates.Result{}, err
	}
	if !snap.src.Enabled {
		return updates.Unchanged(), nil
	}
	switch {
	case e.Result.Failed():
		code, _ := e.Result.Code()
		return im.sourceFailed(ctx, snap, code)
	case e.Result != fetcher.ResultOK:
		return updates.Unchanged(), nil // not_modified: a source of three files has no validator, so only a bundle built by hand says it
	}
	text, err := readLicence(files, path.Join(im.srcDir, fetcher.LicenceFile))
	if err != nil {
		return im.sourceFailed(ctx, snap, updates.CodeBadFile)
	}
	digest := revisionDigest(e, text)
	if rev := snap.byDigest(digest); rev != nil {
		return im.again(ctx, snap, rev, m, origin)
	}
	return im.fresh(ctx, files, m, origin, e, text, digest, snap)
}

// sourceFailed records a failed source (the fetch function's code, or a refusal of what it brought) against the source row, and answers it.
func (im *Importer) sourceFailed(ctx context.Context, snap snapshot, code updates.Code) (updates.Result, error) {
	err := im.db.Do(ctx, func(tx Tx) error {
		c := string(code)
		return tx.CatalogSourceChecked(SourceID, "failing", snap.src.Failures+1, &c, nil, false, nil)
	})
	if err != nil {
		return updates.Result{}, err
	}
	return updates.Failed(code), nil
}

// again is a body the importer has seen. The accepted one is content already in use: the source's time moves, and the files and the
// signature are made right if a step after the rows failed (the engine offers a file again exactly then, p6-ops 6.4), which is answered as
// Activated with the version published. A previous, held or rejected one is not judged again: its content is older than the active set
// (it cannot pass the epoch rule) or already waits for, or was refused by, a person (6.3).
func (im *Importer) again(ctx context.Context, snap snapshot, rev *store.CatalogRevision, m *updates.Manifest, origin updates.Origin) (updates.Result, error) {
	if rev.State != "accepted" {
		return updates.Unchanged(), nil
	}
	err := im.db.Do(ctx, func(tx Tx) error {
		state := "ok"
		if snap.byState("held") != nil {
			state = "held"
		}
		return tx.CatalogSourceChecked(SourceID, state, 0, nil, nil, true, createdAt(m))
	})
	if err != nil {
		return updates.Result{}, err
	}
	v, published, err := im.syncPublished(ctx, &updates.Manifest{}, false)
	if err != nil {
		return im.publishResult(err)
	}
	if published {
		return updates.Activated(v), nil
	}
	if origin != updates.OriginOnline {
		if ab, ok, err := im.pubd.ActiveGeoip(ctx); err == nil && ok && ab.Version > 0 {
			return updates.Activated(ab.Version), nil
		}
	}
	return updates.Unchanged(), nil
}

// publishResult turns the error of the publish step into the answer. A verdict on the content or on the root of trust is a failure of this
// import, recorded against the class; anything else is the machinery's (a disk, a store), and the engine takes the stage back so the same
// file is offered again, which finds the rows done and repeats this step.
func (im *Importer) publishResult(err error) (updates.Result, error) {
	if errors.Is(err, updates.ErrPublishRefused) || errors.Is(err, updates.ErrNoCatalogKey) {
		code := updates.PublishCode(err)
		im.log.Warn("geoip publish refused", logattr.Enum("code", code))
		return updates.Failed(code), nil
	}
	return updates.Result{}, err
}

func createdAt(m *updates.Manifest) *time.Time {
	if m == nil || m.CreatedAt <= 0 {
		return nil
	}
	t := time.Unix(m.CreatedAt, 0).UTC()
	return &t
}

// readLicence reads and checks the licence text of the entry (6.2): UTF-8, no NUL, at most 64 KiB.
func readLicence(files fs.FS, rel string) ([]byte, error) {
	var op fileOpener = files
	f, err := op.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := parse.Gunzip(f)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(zr, parse.MaxLicenceText+1))
	if err != nil {
		return nil, err
	}
	if err := parse.CheckLicenceText(b); err != nil || len(b) == 0 {
		return nil, errors.New("geoipimport: the licence text is refused")
	}
	return b, nil
}

// revisionDigest is the sha256 of a revision of this source (3.2 item 2: over the files in registry order and the licence text): the three
// hashes of the published files, then the hash of the licence text, under a label so no other source can make the same value. It is made
// from the compressed files, so a content seen before is known without decompressing 60 MB again.
func revisionDigest(e *fetcher.Entry, licence []byte) []byte {
	h := sha256.New()
	h.Write([]byte("ctrlz geoip revision v1\n"))
	for _, f := range e.Files {
		raw, _ := hex.DecodeString(f.SHA256) // ReadManifest held it to 64 hex digits
		h.Write(raw)
	}
	lh := sha256.Sum256(licence)
	h.Write(lh[:])
	return h.Sum(nil)
}

// tmpSet remembers the temporary files of one import, so that every way out removes what was not renamed into place.
type tmpSet struct {
	root  *os.Root
	names map[string]bool
}

func (t *tmpSet) add(n string) { t.names[n] = true }
func (t *tmpSet) placed(n string) {
	delete(t.names, n)
}
func (t *tmpSet) clean() {
	for n := range t.names {
		_ = t.root.Remove(n)
	}
}

// counts is what a revision records of its files, for the report and for a judgement that has no file to open (6.3).
type counts struct {
	CityNodes    uint   `json:"city_nodes"`
	ASNNodes     uint   `json:"asn_nodes"`
	CountryNodes uint   `json:"country_nodes"`
	IRv4         uint64 `json:"ir_ipv4"`
	IRv6         uint64 `json:"ir_ipv6_64s"`
	ASNNames     int    `json:"asn_names"`
	// KnownWrong counts the addresses of the compiled list of 10.1 the Country file answers otherwise, within the bounds that
	// let it pass.
	KnownWrong int `json:"known_wrong,omitempty"`
}

// verdict is what judging a candidate set found.
type verdict struct {
	refused *geoip.CheckError // a structural failure: the set is refused
	holds   []string          // reasons that wait for a person
	counts  counts
	epochs  map[geoip.Kind]time.Time
	names   string // the temporary names file
	// wrong are the known addresses the Country file answers otherwise, set whether the set passes or not.
	wrong []geoip.Mismatch
}

func (v *verdict) hold(reason string) {
	for _, h := range v.holds {
		if h == reason {
			return
		}
	}
	v.holds = append(v.holds, reason)
}

// fresh judges a body the importer has not seen.
func (im *Importer) fresh(ctx context.Context, files fs.FS, m *updates.Manifest, origin updates.Origin, e *fetcher.Entry, text, digest []byte, snap snapshot) (updates.Result, error) {
	root, err := os.OpenRoot(im.dir)
	if err != nil {
		return updates.Result{}, wrapf("the geoip directory cannot be opened", err)
	}
	defer root.Close()
	tmps := &tmpSet{root: root, names: map[string]bool{}}
	defer tmps.clean()

	staged := map[geoip.Kind]staged{}
	for i, k := range kinds() {
		if err := ctx.Err(); err != nil {
			return updates.Result{}, err
		}
		st, err := stageGzip(root, files, path.Join(im.srcDir, e.Files[i].Name), e.Files[i].SHA256, ".mmdb", im.maxFile)
		if err != nil {
			code, known := stageCode(err)
			if !known {
				return updates.Result{}, wrapf("a file cannot be staged", err)
			}
			return im.sourceFailed(ctx, snap, code)
		}
		tmps.add(st.tmp)
		staged[k] = st
	}
	// A set whose decompressed files are the active ones is not new, whatever its compressed form was.
	if snap.active != nil && sameFiles(snap.active, staged) {
		return updates.Unchanged(), nil
	}
	v, err := im.judge(root, tmps, staged, snap, text)
	if err != nil {
		// The names file is written after the big files, so a volume that filled meanwhile meets it here: the same condition staging
		// reports as no_space, and it must raise the same alert rather than fail the run with no code.
		if errors.Is(err, errDiskFull) {
			code, _ := stageCode(err)
			return im.sourceFailed(ctx, snap, code)
		}
		return updates.Result{}, err
	}
	if v.refused != nil {
		return im.refuse(ctx, snap, m, origin, digest, staged, v)
	}
	if len(v.wrong) > 0 {
		// Within the bounds of 10.1, so not held: a person reads here that the list or the file is going stale, before it refuses.
		im.log.Warn("geoip file answers known addresses otherwise", logattr.Int("addresses", len(v.wrong)))
	}
	return im.release(ctx, root, tmps, m, origin, e, text, digest, snap, staged, v)
}

func sameFiles(active map[geoip.Kind]row, staged map[geoip.Kind]staged) bool {
	for k, st := range staged {
		if !bytes.Equal(active[k].sha, st.sha) {
			return false
		}
	}
	return true
}

// stageCode maps the error of staging a file to the code of the source, and false for an error that is the machinery's.
func stageCode(err error) (updates.Code, bool) {
	switch {
	case errors.Is(err, errTooLarge):
		return updates.CodeTooLarge, true
	case errors.Is(err, errDiskFull):
		return updates.CodeNoSpace, true
	case errors.Is(err, errBadHash), errors.Is(err, errBadGzip):
		return updates.CodeBadFile, true
	}
	return "", false
}

// judge runs the checks of 10.1 on the staged files. A structural failure is returned in the verdict and stops there; what a person may
// overrule (a licence, a size, the Iranian space, files that cannot be compared) is collected, all of it, so the page shows every reason.
func (im *Importer) judge(root *os.Root, tmps *tmpSet, staged map[geoip.Kind]staged, snap snapshot, text []byte) (*verdict, error) {
	v := &verdict{epochs: map[geoip.Kind]time.Time{}}
	now := im.now()
	readers := map[geoip.Kind]*geoip.Mapped{}
	defer func() {
		for _, r := range readers {
			_ = r.Close()
		}
	}()
	for _, k := range kinds() {
		p := geoip.CheckParams{Now: now}
		if a, ok := snap.active[k]; ok && a.epoch != nil && a.epoch.Unix() > 0 {
			p.ActiveEpoch = uint(a.epoch.Unix())
		}
		r, err := geoip.OpenChecked(im.dir, staged[k].tmp, k, p)
		if err != nil {
			var ce *geoip.CheckError
			if errors.As(err, &ce) {
				v.refused = ce
				return v, nil
			}
			return nil, err
		}
		readers[k] = r
		v.epochs[k] = time.Unix(int64(r.Reader.Metadata.BuildEpoch), 0).UTC()
	}
	country, asn, city := readers[geoip.KindCountry].Reader, readers[geoip.KindASN].Reader, readers[geoip.KindCity].Reader
	wrong, err := geoip.CheckKnown(country)
	v.wrong = wrong
	if err != nil {
		return refused(v, err)
	}
	space, err := geoip.IRSpace(country)
	if err != nil {
		return refused(v, err)
	}
	rows, err := geoip.ASNNames(asn)
	if err != nil {
		return refused(v, err)
	}
	v.names, err = writeTemp(root, ".tsv", func(w io.Writer) error { return im.names(w, rows) })
	if err != nil {
		// Only WriteNames's own refusal (more rows or bytes than 10.2 allows, a number twice) condemns the file. A disk, permission or
		// descriptor error is the machinery's: it is returned so nothing is recorded and the same body is judged again when it is fixed.
		if errors.Is(err, geoip.ErrNamesRefused) {
			return refused(v, err)
		}
		return nil, err
	}
	tmps.add(v.names)
	v.counts = counts{
		CityNodes: city.Metadata.NodeCount, ASNNodes: asn.Metadata.NodeCount, CountryNodes: country.Metadata.NodeCount, ASNNames: len(rows),
		KnownWrong: len(v.wrong),
	}
	v.counts.IRv4, v.counts.IRv6 = space.Counts()

	// A person decides these.
	if im.licenceChanged(snap, text) {
		v.hold(rules.HoldLicence)
	}
	if snap.active == nil {
		e4, e6 := im.src.ExpectModes["ir_ipv4"], im.src.ExpectModes["ir_ipv6_64s"]
		if geoip.CheckRange(space, e4.Min, e4.Max, e6.Min, e6.Max) != nil {
			v.hold(rules.HoldRange)
		}
		return v, nil
	}
	actives := map[geoip.Kind]*geoip.Mapped{}
	defer func() {
		for _, r := range actives {
			_ = r.Close()
		}
	}()
	for _, k := range kinds() {
		a, err := geoip.OpenActive(im.dir, geoip.FileName(k, hex.EncodeToString(snap.active[k].sha)), k)
		if err != nil {
			v.hold(rules.HoldUncompared) // the files of the active rows are gone: nothing to compare with (10.1)
			return v, nil
		}
		actives[k] = a
	}
	for _, k := range kinds() {
		if geoip.CheckNodeCount(k, actives[k].Reader.Metadata.NodeCount, readers[k].Reader.Metadata.NodeCount) != nil {
			v.hold(rules.HoldSize)
		}
	}
	old, err := geoip.IRSpace(actives[geoip.KindCountry].Reader)
	if err != nil {
		v.hold(rules.HoldUncompared)
		return v, nil
	}
	if geoip.CheckCoverage(old, space) != nil {
		v.hold(rules.HoldCoverage)
	}
	return v, nil
}

// refused records a check that is a structural failure and ends the judgement. Any other error of a check is a refusal of the file too
// (the readers answer with a *geoip.CheckError, and a panic of the library is one of them).
func refused(v *verdict, err error) (*verdict, error) {
	var ce *geoip.CheckError
	if errors.As(err, &ce) {
		v.refused = ce
		return v, nil
	}
	// The names reader and writer say "this file holds more than 10.2 allows" with their own sentinel; it is the ASN file's fault.
	if errors.Is(err, geoip.ErrNamesRefused) {
		v.refused = &geoip.CheckError{Kind: geoip.KindASN, Reason: geoip.ReasonRecord}
		return v, nil
	}
	return nil, err
}

// licenceChanged is the licence rule of 6.3: the text differs from the accepted revision's, or, where none is accepted, from the registry's hash.
func (im *Importer) licenceChanged(snap snapshot, text []byte) bool {
	if acc := snap.byState("accepted"); acc != nil && acc.LicenceText != nil {
		return *acc.LicenceText != string(text)
	}
	want, ok := im.src.LicenceHash()
	if !ok {
		return false // the registry has not read the text yet; an announced source cannot be in this state (5.6 item 3)
	}
	got := sha256.Sum256(text)
	return !bytes.Equal(want, got[:])
}

// refuse records a refused set as a rejected revision, so its body is not judged again (6.3: a rejected hash is not offered again until the
// admin reopens it), and answers Failed(bad_file). A refusal that depends on the clock (a file dated in the future) leaves no row: the same
// body is welcome when the clock is right.
func (im *Importer) refuse(ctx context.Context, snap snapshot, m *updates.Manifest, origin updates.Origin, digest []byte, staged map[geoip.Kind]staged, v *verdict) (updates.Result, error) {
	im.log.Warn("geoip files refused", logattr.Enum("kind", v.refused.Kind), logattr.Enum("reason", v.refused.Reason))
	record := func(insert bool) error {
		return im.db.Do(ctx, func(tx Tx) error {
			c := string(updates.CodeBadFile)
			if insert {
				doc, _ := json.Marshal(map[string]string{"refused": string(v.refused.Reason), "kind": string(v.refused.Kind)})
				var total int64
				for _, s := range staged {
					total += s.size
				}
				_, err := tx.CatalogRevisionInsert(store.CatalogRevisionNew{
					SourceID: SourceID, SHA256: digest, Bytes: total, Counts: doc, Origin: originOf(m), State: "rejected", FetchedAt: createdAt(m),
				})
				if err != nil {
					return err
				}
			}
			return tx.CatalogSourceChecked(SourceID, "failing", snap.src.Failures+1, &c, nil, false, nil)
		})
	}
	err := record(v.refused.Reason != geoip.ReasonFuture)
	if errors.Is(err, store.ErrConflict) {
		// The body already has a revision (one this decision did not read). On PostgreSQL the unique violation aborted the transaction,
		// so it cannot be swallowed inside it; the source is marked in a transaction of its own.
		err = record(false)
	}
	if err != nil {
		return updates.Result{}, err
	}
	return updates.Failed(updates.CodeBadFile), nil
}

func originOf(m *updates.Manifest) string {
	if m == nil {
		return "online"
	}
	return "bundle"
}

// release places the files, writes the revision and its rows, and, when nothing holds the set, makes it the active one.
func (im *Importer) release(ctx context.Context, root *os.Root, tmps *tmpSet, m *updates.Manifest, origin updates.Origin, e *fetcher.Entry, text, digest []byte, snap snapshot, staged map[geoip.Kind]staged, v *verdict) (updates.Result, error) {
	// The files come first and get their final names before any row names them. A crash in between leaves files no row names, which the
	// sweep removes after its grace; the other order would leave rows that name files that are not there.
	for _, k := range kinds() {
		if err := place(root, staged[k].tmp, geoip.FileName(k, staged[k].hexSHA)); err != nil {
			return updates.Result{}, wrapf("a file cannot be placed", err)
		}
		tmps.placed(staged[k].tmp)
	}
	if err := place(root, v.names, geoip.NamesFileName(staged[geoip.KindASN].hexSHA)); err != nil {
		return updates.Result{}, wrapf("the names file cannot be placed", err)
	}
	tmps.placed(v.names)

	newest := v.epochs[geoip.KindCity]
	var total int64
	for _, k := range kinds() {
		if v.epochs[k].After(newest) {
			newest = v.epochs[k]
		}
		total += staged[k].size
	}
	month := e.Month
	if month == "" {
		month = newest.Format("2006-01")
	}
	doc, _ := json.Marshal(v.counts)
	licence := string(text)
	state := "accepted"
	if len(v.holds) > 0 {
		state = "held"
	}
	err := im.db.Do(ctx, func(tx Tx) error {
		if err := tx.CatalogSourceEnsure(SourceID, string(source.ClassGeoIP)); err != nil {
			return err
		}
		if err := replaceHeld(tx, snap.revs, uuid.Nil); err != nil {
			return err
		}
		if state == "accepted" {
			if err := rotate(tx, snap.revs, uuid.Nil); err != nil {
				return err
			}
		}
		rev, err := tx.CatalogRevisionInsert(store.CatalogRevisionNew{
			SourceID: SourceID, SHA256: digest, UpstreamVersion: &month, UpstreamTime: &newest, Bytes: total, Counts: doc,
			Origin: originOf(m), State: state, Reasons: v.holds, LicenceText: &licence, FetchedAt: createdAt(m),
		})
		if err != nil {
			return err
		}
		ids := map[geoip.Kind]row{}
		for _, k := range kinds() {
			epoch := v.epochs[k]
			id, err := tx.GeoipVersionAdd(tableKind(k), month, staged[k].sha, rev, &epoch)
			if err != nil {
				return err
			}
			ids[k] = row{id: id, kind: k}
		}
		if state == "held" {
			reason := v.holds[0]
			return tx.CatalogSourceChecked(SourceID, "held", 0, &reason, nil, false, nil)
		}
		if err := activate(tx, ids); err != nil {
			return err
		}
		if err := tx.CatalogPublicSourceSet(SourceID, month); err != nil {
			return err
		}
		return tx.CatalogSourceChecked(SourceID, "ok", 0, nil, nil, true, createdAt(m))
	})
	if err != nil {
		return updates.Result{}, err
	}
	if state == "held" {
		im.log.Info("geoip files held", logattr.Int("reasons", len(v.holds)))
		return updates.Held(strings.Join(v.holds, ",")), nil
	}
	version, _, err := im.syncPublished(ctx, m, true)
	if err != nil {
		return im.publishResult(err)
	}
	return updates.Activated(version), nil
}

// replaceHeld rejects a held revision that a newer one replaces, and deletes its rows (6.3: the held row and its files go). keep is the one
// revision that stays as it is.
func replaceHeld(tx Tx, revs []store.CatalogRevision, keep uuid.UUID) error {
	for i := range revs {
		if r := &revs[i]; r.State == "held" && r.ID != keep {
			if _, err := tx.CatalogRevisionSetState(r.ID, "rejected", nil, uuid.Nil); err != nil {
				return err
			}
			if err := deleteRows(tx, r.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// rotate makes room for a revision that is about to be accepted: the older `previous` revisions lose their rows (10.1: only the newest one
// stays, with its files), and the accepted one becomes previous. keep is the revision that is taking the place.
func rotate(tx Tx, revs []store.CatalogRevision, keep uuid.UUID) error {
	for i := range revs {
		if r := &revs[i]; r.State == "previous" && r.ID != keep {
			if err := deleteRows(tx, r.ID); err != nil {
				return err
			}
		}
	}
	for i := range revs {
		if r := &revs[i]; r.State == "accepted" && r.ID != keep {
			if _, err := tx.CatalogRevisionSetState(r.ID, "previous", nil, uuid.Nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// deleteRows deletes the inactive rows a revision made. An active row stays (the store refuses it), which is only ever a revision that is
// in use.
func deleteRows(tx Tx, rev uuid.UUID) error {
	rows, err := tx.GeoipVersionsOfRevision(rev)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := tx.GeoipVersionDelete(r.ID); err != nil {
			return err
		}
	}
	return nil
}

// activate makes the three rows the active ones of their kinds in the transaction the caller is in (10.1: together).
func activate(tx Tx, rows map[geoip.Kind]row) error {
	for _, k := range kinds() {
		ok, err := tx.GeoipVersionActivate(rows[k].id, tableKind(k))
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("geoipimport: the %s row to activate is gone", k)
		}
	}
	return nil
}

// syncPublished brings the directory and the nodes' files in step with the active rows: it writes active.json when it differs, and calls
// Publish when force is set or the engine's active bundle holds other files than the rows (10.1). published says Publish ran, and version
// is what it returned. The manifest argument is the rule of 10.1: nil inside the online run that fetched the files, the bundle's inside a
// bundle's run, an empty one everywhere else.
func (im *Importer) syncPublished(ctx context.Context, arg *updates.Manifest, force bool) (version uint64, published bool, err error) {
	var rows []row
	err = im.db.Do(ctx, func(tx Tx) error {
		act, err := tx.GeoipVersionsActive()
		rows = toRows(act)
		return err
	})
	if err != nil {
		return 0, false, err
	}
	set := setOf(rows)
	if set == nil {
		return 0, false, nil
	}
	root, err := os.OpenRoot(im.dir)
	if err != nil {
		return 0, false, wrapf("the geoip directory cannot be opened", err)
	}
	defer root.Close()
	if err := writeActive(root, set); err != nil {
		return 0, false, err
	}
	need := force
	if !need {
		ab, ok, err := im.pubd.ActiveGeoip(ctx)
		if err != nil {
			return 0, false, err
		}
		need = !ok || !bundleMatches(ab.Dir, set)
	}
	if !need {
		return 0, false, nil
	}
	version, err = im.publish(ctx, root, set, arg)
	return version, err == nil, err
}

// writeActive writes active.json when its bytes differ from what the rows say (temporary name, sync, rename: 3.3).
func writeActive(root *os.Root, set map[geoip.Kind]row) error {
	want, err := geoip.Active{
		City:    hex.EncodeToString(set[geoip.KindCity].sha),
		Country: hex.EncodeToString(set[geoip.KindCountry].sha),
		ASN:     hex.EncodeToString(set[geoip.KindASN].sha),
	}.Marshal()
	if err != nil {
		return err
	}
	if have, err := readCapped(root, geoip.ActiveFile, 1<<10); err == nil && bytes.Equal(have, want) {
		return nil
	}
	tmp, err := writeTemp(root, ".json", func(w io.Writer) error { _, err := w.Write(want); return err })
	if err != nil {
		return wrapf("active.json cannot be written", err)
	}
	if err := place(root, tmp, geoip.ActiveFile); err != nil {
		_ = root.Remove(tmp)
		return wrapf("active.json cannot be placed", err)
	}
	return nil
}

// publish gives Publish a directory of country.mmdb and asn.mmdb, the two files a node opens (10.1), made as copies in a directory of
// their own that is removed afterwards.
func (im *Importer) publish(ctx context.Context, root *os.Root, set map[geoip.Kind]row, arg *updates.Manifest) (uint64, error) {
	rnd, err := randomSuffix()
	if err != nil {
		return 0, err
	}
	sub := pubPrefix + rnd
	if err := root.Mkdir(sub, 0o755); err != nil {
		return 0, err
	}
	defer func() { _ = root.RemoveAll(sub) }()
	for to, k := range map[string]geoip.Kind{pubCountry: geoip.KindCountry, pubASN: geoip.KindASN} {
		if err := copyInto(root, geoip.FileName(k, hex.EncodeToString(set[k].sha)), sub+"/"+to); err != nil {
			return 0, wrapf("a file cannot be copied for publishing", err)
		}
	}
	return im.pub.Publish(ctx, signv1.Kind_KIND_GEOIP, filepath.Join(im.dir, sub), arg)
}

// bundleMatches says the directory of the engine's active bundle holds the files of the rows, by hash.
func bundleMatches(dir string, set map[geoip.Kind]row) bool {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	for name, k := range map[string]geoip.Kind{pubCountry: geoip.KindCountry, pubASN: geoip.KindASN} {
		h, err := hashFile(root, name)
		if err != nil || !bytes.Equal(h, set[k].sha) {
			return false
		}
	}
	return true
}
