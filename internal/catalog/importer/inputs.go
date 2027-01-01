package importer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"io"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// inputsDoc is `catalog_versions.inputs` (6.1, 6.4): what a build read, so two builds of the same inputs are known to be the same and a restore knows
// which revision each source had in a good version. Maps are encoded in key order, so the same inputs are the same bytes.
type inputsDoc struct {
	// Sources are the accepted revision (hex SHA-256) of every enabled source of `filters` and `services`, `base` included.
	Sources   map[string]string `json:"sources"`
	Overrides string            `json:"overrides"`
	Registry  string            `json:"registry"`
	Builder   string            `json:"builder"`
	// Expired are the modes that 7 item 4 empties at the time of the build.
	Expired []string `json:"expired,omitempty"`
	// Take are the import-row digests an admin took (8.2 item 5).
	Take map[string]string `json:"take,omitempty"`
	// Swap is what a restore by request changed in the rows when it was staged (6.5), so a worker that dies before the release puts back exactly those
	// rows and nothing else (S2-r4-1, S2-r4-2). It is not an input of the build: equal and sameInputs ignore it. An owed restore leaves it empty, because
	// it keeps its rows when it fails.
	Swap []swapRec `json:"swap,omitempty"`
	// Pair says the version is a restore of the whole pair by request: OPS's rollback (also when it pays an owed restore), or the catalogue page's
	// restore with no source. The update pages drop the note of a failed filters rollback only for such a version (p6-ops 6.2 item 5). It is no input of the build either.
	Pair bool `json:"pair,omitempty"`
}

// swapRec is one row change of a restore: the returning revision with the state it had, and the accepted one it replaced.
type swapRec struct {
	Source    string `json:"source"`
	Good      string `json:"good"`
	GoodState string `json:"good_state"`
	Bad       string `json:"bad,omitempty"`
}

// withoutSwap is the document as the build inputs alone.
func (d inputsDoc) withoutSwap() inputsDoc {
	d.Swap, d.Pair = nil, false
	return d
}

func (d inputsDoc) json() []byte {
	b, _ := json.Marshal(d)
	return b
}

func (d inputsDoc) equal(raw []byte) bool {
	var o inputsDoc
	if json.Unmarshal(raw, &o) != nil {
		return false
	}
	return bytes.Equal(d.withoutSwap().json(), o.withoutSwap().json())
}

// sameInputs says two stored documents hold the same build inputs, whatever rows a restore changed to stage them.
func sameInputs(a, b []byte) bool {
	var x, y inputsDoc
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return bytes.Equal(canonical(a), canonical(b))
	}
	return bytes.Equal(x.withoutSwap().json(), y.withoutSwap().json())
}

func (c *Catalog) registryDigest() string {
	h := sha256.New()
	b, _ := json.Marshal(c.cfg.Reg.Sources())
	h.Write(b)
	for _, m := range c.cfg.Reg.Modes() {
		mb, _ := json.Marshal(m)
		h.Write(mb)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// snapshot is what a build is computed from, read in one transaction so the rows agree with each other.
type snapshot struct {
	now      time.Time
	sources  map[string]store.CatalogSource
	accepted map[string]store.CatalogRevision // enabled sources of the two classes that have an accepted revision
	versions []store.CatalogVersion
	override overrideSet
	filters  []store.CatalogFilterInfo
	modes    []store.CatalogModeRow
	services []store.CatalogSvc
	// imported are the import rows of each service in the version in force (8.2 item 5).
	imported map[string][]build.ImportRow
	rows     []store.CatalogNoRedirect
	// domains and aliases are the stored rows of every service, by slug: a service the base dropped keeps them (8.6).
	domains map[string][]store.CatalogServiceDomain
	aliases map[string][]string
	// baseBody is the tar of the accepted base, empty when there is none.
	baseBody []byte
	// baseDecided and sourcesDecided say a person decided the accepted revision (S11's waiver, 8.7).
	decided map[string]bool
}

func (c *Catalog) snapshot(ctx context.Context) (*snapshot, error) {
	s := &snapshot{sources: map[string]store.CatalogSource{}, accepted: map[string]store.CatalogRevision{}, imported: map[string][]build.ImportRow{},
		decided: map[string]bool{}, domains: map[string][]store.CatalogServiceDomain{}, aliases: map[string][]string{}}
	err := c.do(ctx, func(tx Tx) error {
		var err error
		if s.now, err = tx.CatalogNow(); err != nil {
			return err
		}
		srcs, err := tx.CatalogSources()
		if err != nil {
			return err
		}
		for _, r := range srcs {
			s.sources[r.ID] = r
		}
		accepted, err := tx.CatalogRevisionsByState(revAccepted, 500)
		if err != nil {
			return err
		}
		for _, r := range accepted {
			if row, ok := s.sources[r.SourceID]; ok && row.Enabled && isCatalogClass(row.Class) {
				s.accepted[r.SourceID] = r
				s.decided[r.SourceID] = r.DecidedBy != uuid.Nil
			}
		}
		if rev, ok := s.accepted[sourceBase]; ok {
			body, found, err := tx.CatalogRevisionBody(rev.ID)
			if err != nil {
				return err
			}
			if found {
				s.baseBody = body
			}
		}
		if s.versions, err = versionWindow(tx, 200); err != nil {
			return err
		}
		ov, err := tx.CatalogOverrides()
		if err != nil {
			return err
		}
		if s.filters, err = tx.CatalogFiltersAll(); err != nil {
			return err
		}
		if s.modes, err = tx.CatalogFilterModesAll(); err != nil {
			return err
		}
		if s.services, err = tx.CatalogServicesAll(); err != nil {
			return err
		}
		// The overrides are read after the services: an admin service keeps the id its first build gave it.
		known := make(map[string]uint32, len(s.services))
		for _, sv := range s.services {
			known[sv.Slug] = uint32(sv.WireID)
		}
		s.override = readOverrides(ov, known)
		doms, err := tx.CatalogServiceDomainsAll()
		if err != nil {
			return err
		}
		for _, d := range doms {
			s.domains[d.Slug] = append(s.domains[d.Slug], d)
			if d.Origin == string(check.OriginImport) {
				s.imported[d.Slug] = append(s.imported[d.Slug], build.ImportRow{Kind: check.DomainKind(d.Kind), Pattern: d.Pattern})
			}
		}
		als, err := tx.CatalogAliasesAll()
		if err != nil {
			return err
		}
		for _, a := range als {
			s.aliases[a.Slug] = append(s.aliases[a.Slug], a.Alias)
		}
		s.rows, err = tx.CatalogNoRedirectAll()
		return err
	})
	return s, err
}

func isCatalogClass(c string) bool {
	return c == string(source.ClassFilters) || c == string(source.ClassServices)
}

// inputs is the document of the build this snapshot would make.
func (c *Catalog) inputs(s *snapshot, take map[string]string) inputsDoc {
	d := inputsDoc{Sources: map[string]string{}, Overrides: hex.EncodeToString(s.override.digest), Registry: c.registryDigest(), Builder: BuilderVersion}
	for id, r := range s.accepted {
		d.Sources[id] = hex.EncodeToString(r.SHA256)
	}
	for id, r := range s.accepted {
		src, ok := c.cfg.Reg.Get(id)
		if !ok || len(src.ExpectModes) == 0 || r.UpstreamTime == nil {
			continue
		}
		for mode := range src.ExpectModes {
			if check.NRDExpired(mode, *r.UpstreamTime, s.now) {
				d.Expired = append(d.Expired, id+"/"+mode)
			}
		}
	}
	sort.Strings(d.Expired)
	if len(take) > 0 {
		d.Take = take
	}
	return d
}

// revs is build.Revisions over the accepted revisions of a snapshot and the raw tree.
type revs struct {
	c *Catalog
	s *snapshot
}

var _ build.Revisions = revs{}

func (r revs) Files(_ context.Context, id string) ([]io.ReadCloser, bool, error) {
	rev, ok := r.s.accepted[id]
	if !ok {
		return nil, false, nil
	}
	src, ok := r.c.cfg.Reg.Get(id)
	if !ok {
		return nil, false, nil
	}
	if !r.c.ownsFiles(src) {
		return nil, true, nil // the base and its cuts read the base's files, the build's own input
	}
	files, err := r.c.openData(src, rev.SHA256)
	if err != nil {
		return nil, false, err
	}
	return files, true, nil
}

func (r revs) LastModified(id string) time.Time {
	if rev, ok := r.s.accepted[id]; ok && rev.UpstreamTime != nil {
		return *rev.UpstreamTime
	}
	return time.Time{}
}

// missingFiles lists the enabled sources whose accepted revision lacks a raw file (3.3): no build runs until they are brought back or turned off.
func (c *Catalog) missingFiles(s *snapshot) []string {
	var out []string
	for id, r := range s.accepted {
		src, ok := c.cfg.Reg.Get(id)
		if !ok {
			continue
		}
		if !c.hasFiles(src, r.SHA256) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// parseBase reads the accepted base's tar.
func parseBase(body []byte) (*base.Base, error) {
	if len(body) == 0 {
		return nil, errors.New("importer: no accepted base")
	}
	files, err := base.ReadTar(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	return base.Parse(files)
}

// buildInput assembles build.Input from a snapshot and the base, reading nothing else (6.4). version and key are the staged row's.
func (c *Catalog) buildInput(s *snapshot, version int64, key []byte, b *base.Base, take map[string]string) build.Input {
	over := s.override
	in := build.Input{
		Version: uint64(version), Key: key, Now: s.now, Lab: c.cfg.Lab, Reg: c.cfg.Reg, Base: applySets(b, over.set), Over: over.build,
		Revs: revs{c: c, s: s}, Store: c.cfg.Disk, ModeWire: map[source.ModeKey]uint32{}, Filters: map[string]build.FilterMeta{}, Take: take,
	}
	for _, f := range s.filters {
		in.Filters[f.ID] = build.FilterMeta{WireID: uint16(f.WireID), Native: f.Native}
	}
	for _, m := range s.modes {
		in.ModeWire[source.ModeKey(m.Filter+"/"+m.Mode)] = uint32(m.WireID)
	}
	for _, sv := range s.services {
		in.History = append(in.History, check.HistoryEntry{Slug: sv.Slug, WireID: uint32(sv.WireID)})
	}
	// A service the base dropped keeps its stored domains as base domains (8.6), so its old import rows are not also passed as the import rows to compare.
	kp := keptServices(s, in.Base, over)
	in.Kept = kp.services
	in.PreviousImported = s.imported
	if len(kp.rows) > 0 {
		in.PreviousImported = maps.Clone(s.imported)
		for slug := range kp.rows {
			delete(in.PreviousImported, slug)
		}
	}
	var retained []check.Row
	for _, r := range s.rows {
		in.PreviousRows = append(in.PreviousRows, check.Row{Pattern: r.Pattern, Scope: check.Scope(r.Scope), Origin: check.Origin(r.Origin)})
		// 9.1 item 4: an import row that its sources no longer give leaves after two runs of the sources, or at once in the first build with a revision a
		// person decided; while one of the two sources is off none leaves, whoever decided (importRowsStay).
		if r.Origin == string(check.OriginImport) && c.importRowsStay(s, r.MissingRuns) {
			retained = append(retained, check.Row{Pattern: r.Pattern, Scope: check.Scope(r.Scope), Origin: check.OriginImport})
		}
	}
	in.RetainedImport = retained
	in.Waived = c.waived(s)
	return in
}

// waived is the exception of S11 for the first build with an import revision a person decided (8.7): the person has seen the rows that leave.
func (c *Catalog) waived(s *snapshot) bool {
	cur := currentVersion(s.versions)
	for _, id := range []string{sourceBootmortis, sourceCategoryIR, sourceBase} {
		rev, ok := s.accepted[id]
		if !ok || !s.decided[id] {
			continue
		}
		if cur == nil {
			return true
		}
		var d inputsDoc
		if json.Unmarshal(cur.Inputs, &d) != nil || d.Sources[id] != hex.EncodeToString(rev.SHA256) {
			return true
		}
	}
	return false
}

// versionWindow is the newest `limit` versions with the live pair (`current` and `previous`) added when they are older. Every failed build puts a row above
// them, so a window of the newest ones alone loses the pair after a run of failures, and what is judged against it (the retention of revisions, the table
// check, the alerts, a restore) would then act as if there were none. Newest first.
func versionWindow(tx Tx, limit int) ([]store.CatalogVersion, error) {
	vs, err := tx.CatalogVersionList(limit)
	if err != nil {
		return nil, err
	}
	live, err := tx.CatalogVersionsLive()
	if err != nil {
		return nil, err
	}
	for _, l := range live {
		if !slices.ContainsFunc(vs, func(v store.CatalogVersion) bool { return v.Version == l.Version }) {
			vs = append(vs, l)
		}
	}
	sort.SliceStable(vs, func(i, j int) bool { return vs[i].Version > vs[j].Version })
	return vs, nil
}

func currentVersion(vs []store.CatalogVersion) *store.CatalogVersion {
	for i := range vs {
		if vs[i].State == "current" {
			return &vs[i]
		}
	}
	return nil
}

// The two sources that give import rows (9.1 item 2).
func importSources() []string { return []string{sourceBootmortis, sourceCategoryIR} }

// importsOff says one of the two import sources is turned off (9.1 item 4: then none of the rows leaves).
func (c *Catalog) importsOff(s *snapshot) bool {
	for _, id := range importSources() {
		if r, ok := s.sources[id]; ok && !r.Enabled {
			return true
		}
	}
	return false
}

// importDecided says the first build with a revision of an import source that a person decided is this one (9.1 item 4).
func (c *Catalog) importDecided(s *snapshot) bool {
	cur := currentVersion(s.versions)
	for _, id := range importSources() {
		rev, ok := s.accepted[id]
		if !ok || !s.decided[id] {
			continue
		}
		if cur == nil {
			return true
		}
		var d inputsDoc
		if json.Unmarshal(cur.Inputs, &d) != nil || d.Sources[id] != hex.EncodeToString(rev.SHA256) {
			return true
		}
	}
	return false
}

// importRunAdvances says an import source has a revision that the version in force was not built from, so this build is a new run of the sources for
// 9.1 item 4. A build also runs for a daily filter source, an override or a New Domains step, and over the same import revisions it learns nothing
// about a row that those sources do not give: counting it would drop a row on unchanged data after two such builds, where the rule says two runs.
func (c *Catalog) importRunAdvances(s *snapshot) bool {
	cur := currentVersion(s.versions)
	if cur == nil {
		return true
	}
	var d inputsDoc
	if json.Unmarshal(cur.Inputs, &d) != nil {
		return true
	}
	for _, id := range importSources() {
		if rev, ok := s.accepted[id]; ok && d.Sources[id] != hex.EncodeToString(rev.SHA256) {
			return true
		}
	}
	return false
}

// importRowsStay says an import row that its sources no longer give is kept in this build (9.1 item 4): while a source is off, always; otherwise until it
// has been missing for two runs, and never counted against a build that read the same import revisions as the one in force. A revision a person decided
// ends the wait at once, but not while a source is off.
func (c *Catalog) importRowsStay(s *snapshot, missingRuns int16) bool {
	if c.importsOff(s) {
		return true
	}
	if c.importDecided(s) {
		return false
	}
	return missingRuns < 1 || !c.importRunAdvances(s)
}
