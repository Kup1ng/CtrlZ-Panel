package build

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// FilterMeta is what the category table needs of a filter: its wire id and whether it is a native one (a 3rd Party list gives no
// category, SC 9.5).
type FilterMeta struct {
	WireID uint16
	Native bool
}

// Input is everything one build reads (6.4). The importer fills it from the database and the raw files; `ctrlz catalog gate` and
// the tests fill it from fixtures.
type Input struct {
	// Version and Key are the version number (6.4: the greater of max + 1 and the database clock in Unix seconds) and the 16 random
	// bytes every table of the version shares. A zero Key is drawn from crypto/rand.
	Version uint64
	Key     []byte
	// Now is the database clock.
	Now time.Time
	// Lab turns the floors of S11 off.
	Lab bool

	Reg  *source.Registry
	Base *base.Base
	Over Overrides
	// Kept are the services of origin base that the current base no longer lists (8.6): they stay in the tables with their stored domains as
	// base domains, so a profile that blocks one keeps acting. The caller strips from them every pattern another service owns.
	Kept  []check.Service
	Revs  Revisions
	Store TableStore

	// ModeWire is the wire id of each filter mode, and Filters the filters, both from catalog_filter_mode and catalog_filter.
	ModeWire map[source.ModeKey]uint32
	Filters  map[string]FilterMeta

	// History is every slug and wire id the panel ever had (S1).
	History []check.HistoryEntry
	// PreviousRows is the current version's never-proxied list (S11, the report).
	PreviousRows []check.Row
	// PreviousImported are the import rows of each service in the current version (8.2 item 5), and Take the digests an admin took.
	PreviousImported map[string][]ImportRow
	Take             map[string]string
	// RetainedImport are the import rows 9.1 item 4 keeps: missing from their source for less than two runs.
	RetainedImport []check.Row
	// Waived is S11's exception for the first build with a revision a person decided.
	Waived bool
	// Logos is the set of logo slugs the manifest has (S10). Nil means the manifest is not at hand and S10 is not computed.
	Logos map[string]bool
}

// TableRef names a table the build wrote.
type TableRef struct {
	Hash    []byte
	Size    int64
	Entries int
}

// Report is the report of a version (6.4), the content of `catalog_versions.report`.
type Report struct {
	Modes      map[string]*ModeReport `json:"modes"`
	Services   ServicesReport         `json:"services"`
	NoRedirect ListsReport            `json:"no_redirect"`
	// Categories counts services per category: the counts of 8.7 that the panel computes in each build.
	Categories map[string]int `json:"categories"`
	Lines      []check.Result `json:"lines"`
	Alerts     []Alert        `json:"alerts,omitempty"`
	Rewrites   int            `json:"rewrites"`
	Issues     []string       `json:"issues,omitempty"`
}

// Output is a built version. The tables are in the store; the rows are for the database.
type Output struct {
	Version uint64
	Key     []byte

	Filters  []ModeTable
	Service  TableRef
	Category TableRef
	NoRedir  TableRef

	Services []Service
	Rows     []check.Row
	Imported map[string][]ImportRow
	// Protected and Denylist are the effective lists, sorted. Common is common-domains.txt, which `catalog_common_domains` takes.
	Protected, Denylist, Common []string
	Rewrites                    []base.Rewrite
	// Imports are the import rows this build read from the two sources of 9.1 item 2, before the ranks: the importer counts the rows of the previous
	// version that are not among them as one more run missing (item 4).
	Imports []check.Row
	// Registered are all the names of this build found among last month's New Domains (7 item 6).
	Registered Registered

	Report Report
}

// Registered splits the New Domains hits by what each is for a person: a service domain (8.5) or a row of the never-proxied list (9.1 item 5).
// A pattern is a hit when the list holds it or its registrable name; what is listed here is always the pattern, never the name the list held.
// Both are sorted and unique, and a name may be in both.
type Registered struct {
	// Services are service domain patterns: the release records each on its domain check, which is what the admin's flag reads.
	Services []string
	// Rows are never-proxied rows. Nothing stores them yet.
	Rows []string
}

// RefusedError says why a release must not happen (6.4, last paragraph). The Output that comes with it holds the report.
type RefusedError struct{ Reasons []string }

func (e *RefusedError) Error() string { return "build refused: " + strings.Join(e.Reasons, "; ") }

// watchPattern puts a pattern on the watch with its registrable name. A change of owner happens there, and that is the name a list of new
// registrations carries: a host of a lapsed brand.example is taken over by whoever registers brand.example, and the list never names the host.
// A bare public suffix is never watched: RegistrableName has none for it.
func watchPattern(watch *check.Set, pattern string) {
	watch.Add(pattern)
	if reg, ok := check.RegistrableName(pattern); ok {
		watch.Add(reg)
	}
}

// splitRegistered sorts the hits of the watch list back into the two things the watch was made of.
func splitRegistered(found []string, services []Service, rows []check.Row) Registered {
	hit := check.NewSet(found...)
	hitFor := func(pattern string) bool {
		if hit.Has(pattern) {
			return true
		}
		reg, ok := check.RegistrableName(pattern)
		return ok && hit.Has(reg)
	}
	var out Registered
	for _, s := range services {
		for _, d := range s.Domains {
			if hitFor(d.Pattern) {
				out.Services = append(out.Services, d.Pattern)
			}
		}
	}
	for _, r := range rows {
		if hitFor(r.Pattern) {
			out.Rows = append(out.Rows, r.Pattern)
		}
	}
	slices.Sort(out.Services)
	out.Services = slices.Compact(out.Services)
	slices.Sort(out.Rows)
	out.Rows = slices.Compact(out.Rows)
	return out
}

// Run builds a version. It returns the Output, with its report, also when the build is refused, so the importer can store the report
// with the `failed` version.
func Run(ctx context.Context, in Input) (*Output, error) {
	switch len(in.Key) {
	case 0:
		in.Key = make([]byte, 16)
		if _, err := rand.Read(in.Key); err != nil {
			return nil, err
		}
	case 16:
	default:
		return nil, errors.New("the key of a version is 16 bytes")
	}
	lists := ApplyOverrides(in.Base, in.Over)

	// Services and the lists that depend on them come first, since the filters watch their domains.
	imports, importDrops, err := readImports(ctx, in)
	if err != nil {
		return nil, err
	}
	exp, err := readExport(ctx, in)
	if err != nil {
		return nil, err
	}
	svc := BuildServices(ServiceInput{
		Base: in.Base.Services, Over: in.Over, Kept: in.Kept, Export: exp, Denylist: lists.Denylist, Protected: lists.Protected, Parents: lists.Parents,
		Sentinels: in.Base.Sentinels, Rows: lists.Rows, Previous: in.PreviousImported, Take: in.Take,
	})
	rows, listRep, err := FinalRows(svc, imports, in.RetainedImport, in.Over, in.PreviousRows)
	if err != nil {
		return nil, err
	}
	for k, d := range importDrops {
		listRep.Import[k] = d
	}
	if len(rows) == 0 {
		return nil, errors.New("the never-proxied list is empty")
	}

	watch := check.NewSet()
	for _, s := range svc.Services {
		for _, d := range s.Domains {
			watchPattern(watch, d.Pattern)
		}
	}
	for _, r := range rows {
		watchPattern(watch, r.Pattern)
	}
	common, _ := base.CanonicalSet(in.Base.Common)
	fo, err := BuildFilters(ctx, FilterInput{
		Reg: in.Reg, Revs: in.Revs, Base: in.Base, Store: in.Store, Version: in.Version, Key: in.Key, Now: in.Now,
		Protected: lists.Protected, Common: common, Sentinels: in.Base.Sentinels, Watch: watch,
	})
	if err != nil {
		return nil, err
	}

	// A table that opened and answered wrongly refuses the release, and the build still ends, so the report reaches the importer.
	refusal := append([]string(nil), fo.Refused...)
	tableErr := func(err error) error {
		var pf *probeFailure
		if errors.As(err, &pf) {
			refusal = append(refusal, pf.Error())
			return nil
		}
		return err
	}
	out := &Output{Version: in.Version, Key: in.Key, Filters: fo.Tables, Services: svc.Services, Rows: rows, Imported: svc.Imported,
		Protected: sortedNames(lists.Protected), Denylist: sortedNames(lists.Denylist), Common: sortedNames(common), Rewrites: in.Base.Rewrites,
		Imports: imports, Registered: splitRegistered(fo.Registered, svc.Services, rows)}
	if out.Service, err = writeServiceTable(in, svc.Services); tableErr(err) != nil {
		return nil, err
	}
	if out.NoRedir, err = writeNoRedirect(in, rows); tableErr(err) != nil {
		return nil, err
	}
	if out.Category, err = writeCategories(in, fo, svc.Services); tableErr(err) != nil {
		return nil, err
	}

	rep := Report{Modes: map[string]*ModeReport{}, Services: svc.Report, NoRedirect: listRep, Categories: map[string]int{},
		Alerts: fo.Alerts, Rewrites: len(in.Base.Rewrites), Issues: lists.Issues}
	for k, m := range fo.Report {
		rep.Modes[string(k)] = m
	}
	for _, s := range svc.Services {
		rep.Categories[s.Category]++
	}
	rep.Lines = gateLines(in, out, lists, fo)
	out.Report = rep

	for _, l := range rep.Lines {
		if l.Required && l.Failed() {
			refusal = append(refusal, fmt.Sprintf("line %s failed: %d violations", l.ID, l.Total))
		}
	}
	if err := out.catalogRefCheck(in); err != nil {
		refusal = append(refusal, err.Error())
	}
	if len(refusal) > 0 {
		return out, &RefusedError{Reasons: refusal}
	}
	return out, nil
}

func sortedNames(s *check.Set) []string {
	n := s.Names()
	slices.Sort(n)
	return n
}

// readImports reads bootmortis and geosite/category-ir (9.1 item 2) and classifies their names. A source with no accepted revision
// gives nothing: item 4 keeps its rows, which RetainedImport holds.
func readImports(ctx context.Context, in Input) ([]check.Row, DropMap, error) {
	drops := DropMap{}
	ictx := check.ImportContext{Denylist: nil, Deny: nil}
	lists := ApplyOverrides(in.Base, in.Over)
	ictx.Denylist, ictx.Deny = lists.Denylist, lists.Deny
	var rows []check.Row
	for _, id := range []string{"bootmortis", "geosite/category-ir"} {
		src, ok := in.Reg.Get(id)
		if !ok {
			continue
		}
		files, found, err := in.Revs.Files(ctx, id)
		if err != nil {
			return nil, nil, fmt.Errorf("source %s: %w", id, err)
		}
		if !found || len(files) == 0 {
			closeReaders(files)
			continue
		}
		var got []string
		collect := func(e *parse.Entry) error {
			got = append(got, e.Name.String())
			return nil
		}
		r, err := parse.Gunzip(files[0])
		if err == nil {
			if src.Cut != nil {
				parent, _ := in.Reg.Get(src.Cut.From)
				_, err = parse.Cut(ctx, r, parse.SpecFor(parent), parse.SpecFor(src), src.Cut.List, collect)
			} else {
				_, err = parse.Parse(ctx, r, parse.SpecFor(src), collect)
			}
		}
		closeReaders(files)
		if err != nil {
			return nil, nil, fmt.Errorf("source %s: %w", id, err)
		}
		rows = append(rows, ImportOf(got, ictx, drops)...)
	}
	return rows, drops, nil
}

func closeReaders(f []io.ReadCloser) {
	for _, x := range f {
		_ = x.Close()
	}
}

// readExport reads the lists of the geosite export that the services name.
func readExport(ctx context.Context, in Input) (*Export, error) {
	src, ok := in.Reg.Get("geosite")
	if !ok {
		return nil, nil
	}
	files, found, err := in.Revs.Files(ctx, "geosite")
	if err != nil {
		return nil, fmt.Errorf("source geosite: %w", err)
	}
	if !found || len(files) == 0 {
		return nil, nil
	}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	want := map[string]bool{}
	for _, s := range in.Base.Services {
		for _, l := range s.Geosite {
			want[l] = true
		}
	}
	r, err := parse.Gunzip(files[0])
	if err != nil {
		return nil, err
	}
	return ReadExport(ctx, r, parse.SpecFor(src), want)
}

// keyArray copies the key of a version into a local array for the functions of shared/ that take one. The copy is a local of the
// caller, never an argument or a result of ours (the by-value lint), which is why this fills a pointer.
func keyArray(dst *[16]byte, key []byte) error {
	if copy(dst[:], key) != 16 || len(key) != 16 {
		return errors.New("the key of a version is 16 bytes")
	}
	return nil
}

func writeServiceTable(in Input, services []Service) (TableRef, error) {
	b := gtable.Builder{Kind: gtable.KindService, CatalogVersion: in.Version}
	if err := keyArray(&b.Key, in.Key); err != nil {
		return TableRef{}, err
	}
	for _, s := range services {
		for _, d := range s.Domains {
			n, err := names.ParseUser(d.Pattern)
			if err != nil {
				return TableRef{}, fmt.Errorf("service %s: %s: %w", s.Slug, d.Pattern, err)
			}
			b.Entries = append(b.Entries, gtable.Entry{Name: n.Wire(), Exact: d.Kind == check.KindFull, Wire: s.WireID})
		}
	}
	data, err := b.Build()
	if err != nil {
		return TableRef{}, fmt.Errorf("service table: %w", err)
	}
	w, err := in.Store.Create()
	if err != nil {
		return TableRef{}, err
	}
	defer w.Abort()
	if _, err := w.Write(data); err != nil {
		return TableRef{}, err
	}
	h, size, err := w.Commit()
	if err != nil {
		return TableRef{}, err
	}
	// A probe failure comes with the ref: the build goes on and the release is refused (6.4 item 4).
	ref := TableRef{Hash: h, Size: size, Entries: len(b.Entries)}
	return ref, probeServices(in, h, services)
}

// probeServices opens the service table as a node does and asks it for the wire ids of up to 100 of its names, and for 100 names
// no service has.
func probeServices(in Input, h []byte, services []Service) error {
	data, err := in.Store.Open(h)
	if err != nil {
		return err
	}
	t, err := gtable.Open(data)
	if err != nil {
		return probeFailed("the service table does not open: %v", err)
	}
	asked := 0
	for _, s := range services {
		for _, d := range s.Domains {
			if asked >= probeNames {
				break
			}
			asked++
			found := false
			t.Services(nameKey(d.Pattern, d.Kind == check.KindFull, in.Key), func(w uint32) bool {
				found = found || w == s.WireID
				return true
			})
			if !found {
				return probeFailed("the service table lacks %s of %s", d.Pattern, s.Slug)
			}
		}
	}
	if t.Count() == 0 {
		return nil
	}
	return probeAbsent(in.Key, func(k uint64) bool {
		held := false
		t.Services(k, func(uint32) bool { held = true; return false })
		return held
	})
}

func writeNoRedirect(in Input, rows []check.Row) (TableRef, error) {
	keys := make([]uint64, 0, len(rows))
	maxLabels := 0
	var probes []probe
	for _, r := range rows {
		keys = append(keys, nameKey(r.Pattern, r.Scope == check.ScopeHost, in.Key))
		if l := check.LabelCount(r.Pattern); l > maxLabels {
			maxLabels = l
		}
		if len(probes) < probeNames {
			probes = append(probes, probe{r.Pattern, r.Scope == check.ScopeHost})
		}
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	h, size, err := writeKeyTable(in.Store, gtable.KindNoRedirect, in.Version, in.Key, maxLabels, keys)
	if err != nil {
		return TableRef{}, fmt.Errorf("never-proxied table: %w", err)
	}
	ref := TableRef{Hash: h, Size: size, Entries: len(keys)}
	if err := probeTable(in.Store, h, in.Key, probes); err != nil {
		return ref, fmt.Errorf("never-proxied table: %w", err)
	}
	return ref, nil
}

// broadest picks the mode of a filter whose table gives its category: Strict, Last Month, else the one mode (6.4 item 3).
func broadest(modes []ModeTable) (ModeTable, bool) {
	if len(modes) == 0 {
		return ModeTable{}, false
	}
	for _, want := range []string{"strict", "last_month"} {
		for _, m := range modes {
			if m.Key.Mode() == want {
				return m, true
			}
		}
	}
	return modes[0], true
}

// catalogProbe is a service name the category table must answer with its category (6.4 item 4).
type catalogProbe struct {
	name   string
	exact  bool
	svcCat uint8
}

func writeCategories(in Input, fo *FiltersOutput, services []Service) (TableRef, error) {
	byFilter := map[string][]ModeTable{}
	for _, m := range fo.Tables {
		byFilter[m.Key.Filter()] = append(byFilter[m.Key.Filter()], m)
	}
	var inputs []gtable.CategoryInput
	// filterProbes are the first keys of each filter table taken as input: each must carry some filter bit in the merged table.
	var filterProbes [][]uint64
	for _, id := range sortedKeys(byFilter) {
		meta, ok := in.Filters[id]
		if !ok || !meta.Native || meta.WireID == 0 || meta.WireID > 20 {
			continue
		}
		m, ok := broadest(byFilter[id])
		if !ok {
			continue
		}
		data, err := in.Store.Open(m.Hash)
		if err != nil {
			return TableRef{}, err
		}
		t, err := gtable.Open(data)
		if err != nil {
			return TableRef{}, fmt.Errorf("%s: %w", m.Key, err)
		}
		// The bit of filter n is 1<<(n-1): the lowest filter id wins a name that several filters hold (SC 9.5 level 4).
		inputs = append(inputs, gtable.CategoryInput{Filter: t, Mask: 1 << (meta.WireID - 1)})
		var ks []uint64
		for i := 0; i < min(t.Count(), probeNames); i++ {
			if k, ok := t.KeyAt(i); ok {
				ks = append(ks, k)
			}
		}
		filterProbes = append(filterProbes, ks)
	}
	perCat := map[uint8][]uint64{}
	deep := map[uint8]int{}
	var svcProbes []catalogProbe
	for _, s := range services {
		wc, ok := check.CategoryWire(s.Category)
		if !ok {
			return TableRef{}, fmt.Errorf("service %s has the category %q", s.Slug, s.Category)
		}
		for _, d := range s.Domains {
			c := uint8(wc)
			perCat[c] = append(perCat[c], nameKey(d.Pattern, d.Kind == check.KindFull, in.Key))
			deep[c] = max(deep[c], check.LabelCount(d.Pattern))
			if len(svcProbes) < probeNames {
				svcProbes = append(svcProbes, catalogProbe{name: d.Pattern, exact: d.Kind == check.KindFull, svcCat: c})
			}
		}
	}
	for c := uint8(101); c <= 112; c++ {
		k := perCat[c]
		if len(k) == 0 {
			continue
		}
		slices.Sort(k)
		inputs = append(inputs, gtable.CategoryInput{Keys: slices.Compact(k), MaxLabels: deep[c], SvcCat: c})
	}
	var key [16]byte
	if err := keyArray(&key, in.Key); err != nil {
		return TableRef{}, err
	}
	w, err := in.Store.Create()
	if err != nil {
		return TableRef{}, err
	}
	defer w.Abort()
	if err := gtable.WriteCategories(w, in.Version, key, inputs); err != nil {
		return TableRef{}, fmt.Errorf("category table: %w", err)
	}
	h, size, err := w.Commit()
	if err != nil {
		return TableRef{}, err
	}
	// The filter tables were the input of the merge and nothing reads them again. They go, and their memory with them, before the category table is
	// read back: at the size of D31 that is a quarter of a GiB in one piece beside 150 MiB of filter tables, and tables that are dead but not yet
	// collected would count against the worker's container while it is read (T-158).
	clear(inputs)
	debug.FreeOSMemory()
	data, err := in.Store.Open(h)
	if err != nil {
		return TableRef{}, err
	}
	t, err := gtable.Open(data)
	if err != nil {
		return TableRef{Hash: h, Size: size}, probeFailed("the category table does not open: %v", err)
	}
	ref := TableRef{Hash: h, Size: size, Entries: t.Count()}
	// 6.4 item 4: the merged file answers with the category of a service domain, a filter bit for a name of a filter, and nothing
	// for a name no list holds.
	for _, p := range svcProbes {
		if _, svc, ok := t.Category(nameKey(p.name, p.exact, in.Key)); !ok || svc != p.svcCat {
			return ref, probeFailed("the category table does not give %s the category %d", p.name, p.svcCat)
		}
	}
	for _, ks := range filterProbes {
		for _, k := range ks {
			if mask, _, ok := t.Category(k); !ok || mask == 0 {
				return ref, probeFailed("the category table lacks a name of a native filter")
			}
		}
	}
	if t.Count() > 0 {
		if err := probeAbsent(in.Key, func(k uint64) bool { _, _, ok := t.Category(k); return ok }); err != nil {
			return ref, err
		}
	}
	return ref, nil
}

// CatalogRef is the reference of the version for the hub (4): its tables by hash and its rewrites, with the key. The locations and
// the system names version are the hub's.
func (o *Output) CatalogRef(modeWire map[source.ModeKey]uint32) (*policyv1.CatalogRef, error) {
	ref := &policyv1.CatalogRef{CatalogVersion: o.Version, Key: o.Key}
	for _, m := range o.Filters {
		id, ok := modeWire[m.Key]
		if !ok {
			return nil, fmt.Errorf("mode %s has no wire id", m.Key)
		}
		ref.Tables = append(ref.Tables, &policyv1.TableRef{WireId: id, Kind: policyv1.TableKind_TABLE_KIND_FILTER, Hash: m.Hash, Size: uint64(m.Size)})
	}
	for _, t := range []struct {
		kind policyv1.TableKind
		ref  TableRef
	}{
		{policyv1.TableKind_TABLE_KIND_SERVICE, o.Service}, {policyv1.TableKind_TABLE_KIND_CATEGORY, o.Category},
		{policyv1.TableKind_TABLE_KIND_NO_REDIRECT, o.NoRedir},
	} {
		ref.Tables = append(ref.Tables, &policyv1.TableRef{Kind: t.kind, Hash: t.ref.Hash, Size: uint64(t.ref.Size)})
	}
	for _, r := range o.Rewrites {
		n, err := names.ParseUser(r.Name)
		if err != nil {
			return nil, fmt.Errorf("rewrite %q: %w", r.Name, err)
		}
		t, err := names.ParseUser(r.Target)
		if err != nil {
			return nil, fmt.Errorf("rewrite target %q: %w", r.Target, err)
		}
		kind := policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH
		if r.Kind == base.RewriteYouTube {
			kind = policyv1.RewriteKind_REWRITE_KIND_YOUTUBE
		}
		ref.Rewrites = append(ref.Rewrites, &policyv1.RewriteRow{Name: n.Wire(), Target: t.Wire(), Kind: kind})
	}
	return ref, nil
}

// catalogRefCheck runs the validator the hub and the node run, so a version they would refuse is refused here, first (4 item 2).
func (o *Output) catalogRefCheck(in Input) error {
	ref, err := o.CatalogRef(in.ModeWire)
	if err != nil {
		return err
	}
	if err := wire.ValidateCatalog(ref); err != nil {
		return fmt.Errorf("the catalog reference is invalid: %w", err)
	}
	return nil
}

// gateLines computes the lines the panel computes in each build (8.7): every R line, and S7, S8 and S10, with the counts per
// category in the report.
func gateLines(in Input, out *Output, lists *Lists, fo *FiltersOutput) []check.Result {
	var services []check.Service
	for _, s := range out.Services {
		services = append(services, s.Service)
	}
	nr := check.NewNoRedirect(out.Rows)
	status := map[string]check.ModeStatus{}
	for id, ok := range fo.Found {
		status[id] = check.ModeStatus{Accepted: ok, Enabled: ok}
	}
	cur := make([]string, len(out.Rows))
	for i, r := range out.Rows {
		cur[i] = r.Key()
	}
	prev := make([]string, len(in.PreviousRows))
	for i, r := range in.PreviousRows {
		prev[i] = r.Key()
	}
	lines := []check.Result{
		check.S1(services, in.History),
		check.S3(check.S3Input{Services: services, Denylist: lists.Denylist}),
		check.S4(check.S4Input{Services: services, NoRedirect: nr}),
		check.S5(check.S5Input{Services: services, NoRedirect: nr, Protected: lists.Protected}),
		check.S7(services),
		check.S8(in.Reg, status),
		check.S11(check.S11Input{NeverProxied: len(out.Rows), Protected: lists.Protected.Len(), Denylist: lists.Denylist.Len(),
			Previous: prev, Current: cur, Lab: in.Lab, Waived: in.Waived}),
	}
	if in.Logos != nil {
		lines = append(lines, check.S10(services, in.Logos))
	}
	return lines
}
