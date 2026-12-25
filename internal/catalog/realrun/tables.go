package realrun

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/gate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

const (
	// previewBound is preview.MaxCatalogBytes: the most table bytes one preview maps (T-154). It is repeated here so that the
	// release tool does not link the worker; a test holds the two equal.
	previewBound = 512 << 20
	// rebuildLimit is the 15 minutes of T-158.
	rebuildLimit = 15 * time.Minute
	// newDomains is the filter of 7.
	newDomains = "new-domains"
)

// importSourceIDs are the two sources of the imported never-proxied rows (9.1 item 2).
func importSourceIDs() []string { return []string{"bootmortis", "geosite/category-ir"} }

// tables builds the tables of what was fetched and prints the counts of 17.7. judged is what reading every source once took,
// which a daily update also pays.
func (r *run) tables(ctx context.Context, judged time.Duration) error {
	disk, err := importer.OpenDisk(filepath.Join(r.work, "catalog"))
	if err != nil {
		return err
	}
	defer func() { _ = disk.Close() }()
	// A fixed key and version, so that two runs over the same content give the same table hashes. It is not all zero: the validator
	// the build runs over its own reference refuses that key, which would refuse every build with a base.
	key := bytes.Repeat([]byte{0x2a}, 16)
	start := appclock.Now()
	var tables []build.ModeTable
	var modes map[source.ModeKey]*build.ModeReport
	var built *build.Output
	lists := int64(0)
	if r.Base == nil {
		fo, err := build.BuildFilters(ctx, build.FilterInput{Reg: r.Registry, Revs: r.revs, Base: &base.Base{}, Store: disk, Version: 1, Key: key, Now: r.now,
			Protected: check.NewSet(), Common: check.NewSet(), Watch: check.NewSet()})
		if err != nil {
			return fmt.Errorf("realrun: build the filter tables: %w", err)
		}
		tables, modes = fo.Tables, fo.Report
		r.line("tables", "base", "no", "modes", len(tables), "refused", len(fo.Refused))
		r.refusals(fo.Refused)
	} else {
		r.addOwnFiles()
		// A panel's database gives each mode its wire id. Here any distinct numbers serve: the build only needs one per mode for the
		// same validator.
		wires := map[source.ModeKey]uint32{}
		for i, m := range r.Registry.Modes() {
			wires[m.Key] = uint32(i + 1)
		}
		built, err = build.Run(ctx, build.Input{Version: 1, Key: key, Now: r.now, Reg: r.Registry, Base: r.Base, Revs: r.revs, Store: disk, ModeWire: wires})
		var refused *build.RefusedError
		var reasons []string
		switch {
		case errors.As(err, &refused):
			// The version is built all the same, so every number below is still of it.
			reasons = refused.Reasons
		case err != nil:
			return fmt.Errorf("realrun: build the version: %w", err)
		}
		tables, modes = built.Filters, map[source.ModeKey]*build.ModeReport{}
		for k, m := range built.Report.Modes {
			modes[source.ModeKey(k)] = m
		}
		lists = built.Service.Size + built.NoRedir.Size
		r.line("tables", "base", "yes", "modes", len(tables), "refused", len(reasons), "service_bytes", built.Service.Size, "service_entries", built.Service.Entries,
			"noredirect_bytes", built.NoRedir.Size, "noredirect_entries", built.NoRedir.Entries, "category_bytes", built.Category.Size)
		r.refusals(reasons)
	}
	took := appclock.Now().Sub(start)
	for _, t := range tables {
		kv := []any{"key", t.Key, "entries", t.Entries, "bytes", t.Size, "sha256", hex.EncodeToString(t.Hash)}
		if m := modes[t.Key]; m != nil {
			kv = append(kv, "before", m.Before, "expired", yes(m.Expired))
			for _, rule := range sortedKeys(m.Drops) {
				kv = append(kv, "drop_"+rule, m.Drops[rule].Count)
			}
		}
		r.line("mode", kv...)
	}
	r.preview(tables, lists, built != nil)
	r.line("rebuild", "judge_seconds", int(judged.Seconds()), "build_seconds", int(took.Seconds()), "limit_seconds", int(rebuildLimit.Seconds()),
		"within", yes(judged+took < rebuildLimit))
	if err := r.imports(ctx); err != nil {
		return err
	}
	if built == nil {
		r.modesWithSource()
		return nil
	}
	r.gate(built)
	return nil
}

// refusals reports why a panel would not release a version built of these sources, one line a reason: the gate line or the mode it
// is about. The reason's own text can hold a name of a list, so it is not printed.
func (r *run) refusals(reasons []string) {
	modes := map[string]bool{}
	for _, m := range r.Registry.Modes() {
		modes[string(m.Key)] = true
	}
	for _, reason := range reasons {
		r.sum.Problems++
		first, rest, _ := strings.Cut(reason, " ")
		key := strings.TrimSuffix(first, ":")
		switch {
		case first == "line":
			id, _, _ := strings.Cut(rest, " ")
			r.line("refused", "line", id)
		case modes[key]:
			r.line("refused", "mode", key)
		default:
			r.line("refused", "other", "yes")
		}
	}
}

// preview says whether the preview of 12 item 2 can hold the real tables (T-154). A preview opens the current and the target mode
// of one filter, the current mode of every filter any profile of the tenant has on, and the service and never-proxied tables,
// each file once. The cases are the two largest modes of one filter; one profile with every filter on in its broadest mode plus
// the largest second mode compared beside it; and the most a preview can open at all, every mode of every filter across the
// profiles of a tenant (all_modes). lists are the service and never-proxied tables; without the base there are none and the line says so. A table with
// no entry has no accepted list behind it in this run, so its size is not yet a real one: empty_tables says how many are so.
// Each filter then has a line of its own, and New Domains, by far the largest, one that says what it leaves to the others.
func (r *run) preview(tables []build.ModeTable, lists int64, counted bool) {
	sizes := map[string][]int64{}
	empty := map[string]int{}
	emptyTables := 0
	// Two modes made of the same list are one file, which a preview maps once.
	files := map[string]bool{}
	all := lists
	for _, t := range tables {
		if !files[string(t.Hash)] {
			files[string(t.Hash)] = true
			all += t.Size
		}
		sizes[t.Key.Filter()] = append(sizes[t.Key.Filter()], t.Size)
		if t.Entries == 0 {
			empty[t.Key.Filter()]++
			emptyTables++
		}
	}
	largest := "none"
	var two, broadest, second int64
	for _, f := range sortedKeys(sizes) {
		s := sizes[f]
		slices.Sort(s)
		slices.Reverse(s)
		pair := s[0]
		if len(s) > 1 {
			pair += s[1]
			second = max(second, s[1])
		}
		broadest += s[0]
		if largest == "none" || pair > two {
			largest, two = f, pair
		}
	}
	one, every := two+lists, broadest+second+lists
	with := "not_counted"
	if counted {
		with = "counted"
	}
	r.line("preview", "bound_bytes", previewBound, "lists", with, "largest_filter", largest, "largest_filter_bytes", one,
		"largest_filter_fits", yes(one <= previewBound), "filters", len(sizes), "every_filter_bytes", every, "every_filter_fits", yes(every <= previewBound),
		"all_modes_bytes", all, "all_modes_fit", yes(all <= previewBound), "tables", len(tables), "empty_tables", emptyTables)
	for _, f := range sortedKeys(sizes) {
		s := sizes[f]
		var next int64
		if len(s) > 1 {
			next = s[1]
		}
		two := s[0] + next + lists
		r.line("preview-filter", "filter", f, "broadest_bytes", s[0], "second_bytes", next, "two_modes_bytes", two,
			"two_modes_fit", yes(two <= previewBound), "empty_tables", empty[f])
	}
	if s := sizes[newDomains]; len(s) > 0 {
		room, others := previewBound-s[0]-lists, broadest-s[0]
		r.line("preview-new-domains", "broadest_bytes", s[0], "room_for_others_bytes", room, "other_filters_bytes", others,
			"with_other_filters_fits", yes(others <= room), "empty_tables", empty[newDomains])
	}
}

// imports counts the never-proxied rows the two import sources give (T-527): by scope, by the rule that left a name out, and
// how many both name. Without the base there is no denylist and no deny list, and the line says so.
func (r *run) imports(ctx context.Context) error {
	var ictx check.ImportContext
	if r.Base != nil {
		l := build.ApplyOverrides(r.Base, build.Overrides{})
		ictx.Denylist, ictx.Deny = l.Denylist, l.Deny
	}
	rows := map[string]check.Scope{}
	inBoth := 0
	for _, id := range importSourceIDs() {
		s, ok := r.Registry.Get(id)
		if !ok {
			continue
		}
		paths := r.revs.paths[id]
		if len(paths) == 0 {
			r.line("import", "id", id, "result", "no_revision")
			continue
		}
		counts := map[check.ImportOutcome]int{}
		scopes := map[check.Scope]int{}
		mine := map[string]bool{}
		names := 0
		err := r.entriesOf(ctx, s, paths[0], func(e *parse.Entry) error {
			names++
			row, outcome := check.ClassifyImport(e.Name.String(), ictx)
			counts[outcome]++
			if outcome != check.ImportRow || mine[row.Pattern] {
				return nil
			}
			mine[row.Pattern] = true
			scopes[row.Scope]++
			have, seen := rows[row.Pattern]
			if seen {
				inBoth++
			}
			if !seen || have != check.ScopeDomain {
				rows[row.Pattern] = row.Scope
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("realrun: the names of %s: %w", id, err)
		}
		kv := []any{"id", id, "names", names, "rows", len(mine), "domain", scopes[check.ScopeDomain], "host", scopes[check.ScopeHost]}
		for _, o := range sortedKeys(counts) {
			if o != check.ImportRow {
				kv = append(kv, "drop_"+string(o), counts[o])
			}
		}
		r.line("import", kv...)
	}
	domain := 0
	for _, s := range rows {
		if s == check.ScopeDomain {
			domain++
		}
	}
	r.line("import-total", "rows", len(rows), "domain", domain, "host", len(rows)-domain, "in_both", inBoth, "base_lists", yes(r.Base != nil),
		"limit", source.MaxNoRedirect)
	r.importRange()
	return nil
}

// importRange shows the `range` hold of 6.3 that judging each source alone cannot apply: a panel holds a revision of one import
// source when its entries, the other's and the rows already in the list pass the list's limit (9.1 item 2). room is what is left
// for the rows of the base, the admin and the Iranian services.
func (r *run) importRange() {
	var kv []any
	sum := int64(0)
	for _, id := range importSourceIDs() {
		if n, ok := r.entryCount[id]; ok {
			kv = append(kv, id, n)
			sum += n
		}
	}
	r.line("import-range", append(kv, "limit", source.MaxNoRedirect, "room", source.MaxNoRedirect-sum)...)
}

// entriesOf reads the entries of one text source or cut from its stored file.
func (r *run) entriesOf(ctx context.Context, s source.Source, path string, emit parse.EmitFunc) error {
	files, closeAll, err := openAll([]string{path})
	if err != nil {
		return err
	}
	defer closeAll()
	zr, err := parse.Gunzip(files[0])
	if err != nil {
		return err
	}
	if s.Cut == nil {
		_, err = parse.Parse(ctx, zr, parse.SpecFor(s), emit)
		return err
	}
	parent, ok := r.Registry.Get(s.Cut.From)
	if !ok {
		return errors.New("the cut has no parent")
	}
	_, err = parse.Cut(ctx, zr, parse.SpecFor(parent), parse.SpecFor(s), s.Cut.List, emit)
	return err
}

// modesWithSource is S8 for a run with no base: every mode needs a source a panel would accept. A mode that only the base's own
// lists feed cannot be judged here and is counted apart.
func (r *run) modesWithSource() {
	ok, needsBase := 0, 0
	var missing []source.ModeKey
	for _, m := range r.Registry.Modes() {
		switch {
		case slices.ContainsFunc(m.Sources, func(id string) bool { return r.accepted[id] }):
			ok++
		case !slices.ContainsFunc(m.Sources, func(id string) bool {
			s, _ := r.Registry.Get(id)
			return s.Cut == nil || s.Cut.File == ""
		}):
			needsBase++
		default:
			missing = append(missing, m.Key)
		}
	}
	r.line("s8", "modes", ok+needsBase+len(missing), "with_source", ok, "needs_base", needsBase, "missing", len(missing))
	for _, k := range missing {
		r.line("s8-missing", "mode", k)
	}
}

// addOwnFiles gives each own list the base holds its revision, which the build asks for before it reads the file (5.5).
func (r *run) addOwnFiles() {
	for _, s := range r.Registry.Sources() {
		if s.Cut != nil && s.Cut.File != "" {
			if _, ok := r.Base.Files[s.Cut.File]; ok {
				r.revs.add(s.ID, nil, time.Time{})
				r.accepted[s.ID] = true
			}
		}
	}
}

// gate runs the lines of 8.7 over the base and the version built from it. Only the ids, the verdicts and the numbers are printed:
// the report's samples and missing names are content, and stay out of the log.
func (r *run) gate(built *build.Output) {
	status := map[string]check.ModeStatus{}
	for id := range r.accepted {
		status[id] = check.ModeStatus{Accepted: true, Enabled: true}
	}
	rep := gate.Run(gate.Input{Base: r.Base, Built: built, Sample: r.Sample, Foreign: r.Foreign, Before: -1, Registry: r.Registry, Status: status, Now: r.now})
	for _, l := range rep.Lines {
		if l.ID == "S6" {
			// No names file is read here (scripts/service-gate reads it), so S6 had nothing to judge.
			r.line("gate", "line", l.ID, "result", "skipped")
			continue
		}
		result := "ok"
		if l.Failed() {
			result = "fail"
		}
		r.line("gate", "line", l.ID, "result", result, "required", yes(l.Required), "violations", l.Total)
	}
	for _, id := range rep.Skipped {
		r.line("gate", "line", id, "result", "skipped")
	}
	r.line("gate-counts", "services", rep.Counts.Services, "never_proxied", rep.Counts.NeverProxied, "protected", rep.Counts.Protected, "denylist", rep.Counts.Denylist)
	if rep.Share >= 0 {
		r.line("held-out", "names", len(r.Sample), "covered_share", fmt.Sprintf("%.4f", rep.Share))
	}
	for _, c := range sortedKeys(built.Report.Categories) {
		r.line("category", "name", c, "services", built.Report.Categories[c])
	}
}

// revisions is build.Revisions over the files of the run.
type revisions struct {
	paths    map[string][]string
	modified map[string]time.Time
}

func newRevisions() *revisions {
	return &revisions{paths: map[string][]string{}, modified: map[string]time.Time{}}
}

func (v *revisions) add(id string, paths []string, modified time.Time) {
	v.paths[id], v.modified[id] = paths, modified
}

// Files implements build.Revisions.
func (v *revisions) Files(_ context.Context, id string) ([]io.ReadCloser, bool, error) {
	paths, ok := v.paths[id]
	if !ok {
		return nil, false, nil
	}
	files, _, err := openAll(paths)
	if err != nil {
		return nil, false, err
	}
	return files, true, nil
}

// LastModified implements build.Revisions.
func (v *revisions) LastModified(id string) time.Time { return v.modified[id] }

func sortedKeys[K ~string, V any](m map[K]V) []K { return slices.Sorted(maps.Keys(m)) }
