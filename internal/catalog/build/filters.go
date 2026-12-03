package build

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// probeNames is how many names of a table, and how many names it must not hold, the check of 6.4 item 4 asks it.
const probeNames = 100

// Alert is an event of 6.6 that the build raises; the importer turns it into an `alerts` row.
type Alert struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// ModeTable is the table of one filter mode.
type ModeTable struct {
	Key     source.ModeKey
	Hash    [32]byte
	Size    int64
	Entries int
}

// ModeReport is what a mode reports (6.4): entries before and after the drops, entries per source and drops by rule, the `.ir`
// count of New Domains.
type ModeReport struct {
	Before    int              `json:"before"`
	After     int              `json:"after"`
	PerSource map[string]int64 `json:"per_source"`
	Drops     DropMap          `json:"drops"`
	// IR is the number of `.ir` and `.ایران` names New Domains dropped (T-538).
	IR int `json:"ir,omitempty"`
	// Expired says New Domains was emptied by its retention (7 item 4).
	Expired bool `json:"expired,omitempty"`
	// Registered are names of the watch list that appear among the names of a Last Month list: registered again (7 item 6).
	Registered []string `json:"registered,omitempty"`
}

// FilterInput is what the filter tables are built from.
type FilterInput struct {
	Reg   *source.Registry
	Revs  Revisions
	Base  *base.Base
	Store TableStore
	// Version and Key are those of the whole catalogue version: every table carries them (SC 2.3).
	Version uint64
	Key     [16]byte
	Now     time.Time

	Protected *check.Set
	Common    *check.Set
	Sentinels []base.Sentinel
	// Watch holds the patterns of services and of the Iranian list that a New Domains name must not equal without a report.
	Watch *check.Set
}

// FiltersOutput is what BuildFilters returns.
type FiltersOutput struct {
	Tables []ModeTable
	Report map[source.ModeKey]*ModeReport
	Alerts []Alert
	// Refused lists the reasons that a release must stop for: a mode that is empty although a source has a revision.
	Refused []string
	// Found says which sources had an accepted revision, for S8.
	Found map[string]bool
}

type probe struct {
	name  string
	exact bool
}

// BuildFilters writes the table of every filter mode (6.4 item 1). Keys are hashed as lines are read, sorted in place and written
// with WriteKeys, so what the build holds for a mode is eight bytes an entry.
func BuildFilters(ctx context.Context, in FilterInput) (*FiltersOutput, error) {
	out := &FiltersOutput{Report: map[source.ModeKey]*ModeReport{}, Found: map[string]bool{}}
	sentinelHosts := check.NewSet()
	for _, sn := range in.Sentinels {
		if check.IsCanonical(sn.Host) {
			sentinelHosts.Add(sn.Host)
		}
	}
	for _, m := range in.Reg.Modes() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rep := &ModeReport{PerSource: map[string]int64{}, Drops: DropMap{}}
		out.Report[m.Key] = rep
		filter, mode := m.Key.Filter(), m.Key.Mode()
		var keys []uint64
		var samples []probe
		maxLabels := 0
		anySource := false

		for _, id := range m.Sources {
			src, _ := in.Reg.Get(id)
			files, found, err := openSource(ctx, in, src)
			if err != nil {
				return nil, fmt.Errorf("source %s: %w", id, err)
			}
			if !found {
				continue
			}
			out.Found[id] = true
			anySource = true
			if filter == "new-domains" {
				if lm := in.Revs.LastModified(id); !lm.IsZero() && check.NRDExpired(mode, lm, in.Now) {
					rep.Expired = true
					closeAll(files.closers)
					continue
				}
			}
			emit := func(e *parse.Entry) error {
				rep.Before++
				rep.PerSource[id]++
				name := e.Name.String()
				if why := dropOf(filter, name, e.Exact, src, in, sentinelHosts, out, m.Key); why != "" {
					rep.Drops.add(why, name, check.MaxSamples)
					if why == "ir" {
						rep.IR++
					}
					return nil
				}
				if mode == check.ModeLastMonth && in.Watch.Has(name) && len(rep.Registered) < check.MaxSamples {
					rep.Registered = append(rep.Registered, name)
				}
				h := e.Key(&in.Key)
				keys = append(keys, h)
				if l := e.Name.Labels(); l > maxLabels {
					maxLabels = l
				}
				if len(samples) < probeNames {
					samples = append(samples, probe{name, e.Exact})
				}
				return nil
			}
			err = files.read(ctx, m.Key, emit)
			closeAll(files.closers)
			if err != nil {
				return nil, fmt.Errorf("source %s: %w", id, err)
			}
		}
		slices.Sort(keys)
		keys = slices.Compact(keys)
		rep.After = len(keys)
		if len(keys) == 0 && anySource && !rep.Expired {
			out.Refused = append(out.Refused, fmt.Sprintf("%s is empty although a source has an accepted revision", m.Key))
		}
		hash, size, err := writeKeyTable(in.Store, gtable.KindFilter, in.Version, in.Key, maxLabels, keys)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m.Key, err)
		}
		out.Tables = append(out.Tables, ModeTable{Key: m.Key, Hash: hash, Size: size, Entries: len(keys)})
		if err := probeTable(in.Store, hash, in.Key, samples); err != nil {
			return nil, fmt.Errorf("%s: %w", m.Key, err)
		}
	}
	return out, nil
}

// dropOf is the rules of 6.4 item 1 for one entry of a source. The order is the order of the report's names: the first rule that
// applies is the one counted.
func dropOf(filter, name string, exact bool, src source.Source, in FilterInput, sentinels *check.Set, out *FiltersOutput, mode source.ModeKey) string {
	if filter == "new-domains" && check.DropIR(name) {
		return "ir"
	}
	if !src.AnySuffixOK {
		if check.IsICANNSuffix(name) {
			return "suffix"
		}
		if !src.PrivateSuffixOK && check.IsPublicSuffix(name) {
			return "private_suffix"
		}
	}
	if in.Protected.Related(name) {
		return "protected"
	}
	if in.Common.Len() > 0 && matchesAny(in.Common, name, exact) {
		return "common"
	}
	if sentinels.Len() > 0 && (exact && sentinels.Has(name) || !exact && sentinels.HasBelow(name)) {
		for _, sn := range in.Sentinels {
			if matchesHost(name, exact, sn.Host) && !slices.Contains(sn.Filters, filter) {
				out.Alerts = append(out.Alerts, Alert{Kind: "catalog_sentinel", Detail: fmt.Sprintf("%s: %s would match %s", mode, name, sn.Host)})
				return "sentinel"
			}
		}
	}
	return ""
}

// matchesAny reports whether an entry would match a member of the set: a suffix entry at or above it, an exact entry equal to it.
func matchesAny(s *check.Set, name string, exact bool) bool {
	if exact {
		return s.Has(name)
	}
	return s.HasBelow(name)
}

type openedSource struct {
	closers []io.Closer
	read    func(ctx context.Context, mode source.ModeKey, emit parse.EmitFunc) error
}

func closeAll(c []io.Closer) {
	for _, x := range c {
		_ = x.Close()
	}
}

// openSource opens the files a source gives and says how to read them. An own cut reads a file of the base, a geosite cut cuts its
// list from the export, and any other source reads its gzip files in order.
func openSource(ctx context.Context, in FilterInput, src source.Source) (*openedSource, bool, error) {
	switch {
	case src.Cut != nil && src.Cut.File != "":
		b, ok := in.Base.Files[src.Cut.File]
		if !ok {
			return nil, false, nil
		}
		spec := parse.SpecFor(src)
		return &openedSource{read: func(ctx context.Context, _ source.ModeKey, emit parse.EmitFunc) error {
			_, err := parse.Parse(ctx, bytes.NewReader(b), spec, emit)
			return err
		}}, true, nil
	case src.Cut != nil:
		parent, ok := in.Reg.Get(src.Cut.From)
		if !ok {
			return nil, false, fmt.Errorf("cut of an unknown source %s", src.Cut.From)
		}
		files, found, err := in.Revs.Files(ctx, src.ID)
		if err != nil || !found {
			return nil, found, err
		}
		o := &openedSource{closers: toClosers(files)}
		o.read = func(ctx context.Context, _ source.ModeKey, emit parse.EmitFunc) error {
			if len(files) == 0 {
				return fmt.Errorf("no file")
			}
			r, err := parse.Gunzip(files[0])
			if err != nil {
				return err
			}
			_, err = parse.Cut(ctx, r, parse.SpecFor(parent), parse.SpecFor(src), src.Cut.List, emit)
			return err
		}
		return o, true, nil
	}
	files, found, err := in.Revs.Files(ctx, src.ID)
	if err != nil || !found {
		return nil, found, err
	}
	o := &openedSource{closers: toClosers(files)}
	o.read = func(ctx context.Context, mk source.ModeKey, emit parse.EmitFunc) error {
		specs := parse.SpecForFiles(src)
		for _, i := range ModeFiles(src, mk.Mode(), len(files)) {
			if i >= len(specs) {
				return fmt.Errorf("the revision has %d files, the registry %d", len(files), len(specs))
			}
			r, err := parse.Gunzip(files[i])
			if err != nil {
				return err
			}
			if _, err := parse.Parse(ctx, r, specs[i], emit); err != nil {
				return err
			}
		}
		return nil
	}
	return o, true, nil
}

func toClosers(f []io.ReadCloser) []io.Closer {
	out := make([]io.Closer, len(f))
	for i := range f {
		out[i] = f[i]
	}
	return out
}

// writeKeyTable writes a table of kind 1 or 4 from sorted keys through the store.
func writeKeyTable(st TableStore, kind gtable.Kind, version uint64, key [16]byte, maxLabels int, keys []uint64) ([32]byte, int64, error) {
	w, err := st.Create()
	if err != nil {
		return [32]byte{}, 0, err
	}
	defer w.Abort()
	if err := gtable.WriteKeys(w, kind, version, key, maxLabels, keys); err != nil {
		return [32]byte{}, 0, err
	}
	return w.Commit()
}

// probeTable opens a written table the way a node does and asks it for names it must hold and names it must not (6.4 item 4). A
// table that answers wrongly is a build that wrote something the node would read differently from what the build meant.
func probeTable(st TableStore, hash [32]byte, key [16]byte, held []probe) error {
	data, err := st.Open(hash)
	if err != nil {
		return err
	}
	t, err := gtable.Open(data)
	if err != nil {
		return fmt.Errorf("the table does not open: %w", err)
	}
	for _, p := range held {
		if !t.Contains(nameKey(p.name, p.exact, key)) {
			return fmt.Errorf("the table lacks %s", p.name)
		}
	}
	if t.Count() == 0 {
		return nil
	}
	for i := 0; i < probeNames; i++ {
		var b [12]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		n := "probe-" + hex.EncodeToString(b[:]) + ".invalid"
		if t.Contains(nameKey(n, false, key)) || t.Contains(nameKey(n, true, key)) {
			return fmt.Errorf("the table holds a name no list has")
		}
	}
	return nil
}

func nameKey(name string, exact bool, key [16]byte) uint64 {
	n, err := names.ParseUser(name)
	if err != nil {
		return 0
	}
	h := names.Hash64(key, n.Wire())
	if exact {
		return names.ExactKey(h)
	}
	return names.SuffixKey(h)
}
