package build

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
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
//
// An alert is keyed by its filter and carries a count, never a name (6.6: its params are closed values). A hostile list that
// repeats a sentinel host a million times is one alert with a count, so the report stays the size of the registry and not of the
// input; the names that were dropped are in the drops of the mode, at most 20 each.
type Alert struct {
	Kind   string `json:"kind"`
	Filter string `json:"filter"`
	Count  int    `json:"count"`
}

// ModeTable is the table of one filter mode.
type ModeTable struct {
	Key source.ModeKey
	// Hash is the 32-byte SHA-256 of the file. It is a slice because the by-value lint keeps arrays out of signatures.
	Hash    []byte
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
	// Registered is a sample of the names of the watch list that appear among the names of a Last Month list: registered again (7 item 6).
	// It is for reading; what acts on a hit reads FiltersOutput.Registered, which is whole.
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
	// Key is 16 bytes; a slice so that no frame holds them as an array (the by-value lint).
	Key []byte
	Now time.Time

	Protected *check.Set
	Common    *check.Set
	Sentinels []base.Sentinel
	// Watch holds the patterns of services and of the Iranian list, each with its registrable name (watchPattern), that a New Domains name must
	// not equal without a report.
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
	// Registered is every name of the watch list found among the Last Month names, sorted and unique. It is not capped like the report's sample:
	// a hit that is not listed here is never flagged, and it is bounded by the watch list, which we make, not by the list of a remote source.
	Registered []string
}

type probe struct {
	name  string
	exact bool
}

// BuildFilters writes the table of every filter mode (6.4 item 1). Keys are hashed as lines are read, sorted in place and written
// with WriteKeys, so what the build holds for a mode is eight bytes an entry.
func BuildFilters(ctx context.Context, in FilterInput) (*FiltersOutput, error) {
	out := &FiltersOutput{Report: map[source.ModeKey]*ModeReport{}, Found: map[string]bool{}}
	if len(in.Key) != 16 {
		return nil, errors.New("the key of a version is 16 bytes")
	}
	// The hash functions of shared/ take the key as an array; a local one is no argument of a frame of ours.
	var key [16]byte
	copy(key[:], in.Key)
	sentinelAlerts := map[string]int{}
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
		hits := map[string]struct{}{}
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
				// The watch comes before the drops: they say what goes into the filter table, and a name that does not (.ir above all, where most of
				// the Iranian list lives) was still registered again.
				if mode == check.ModeLastMonth && in.Watch.Has(name) {
					hits[name] = struct{}{}
				}
				if why := dropOf(filter, name, e.Exact, src, in, sentinelHosts, sentinelAlerts); why != "" {
					rep.Drops.add(why, name, check.MaxSamples)
					if why == "ir" {
						rep.IR++
					}
					return nil
				}
				h := e.Key(&key)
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
		if len(hits) > 0 {
			found := slices.Sorted(maps.Keys(hits))
			out.Registered = append(out.Registered, found...)
			rep.Registered = slices.Clone(found[:min(len(found), check.MaxSamples)])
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
			var pf *probeFailure
			if !errors.As(err, &pf) {
				return nil, fmt.Errorf("%s: %w", m.Key, err)
			}
			out.Refused = append(out.Refused, fmt.Sprintf("%s: %v", m.Key, pf))
		}
	}
	// One mode has a watch today; the sort keeps the promise of the field should a second one come.
	slices.Sort(out.Registered)
	out.Registered = slices.Compact(out.Registered)
	for _, f := range sortedKeys(sentinelAlerts) {
		out.Alerts = append(out.Alerts, Alert{Kind: "catalog_sentinel", Filter: f, Count: sentinelAlerts[f]})
	}
	return out, nil
}

// dropOf is the rules of 6.4 item 1 for one entry of a source. The order is the order of the report's names: the first rule that
// applies is the one counted.
//
// A sentinel hit is counted in alerts by filter.
func dropOf(filter, name string, exact bool, src source.Source, in FilterInput, sentinels *check.Set, alerts map[string]int) string {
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
				alerts[filter]++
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
		// The accepted revision of the cut says whether the source is on (5.5: a source that is off gives nothing, its modes are
		// built from their other sources). Only then is the file of the base read: the base is what the services bundle carried.
		files, found, err := in.Revs.Files(ctx, src.ID)
		closeReaders(files)
		if err != nil || !found {
			return nil, false, err
		}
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
func writeKeyTable(st TableStore, kind gtable.Kind, version uint64, key []byte, maxLabels int, keys []uint64) ([]byte, int64, error) {
	var k [16]byte
	if copy(k[:], key) != 16 {
		return nil, 0, errors.New("the key of a version is 16 bytes")
	}
	w, err := st.Create()
	if err != nil {
		return nil, 0, err
	}
	defer w.Abort()
	if err := gtable.WriteKeys(w, kind, version, k, maxLabels, keys); err != nil {
		return nil, 0, err
	}
	return w.Commit()
}

// probeTable opens a written table the way a node does and asks it for names it must hold and names it must not (6.4 item 4). A
// table that answers wrongly is a build that wrote something the node would read differently from what the build meant.
func probeTable(st TableStore, hash []byte, key []byte, held []probe) error {
	data, err := st.Open(hash)
	if err != nil {
		return err
	}
	t, err := gtable.Open(data)
	if err != nil {
		return probeFailed("the table does not open: %v", err)
	}
	for _, p := range held {
		if !t.Contains(nameKey(p.name, p.exact, key)) {
			return probeFailed("the table lacks %s", p.name)
		}
	}
	if t.Count() == 0 {
		return nil
	}
	return probeAbsent(key, func(k uint64) bool { return t.Contains(k) })
}

// probeFailure is a table that opened and answered wrongly. It is a refusal of the release (6.4: a build whose file a node would
// read differently), not an error of the build, so the importer still gets the report to store with the failed version.
type probeFailure struct{ msg string }

func (e *probeFailure) Error() string { return e.msg }

func probeFailed(format string, a ...any) error { return &probeFailure{msg: fmt.Sprintf(format, a...)} }

// probeAbsent asks a table for probeNames random names that no list holds, in both forms, and fails when it knows one.
func probeAbsent(key []byte, has func(uint64) bool) error {
	for i := 0; i < probeNames; i++ {
		var b [12]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		n := "probe-" + hex.EncodeToString(b[:]) + ".invalid"
		if has(nameKey(n, false, key)) || has(nameKey(n, true, key)) {
			return probeFailed("the table holds a name no list has")
		}
	}
	return nil
}

func nameKey(name string, exact bool, key []byte) uint64 {
	n, err := names.ParseUser(name)
	if err != nil {
		return 0
	}
	var k [16]byte
	copy(k[:], key)
	h := names.Hash64(k, n.Wire())
	if exact {
		return names.ExactKey(h)
	}
	return names.SuffixKey(h)
}
