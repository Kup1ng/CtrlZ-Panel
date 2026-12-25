package preview

import (
	"context"
	"encoding/json"
	"math"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/mmapfile"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Result is what a finished job stores (9.2 step 5) and the answer returns. It holds names a person's devices asked, which is why
// the table is unlogged and an hour old at most (3.3).
type Result struct {
	FromMode       string   `json:"from_mode"`
	ToMode         string   `json:"to_mode"`
	From           int64    `json:"from"`
	To             int64    `json:"to"`
	CatalogVersion uint64   `json:"catalog_version"`
	Truncated      bool     `json:"truncated"`       // the 50,000 groups or the 32 MiB were reached: the totals are of the names read
	Names          uint64   `json:"names"`           // names judged: a name and its type, once however many pairs asked
	Queries        uint64   `json:"queries"`         // the queries of all groups judged
	Changed        uint64   `json:"changed"`         // groups whose answer changed
	ChangedQueries uint64   `json:"changed_queries"` // the queries of the groups that changed
	Share          float64  `json:"share"`           // ChangedQueries over Queries
	DecidedByRule  uint64   `json:"decided_by_rule"` // names a rule, geo or a service decided in both runs for some pair
	ItemsTruncated bool     `json:"items_truncated"` // more changed names than the list holds
	CoveredShare   float64  `json:"covered_share"`
	Reasons        []string `json:"reasons"`
	Items          []Item   `json:"items"`
	Series         []Point  `json:"series"`
}

// Item is one changed name: a name and its type, with what each run decided (the busiest pair's answer when pairs differ) and the queries of the groups that changed.
type Item struct {
	Name        string  `json:"name"`
	QType       uint16  `json:"qtype"`
	Queries     uint64  `json:"queries"`
	Before      outcome `json:"before"`
	After       outcome `json:"after"`
	Approximate bool    `json:"approximate"`
}

// Point is one 30 minute step of the series of the kept names.
type Point struct {
	T       int64  `json:"t"`
	Queries uint64 `json:"queries"`
}

// nameKey is a name as a person reads it: the name and the record type, whatever pair of profiles asked it.
type nameKey struct {
	name  string
	qtype uint16
}

// nameState is what the job has seen of one name across its groups: whether a rule decided it, whether any pair changed it, and where
// its row is in the list (-1 when the list was full).
type nameState struct {
	decided, changed bool
	item             int
}

// pairStacks are the two stacks of one pair of profiles: as stored, and with the target mode in the slot of the previewed profile.
type pairStacks struct{ before, after *policy.Stack }

// work is steps 1 to 5 of 9.2 for a claimed job, and the judgement; the caller writes the end.
func (r *Runner) work(ctx context.Context, tenant uuid.UUID, job store.PreviewJob, cat store.CatalogVersionRow) end {
	res, err := r.judgeAll(ctx, tenant, job, cat)
	if err != nil {
		return mapErr(ctx, err)
	}
	b, err := marshal(res)
	if err != nil {
		return failed(ErrInternal)
	}
	return end{status: store.PreviewDone, covered: res.CoveredShare, result: b}
}

func (r *Runner) judgeAll(ctx context.Context, tenant uuid.UUID, job store.PreviewJob, cat store.CatalogVersionRow) (*Result, error) {
	// The catalogue tables are mapped files and this goroutine is the only one that reads them. Should a writer shorten one against
	// the rule of the tree, the fault is a panic that Run ends as `internal`, not a SIGBUS that ends the worker with every job in it.
	defer mmapfile.PanicOnFault()()
	rd := r.cfg.Reader
	acc, err := rd.Access(ctx, tenant)
	if err != nil {
		return nil, err
	}
	// A retention that no longer covers the window is the change 9.1 calls `cancelled`.
	if acc.RawDays < job.WindowDays {
		return nil, errCancelled
	}
	to := acc.Now
	from := to.Add(-time.Duration(job.WindowDays) * 24 * time.Hour)

	// Step 3: the profile as stored and with the target mode, read in one snapshot with the filters of every profile of the tenant,
	// whose tables the evaluator needs open (a pair's other profile may have a filter that decides before this one does).
	pd, maps, wires, found, err := r.profiles.Profile(ctx, tenant, job.ProfileID, true)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errCancelled
	}
	target := pd.WithFilter(job.FilterID, enabledOf(job.ToMode), modeOf(job.ToMode))
	tw, err := target.FilterWires(maps)
	if err != nil {
		return nil, err
	}
	wires = append(wires, tw...)
	before, err := openProfile(pd, maps)
	if err != nil {
		return nil, err
	}
	after, err := openProfile(target, maps)
	if err != nil {
		return nil, err
	}
	set, release, err := r.cfg.Catalog.Open(ctx, cat, wires)
	if err != nil {
		return nil, err
	}
	// The mappings end when this function returns, on every path, a panic included, and so after the last Decide. Nothing that
	// outlives it points into a table: a table hands out numbers only (TestATableHandsOutNoReferenceIntoItsBytes), and a Result
	// holds the log's names and closed words.
	defer release()

	pol := policy.Env{Cat: set.Cat, Locs: allHealthy{}, Self: selfAddrs(), NeverProxied: neverProxied(set)}
	locs := allLocations()
	now := to.Unix()
	others := map[uuid.UUID]*blob.Profile{}
	stacks := map[[2]uuid.UUID]*pairStacks{}
	slot := func(id uuid.UUID, variant *blob.Profile) (*blob.Profile, error) {
		switch {
		case id == uuid.Nil:
			return nil, nil
		case id == job.ProfileID:
			return variant, nil
		}
		if p, ok := others[id]; ok {
			return p, nil
		}
		p, err := r.other(ctx, tenant, id)
		if err != nil {
			return nil, err
		}
		others[id] = p
		return p, nil
	}
	stackOf := func(p1, p2 uuid.UUID) (*pairStacks, error) {
		k := [2]uuid.UUID{p1, p2}
		if s, ok := stacks[k]; ok {
			return s, nil
		}
		var s pairStacks
		for i, variant := range []*blob.Profile{before, after} {
			a, err := slot(p1, variant)
			if err != nil {
				return nil, err
			}
			b, err := slot(p2, variant)
			if err != nil {
				return nil, err
			}
			st := policy.NewStack(a, b, locs)
			if i == 0 {
				s.before = st
			} else {
				s.after = st
			}
		}
		stacks[k] = &s
		return &s, nil
	}

	res := &Result{FromMode: job.FromMode, ToMode: job.ToMode, From: from.Unix(), To: to.Unix(), CatalogVersion: cat.Version,
		Reasons: []string{}, Items: []Item{}, Series: []Point{}}
	itemBytes := 0
	known := map[nameKey]*nameState{}
	// Steps 2 and 4: the groups arrive most asked first and are judged as they come, so the worker holds one block and the result.
	emit := func(x analytics.PreviewName) error {
		qn, ok := parseNorm(x.Name)
		if !ok {
			return nil
		}
		chain := []names.Name{qn}
		for _, c := range x.CNAMEChain {
			if n, ok := parseNorm(c); ok {
				chain = append(chain, n)
			}
		}
		st, err := stackOf(x.ProfileID, x.Profile2ID)
		if err != nil {
			return err
		}
		g := &groupAnswer{chain: chain, country: country(x.AnswerCountry)}
		pol.Geo = g
		in := policy.Input{Name: qn, QType: x.QType, Now: now, Protocol: policy.ProtoUDP, SrcCountry: country(x.SourceCountry)}
		a := outcomeOf(policy.Decide(ctx, &in, st.before, &pol, g))
		b := outcomeOf(policy.Decide(ctx, &in, st.after, &pol, g))
		// A name is counted once however many pairs of profiles asked it: the log groups by pair (and by source country), but the
		// person reads names, and the same name twice in the list would be two rows nobody can tell apart.
		k := nameKey{x.Name, x.QType}
		ns := known[k]
		if ns == nil {
			ns = &nameState{item: -1}
			known[k] = ns
			res.Names++
		}
		res.Queries += x.Queries
		if a.decided && b.decided && !ns.decided {
			ns.decided = true
			res.DecidedByRule++
		}
		if !differs(a, b) {
			return nil
		}
		res.ChangedQueries += x.Queries
		if ns.changed {
			// Another pair changed the same name: its queries join the row, and a row whose pairs do not agree on what each run did is
			// approximate, since it shows the answer of the busiest pair.
			if ns.item >= 0 {
				it := &res.Items[ns.item]
				it.Queries += x.Queries
				if it.Before != a || it.After != b {
					it.Approximate = true
				}
			}
			return nil
		}
		ns.changed = true
		res.Changed++
		if len(res.Items) >= MaxItems || itemBytes >= MaxItemBytes {
			res.ItemsTruncated = true
			return nil
		}
		it := Item{Name: x.Name, QType: x.QType, Queries: x.Queries, Before: a, After: b, Approximate: a.approx || b.approx}
		raw, err := json.Marshal(it)
		if err != nil {
			return err
		}
		itemBytes += len(raw) + 1
		ns.item = len(res.Items)
		res.Items = append(res.Items, it)
		return nil
	}
	// The country of each client is asked for when any profile of the tenant has a source rule: the evaluator runs a pair as one stack,
	// so a source rule of the pair's other profile matches nothing without it, in both runs alike, and the preview would report a change
	// that the rule keeps from happening.
	withSource := pd.SourceGeo()
	if !withSource {
		if withSource, err = r.profiles.AnySourceRule(ctx, tenant); err != nil {
			return nil, err
		}
	}
	if res.Truncated, err = rd.Names(ctx, tenant, acc, job.ProfileID, from, to, withSource, emit); err != nil {
		return nil, err
	}
	if res.Queries > 0 {
		res.Share = float64(res.ChangedQueries) / float64(res.Queries)
	}

	// Step 5: the series of the kept names, and the coverage of the log the groups came from.
	if len(res.Items) > 0 {
		kept := make([]string, 0, len(res.Items))
		seen := map[string]bool{}
		for _, it := range res.Items {
			if !seen[it.Name] {
				seen[it.Name] = true
				kept = append(kept, it.Name)
			}
		}
		pts, err := rd.Series(ctx, tenant, acc, job.ProfileID, kept, from, to)
		if err != nil {
			return nil, err
		}
		for _, p := range pts {
			res.Series = append(res.Series, Point{T: p.T.Unix(), Queries: p.Queries})
		}
	}
	cov, err := rd.Coverage(ctx, tenant, acc, job.ProfileID, from, to)
	if err != nil {
		return nil, err
	}
	// numeric(5,4) holds four decimals, and the share is at most 1 (6.5).
	res.CoveredShare = math.Round(math.Min(math.Max(cov.Share, 0), 1)*1e4) / 1e4
	if cov.Reasons != nil {
		res.Reasons = cov.Reasons
	}
	return res, nil
}

// other compiles another profile of a pair as stored, in a read of its own: a pair's other profile is known only when a group names
// it. A profile that is gone (a deleted one still has rows in the log) is an empty slot.
func (r *Runner) other(ctx context.Context, tenant, id uuid.UUID) (*blob.Profile, error) {
	pd, maps, _, found, err := r.profiles.Profile(ctx, tenant, id, false)
	if err != nil || !found {
		return nil, err
	}
	return openProfile(pd, maps)
}

// openProfile builds a profile with the compiler's own function and opens the blob the evaluator reads.
func openProfile(pd *compiler.ProfileData, maps *store.CompilerMaps) (*blob.Profile, error) {
	p, err := compiler.CompileProfile(pd, maps)
	if err != nil {
		return nil, err
	}
	return blob.Open(p.Bytes)
}

// The target of the job in the terms of a profile_filters row: `off` switches the filter off, `on` switches on a filter that has one
// mode, and any other value is a mode name.
func enabledOf(to string) bool { return to != "off" }
func modeOf(to string) string {
	if to == "off" || to == "on" {
		return ""
	}
	return to
}

// modeWire is the wire id of the mode a row names; a filter with one mode names none.
func modeWire(modes map[string]uint16, mode string) (uint16, bool) {
	if mode != "" {
		w, ok := modes[mode]
		return w, ok
	}
	if len(modes) != 1 {
		return 0, false
	}
	for _, w := range modes {
		return w, true
	}
	return 0, false
}

// country reads a country the log keeps (two upper case letters) as the evaluator's code; anything else is unknown.
func country(s string) [2]byte {
	if len(s) != 2 {
		return [2]byte{}
	}
	return [2]byte{s[0], s[1]}
}
