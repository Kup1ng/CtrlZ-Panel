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
	Names          uint64   `json:"names"`           // groups judged
	Queries        uint64   `json:"queries"`         // their queries
	Changed        uint64   `json:"changed"`         // groups whose answer changed
	ChangedQueries uint64   `json:"changed_queries"` // their queries
	Share          float64  `json:"share"`           // ChangedQueries over Queries
	DecidedByRule  uint64   `json:"decided_by_rule"` // groups a rule, geo or a service decided in both runs
	ItemsTruncated bool     `json:"items_truncated"` // more changed names than the list holds
	CoveredShare   float64  `json:"covered_share"`
	Reasons        []string `json:"reasons"`
	Items          []Item   `json:"items"`
	Series         []Point  `json:"series"`
}

// Item is one changed name: the group of a name, its type, with what each run decided.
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
	set, err := r.cfg.Catalog.Open(ctx, cat, wires)
	if err != nil {
		return nil, err
	}

	pol := policy.Env{Cat: set.Cat, Locs: allHealthy{}, Self: self, NeverProxied: neverProxied(set)}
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
			st := policy.NewStack(a, b, allLocations)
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
		res.Names++
		res.Queries += x.Queries
		if a.decided && b.decided {
			res.DecidedByRule++
		}
		if !differs(a, b) {
			return nil
		}
		res.Changed++
		res.ChangedQueries += x.Queries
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
		res.Items = append(res.Items, it)
		return nil
	}
	if res.Truncated, err = rd.Names(ctx, tenant, acc, job.ProfileID, from, to, pd.SourceGeo(), emit); err != nil {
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
