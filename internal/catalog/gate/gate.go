// Package gate is the service gate of p6-catalog.md 8.7: the lines S1 to S11 over a base, the version built from it and the names
// of the Control D file, composed into one report. `ctrlz catalog gate` runs it offline and `scripts/service-gate` calls that, so
// a base that fails a line never leaves the workspace.
//
// The lines themselves are the functions of internal/catalog/check; this package decides what each one reads and prints the
// result. It reads no clock and no file: the command passes in what it opened.
package gate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// Input is what the gate judges.
type Input struct {
	Base *base.Base
	// Previous is the base the new one replaces, when there is one: its slugs and wire ids are the history S1 holds the new base to.
	Previous *base.Base
	// History is the history of a panel, added to the previous base's.
	History []check.HistoryEntry
	// Names are the names of the Control D file by category (S6).
	Names map[string][]string
	// BrandNames are the names of iran-brands.json (S4 offline).
	BrandNames []string
	// Logos are the logo slugs the manifest has (S10); nil leaves S10 out.
	Logos map[string]bool
	// Sample and Foreign are the held-out sites and the foreign names of 9.1 item 7 (S9); an empty Sample leaves S9 out.
	Sample, Foreign []string
	// Before is the share of the sample the previous list covered (S9), negative when there is none.
	Before float64
	// Registry and Status give S8; without Status S8 is left out, since a base alone has no accepted revisions.
	Registry *source.Registry
	Status   map[string]check.ModeStatus
	// Built is a version the panel built, whose own lines the report carries; nil judges the base alone.
	Built *build.Output
	Now   time.Time
	Lab   bool
}

// Report is the result of the gate.
type Report struct {
	Lines    []check.Result
	Coverage check.Coverage
	// Share is the part of the held-out sample the built list covers, -1 when S9 did not run.
	Share float64
	// Skipped names the lines that had nothing to read and were left out; --require-all turns each into a failure.
	Skipped []string
	// LeftOut names the lines this run cannot compute at all: S8 needs the accepted revisions of a panel, and 8.7 says it is left
	// out offline. They are not skipped, so --require-all does not fail on them.
	LeftOut []string
	Counts  struct{ Services, NeverProxied, Protected, Denylist int }
}

// Failed reports whether any line failed: the command exits non-zero on it (8.7).
func (r Report) Failed() bool {
	for _, l := range r.Lines {
		if l.Failed() {
			return true
		}
	}
	return false
}

func norm(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// brandSlugs maps the names of iran-brands.json to services: the slug of the service whose slug or alias is the name. A name no
// service answers to stays as it is, so S4 names it.
func brandSlugs(services []check.Service, brands []string) []string {
	by := map[string]string{}
	for _, s := range services {
		by[norm(s.Slug)] = s.Slug
		for _, a := range s.Aliases {
			if _, ok := by[norm(a)]; !ok {
				by[norm(a)] = s.Slug
			}
		}
	}
	out := make([]string, 0, len(brands))
	for _, b := range brands {
		if s, ok := by[norm(b)]; ok {
			out = append(out, s)
		} else {
			out = append(out, b)
		}
	}
	return out
}

// Run applies the lines.
func Run(in Input) Report {
	hist := append([]check.HistoryEntry(nil), in.History...)
	if in.Previous != nil {
		for _, s := range in.Previous.Services {
			hist = append(hist, check.HistoryEntry{Slug: s.Slug, WireID: s.WireID})
		}
	}
	var services []check.Service
	for _, s := range in.Base.Services {
		services = append(services, s.Check())
	}
	// A sentinel that names a filter the registry lacks would drop that filter's entries for the host with an alert (6.4 item 1),
	// so the registry's ids are what Judge checks the names against.
	var filters []string
	if in.Registry != nil {
		seen := map[string]bool{}
		for _, m := range in.Registry.Modes() {
			if f := m.Key.Filter(); !seen[f] {
				seen[f] = true
				filters = append(filters, f)
			}
		}
	}
	j := base.Judge(base.JudgeInput{
		Base: in.Base, History: hist, Now: in.Now, Lab: in.Lab, Brands: brandSlugs(services, in.BrandNames), Filters: filters,
	})
	rep := Report{Lines: append([]check.Result(nil), j.Lines...), Share: -1}

	// The built version: the panel's own, or the one the base gives alone (its services with their own domains and its rows).
	rows := j.Rows
	if in.Built != nil {
		rows = in.Built.Rows
		for _, l := range in.Built.Report.Lines {
			l.ID = "built/" + l.ID
			rep.Lines = append(rep.Lines, l)
		}
	}
	nr := check.NewNoRedirect(rows)

	s6, cov := check.S6(services, in.Names)
	rep.Lines = append(rep.Lines, s6)
	rep.Coverage = cov
	if in.Registry != nil && in.Status != nil {
		rep.Lines = append(rep.Lines, check.S8(in.Registry, in.Status))
	} else {
		rep.LeftOut = append(rep.LeftOut, "S8")
	}
	if len(in.Sample) > 0 {
		before := in.Before
		if before < 0 && in.Previous != nil {
			// S9 holds the new list to the share the list it replaces covered (8.7); the previous base is judged as it was built.
			pj := base.Judge(base.JudgeInput{Base: in.Previous, Now: in.Now, Lab: true})
			pnr := check.NewNoRedirect(pj.Rows)
			covered := 0
			for _, n := range in.Sample {
				if pnr.Covers(n) {
					covered++
				}
			}
			before = float64(covered) / float64(len(in.Sample))
		}
		s9, share := check.S9(check.S9Input{Sample: in.Sample, NoRedirect: nr, Before: before, Foreign: check.NewSet(in.Foreign...), Rows: rows})
		rep.Lines = append(rep.Lines, s9)
		rep.Share = share
	} else {
		rep.Skipped = append(rep.Skipped, "S9")
	}
	if in.Logos != nil {
		rep.Lines = append(rep.Lines, check.S10(services, in.Logos))
	} else {
		rep.Skipped = append(rep.Skipped, "S10")
	}
	sort.SliceStable(rep.Lines, func(a, b int) bool { return rep.Lines[a].ID < rep.Lines[b].ID })

	p, _ := base.CanonicalSet(in.Base.Protected)
	d, _ := base.CanonicalSet(in.Base.Denylist)
	rep.Counts.Services, rep.Counts.NeverProxied, rep.Counts.Protected, rep.Counts.Denylist = len(services), len(rows), p.Len(), d.Len()
	return rep
}

// Text prints the report for a person: one line per check with its samples, then the coverage with the names that are missing
// (8.7: the report, with the missing names, stays in the workspace).
func (r Report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "service gate: %d services, %d never-proxied, %d protected, %d denylist\n", r.Counts.Services, r.Counts.NeverProxied, r.Counts.Protected, r.Counts.Denylist)
	for _, l := range r.Lines {
		status := "ok"
		if l.Failed() {
			status = "FAIL"
		}
		req := ""
		if l.Required {
			req = " (R)"
		}
		fmt.Fprintf(&b, "%-8s %-4s%s", l.ID, status, req)
		if l.Total > 0 {
			fmt.Fprintf(&b, " %d violations", l.Total)
		}
		if len(l.Info) > 0 {
			keys := make([]string, 0, len(l.Info))
			for k := range l.Info {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, " %s=%d", k, l.Info[k])
			}
		}
		b.WriteByte('\n')
		for _, s := range l.Samples {
			fmt.Fprintf(&b, "    %s\n", s)
		}
		if l.Total > len(l.Samples) {
			fmt.Fprintf(&b, "    ... and %d more\n", l.Total-len(l.Samples))
		}
	}
	for _, s := range r.Skipped {
		fmt.Fprintf(&b, "%-8s skipped (nothing to read)\n", s)
	}
	for _, s := range r.LeftOut {
		fmt.Fprintf(&b, "%-8s left out offline (it reads the accepted revisions of a panel)\n", s)
	}
	if r.Share >= 0 {
		fmt.Fprintf(&b, "held-out sample covered: %.1f%%\n", r.Share*100)
	}
	cats := make([]string, 0, len(r.Coverage.PerCategory))
	for c := range r.Coverage.PerCategory {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	if len(cats) > 0 {
		b.WriteString("coverage of the Control D names\n")
	}
	for _, c := range cats {
		cc := r.Coverage.PerCategory[c]
		fmt.Fprintf(&b, "  %-12s %d of %d\n", c, cc.Matched, cc.Total)
		if len(cc.Missing) > 0 {
			fmt.Fprintf(&b, "    missing: %s\n", strings.Join(cc.Missing, ", "))
		}
	}
	if len(r.Coverage.Iranian) > 0 {
		fmt.Fprintf(&b, "Iranian services (%d): %s\n", len(r.Coverage.Iranian), strings.Join(r.Coverage.Iranian, ", "))
	}
	if r.Failed() {
		b.WriteString("RESULT: FAILED\n")
	} else {
		b.WriteString("RESULT: ok\n")
	}
	return b.String()
}
