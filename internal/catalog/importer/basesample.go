package importer

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
)

// The sample of a held later base (p6-catalog 8.1, 6.3): for every file that differs from the accepted base's, the rows added and the rows removed, the
// rewrites first, cut to fileSampleBytes. A person reads it before accepting, so the files where a redirect or a loss of protection would hide
// (rewrites.json, protected.txt, the denylists) must be in it, not only the service slugs.
const (
	fileSampleBytes = 4 << 10
	// sampleLineBytes keeps one long row from using the whole budget of its file.
	sampleLineBytes = 200
	// sampleBudget is what the whole sample may take of the 64 KiB the column allows (3.2 item 2); a sample over it keeps the counts and drops the rows.
	sampleBudget = 56 << 10
)

// fileSample is one file of the held base's sample. Added and Removed are the rows, cut by bytes; the counts are always the full ones.
type fileSample struct {
	File         string   `json:"file"`
	AddedCount   int      `json:"added_count"`
	RemovedCount int      `json:"removed_count"`
	Added        []string `json:"added,omitempty"`
	Removed      []string `json:"removed,omitempty"`
	Truncated    bool     `json:"truncated,omitempty"`
}

// baseFileSamples compares the files of the two bases and returns one entry for each file that differs, rewrites.json first and the rest by name. The
// rows of a rewrite are `kind name -> target`, so a target that changed shows as one row removed and one added; services.json is compared by service, since
// the slug lists already say which were added and removed and what is left is the services that changed.
func baseFileSamples(old, next *base.Base) []fileSample {
	var names []string
	seen := map[string]bool{}
	for _, f := range []base.Files{old.Files, next.Files} {
		for n := range f {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		ra, rb := a == base.FileRewrites, b == base.FileRewrites
		switch {
		case ra && !rb:
			return -1
		case rb && !ra:
			return 1
		}
		return strings.Compare(a, b)
	})
	var out []fileSample
	for _, n := range names {
		if bytes.Equal(old.Files[n], next.Files[n]) {
			continue
		}
		var added, removed []string
		switch n {
		case base.FileRewrites:
			added, removed = rowDiff(rewriteRows(old), rewriteRows(next))
		case base.FileServices:
			added, removed = changedServices(old, next)
		default:
			added, removed = rowDiff(textRows(old.Files[n]), textRows(next.Files[n]))
		}
		out = append(out, cutFileSample(n, added, removed))
	}
	return out
}

func rewriteRows(b *base.Base) []string {
	rows := make([]string, 0, len(b.Rewrites))
	for _, r := range b.Rewrites {
		rows = append(rows, string(r.Kind)+" "+r.Name+" -> "+r.Target)
	}
	return rows
}

// textRows are the rows of a list file: trimmed, with no empty line and no comment line.
func textRows(data []byte) []string {
	var rows []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		rows = append(rows, l)
	}
	return rows
}

// rowDiff returns the rows next has and old lacks, and the other way, each sorted and without duplicates.
func rowDiff(old, next []string) (added, removed []string) {
	o, n := make(map[string]struct{}, len(old)), make(map[string]struct{}, len(next))
	for _, r := range old {
		o[r] = struct{}{}
	}
	for _, r := range next {
		n[r] = struct{}{}
	}
	for r := range n {
		if _, ok := o[r]; !ok {
			added = append(added, r)
		}
	}
	for r := range o {
		if _, ok := n[r]; !ok {
			removed = append(removed, r)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

// changedServices lists, for services.json, the services that exist in both bases with other content (the slug rows of added and removed ones are in the
// sample already). A change shows as `slug: domains, aliases, ...`, the fields that differ, so the person sees that a service gained a domain without
// reading the file.
func changedServices(old, next *base.Base) (added, removed []string) {
	was := make(map[string]base.Service, len(old.Services))
	for _, s := range old.Services {
		was[s.Slug] = s
	}
	for _, s := range next.Services {
		w, ok := was[s.Slug]
		if !ok {
			continue
		}
		if f := differingFields(w, s); len(f) > 0 {
			added = append(added, s.Slug+": "+strings.Join(f, ", "))
		}
	}
	slices.Sort(added)
	return added, nil
}

// differingFields names the JSON fields whose value differs between two services.
func differingFields(a, b base.Service) []string {
	ma, mb := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	_ = json.Unmarshal(ja, &ma)
	_ = json.Unmarshal(jb, &mb)
	var out []string
	for k, v := range mb {
		if !bytes.Equal(ma[k], v) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// cutFileSample keeps the first rows of both lists, taken one from each in turn so a file that only adds still shows what it removes, until the encoded
// size passes fileSampleBytes; it is then marked truncated.
func cutFileSample(name string, added, removed []string) fileSample {
	fs := fileSample{File: name, AddedCount: len(added), RemovedCount: len(removed)}
	used, ai, ri := 0, 0, 0
	for ai < len(added) || ri < len(removed) {
		for _, side := range []int{0, 1} {
			var row string
			switch {
			case side == 0 && ai < len(added):
				row = cutRow(added[ai])
			case side == 1 && ri < len(removed):
				row = cutRow(removed[ri])
			default:
				continue
			}
			enc, _ := json.Marshal(row)
			if used+len(enc)+1 > fileSampleBytes {
				fs.Truncated = true
				return fs
			}
			used += len(enc) + 1
			if side == 0 {
				fs.Added = append(fs.Added, row)
				ai++
			} else {
				fs.Removed = append(fs.Removed, row)
				ri++
			}
		}
	}
	return fs
}

func cutRow(s string) string {
	s = strings.ReplaceAll(s, "\x00", "") // jsonb refuses NUL (3.2)
	if len(s) <= sampleLineBytes {
		return s
	}
	// Cut on a rune boundary: a half rune is not valid UTF-8, which the jsonb column refuses.
	return strings.ToValidUTF8(strings.ReplaceAll(s[:sampleLineBytes], "\x00", ""), "") + "..."
}

// fitSample drops the rows of the file samples when the encoded sample would pass the budget, so a cap never fails a run (6.3); the counts stay.
func fitSample(smp map[string]any, files []fileSample) []byte {
	smp["files"] = files
	b, _ := json.Marshal(smp)
	if len(b) <= sampleBudget {
		return b
	}
	for i := range files {
		files[i].Added, files[i].Removed, files[i].Truncated = nil, nil, true
	}
	b, _ = json.Marshal(smp)
	return b
}
