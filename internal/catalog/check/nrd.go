package check

import (
	"fmt"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
)

// New Domains (p6-catalog.md 7). The source is four files of one project, and the checks that join them live here because
// they need the parsed keys of all four at once.

// NRDFile is one parsed file of the source: its header stamps and the sorted, unique 8-byte keys of its names under the key
// the comparison uses.
type NRDFile struct {
	Name   string
	Stamps parse.Stamps
	Keys   []uint64
}

// NRDVersionSpread is how far apart the Version of the four files may be. The project builds them one after another, minutes
// apart (06:43 to 06:48 on 2026-12-24). Two hours is far above what one build takes and far under half the day between two
// builds, so a file left over from another build never passes.
const NRDVersionSpread = 2 * time.Hour

// OneGeneration reports whether files with these versions can be of one build: the earliest and the latest are at most
// NRDVersionSpread apart. It is measured over all of them and not each against the first, which would let two of them be twice
// the bound apart.
func OneGeneration(versions []time.Time) bool {
	var first, last time.Time
	for i, v := range versions {
		if i == 0 || v.Before(first) {
			first = v
		}
		if i == 0 || v.After(last) {
			last = v
		}
	}
	return last.Sub(first) <= NRDVersionSpread
}

// NRD item 2: the four files are of one generation (OneGeneration), none is older than the accepted file of its place, and no name
// is in two of them. The keys must be sorted and unique, which the caller's build of them guarantees; a file that is not is
// an error of the caller and is reported as such rather than trusted. accepted holds the stamps of the accepted revision per
// file, in the same order, or the zero value. Any violation keeps the whole source on its accepted revision.
func NRD(files []NRDFile, accepted []parse.Stamps, now time.Time) error {
	if len(files) != 4 {
		return fmt.Errorf("check: New Domains has 4 files, got %d", len(files))
	}
	for i := range files {
		k := files[i].Keys
		for j := 1; j < len(k); j++ {
			if k[j-1] >= k[j] {
				return fmt.Errorf("check: keys of %s are not sorted and unique", files[i].Name)
			}
		}
	}
	var versions []time.Time
	for i, f := range files {
		if f.Stamps.Version.IsZero() {
			return fmt.Errorf("check: %s has no Version", f.Name)
		}
		versions = append(versions, f.Stamps.Version)
		var acc parse.Stamps
		if i < len(accepted) {
			acc = accepted[i]
		}
		if err := parse.CheckStamps(now, f.Stamps, acc); err != nil {
			return fmt.Errorf("check: %s: %w", f.Name, err)
		}
	}
	if !OneGeneration(versions) {
		return fmt.Errorf("check: the files are not of one build: their Versions are more than %s apart", NRDVersionSpread)
	}
	for i := 0; i < len(files); i++ {
		for j := i + 1; j < len(files); j++ {
			if n := intersects(files[i].Keys, files[j].Keys); n > 0 {
				return fmt.Errorf("check: %d names are in both %s and %s", n, files[i].Name, files[j].Name)
			}
		}
	}
	return nil
}

// intersects counts the keys two sorted lists share, in one pass.
func intersects(a, b []uint64) int {
	n := 0
	for i, j := 0, 0; i < len(a) && j < len(b); {
		switch {
		case a[i] < b[j]:
			i++
		case a[i] > b[j]:
			j++
		default:
			n++
			i++
			j++
		}
	}
	return n
}

// The modes of New Domains.
const (
	ModeLastWeek  = "last_week"
	ModeLastMonth = "last_month"
)

// Retention is how long a mode keeps a list that no new revision replaced (7 item 4): a name in an older list is no longer
// new. Last Week is emptied 14 days after its Last modified, Last Month after 35.
func Retention(mode string) time.Duration {
	switch mode {
	case ModeLastWeek:
		return 14 * 24 * time.Hour
	case ModeLastMonth:
		return 35 * 24 * time.Hour
	}
	return 0
}

// NRDExpired reports whether a mode must be emptied: its accepted list is older than its retention.
func NRDExpired(mode string, lastModified, now time.Time) bool {
	r := Retention(mode)
	return r > 0 && now.Sub(lastModified) > r
}

// NRDStale reports whether the alert of 6.6 is due: no new revision within maxAge (72 hours for this source).
func NRDStale(lastModified, now time.Time, maxAge time.Duration) bool {
	return now.Sub(lastModified) > maxAge
}

// NRDModeCounts returns the entries of Last Week (the first file) and Last Month (the union of the four, which are disjoint
// once NRD passes, so the sum).
func NRDModeCounts(files []NRDFile) (week, month int) {
	for i, f := range files {
		if i == 0 {
			week = len(f.Keys)
		}
		month += len(f.Keys)
	}
	return week, month
}

// DropIR reports whether a name of New Domains is dropped for being under .ir or .ایران (T-538, item 5). The build counts
// these and reports the count.
func DropIR(name string) bool { return UnderIR(name) }
