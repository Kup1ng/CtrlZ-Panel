// Package build is the build of a catalogue version (p6-catalog.md 6.4, 8.2, 9.1, 9.2): from the accepted revisions of the
// sources, the base and the admin's overrides to the tables a node reads, the rows the database holds and the report of the
// version.
//
// The package is pure over what it is given. It opens no connection and reads no clock: the revisions come through the
// Revisions interface, the files go out through TableStore, and `now` is the database clock the caller read. That is what lets
// the same function run on the panel, in `ctrlz catalog gate` over a fixture and in a test, and gives the same bytes for the
// same inputs and key (the vectors of 17.4 compare them).
package build

import (
	"context"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// Revisions gives the build the accepted revisions of the sources (6.1). The importer implements it over the revision rows and
// the raw files of 3.3; MemRevisions implements it over memory.
type Revisions interface {
	// Files opens the gzip files of the accepted revision of a source in registry order. found is false when the source has none
	// or is turned off, which the build treats as "this source gives nothing" (5.5). A cut (`geosite/x`) answers with the files
	// of the export its revision belongs to. The caller closes the files.
	Files(ctx context.Context, id string) (files []io.ReadCloser, found bool, err error)
	// LastModified is the upstream date of the accepted revision, zero when there is none. New Domains is emptied by it (7 item 4).
	LastModified(id string) time.Time
}

// TableWriter receives one CZGT file. The importer's implementation writes a temporary file and, on Commit, syncs it and renames
// it to its hash (3.3), so no reader sees half of one.
type TableWriter interface {
	io.Writer
	// Commit ends the file and returns its SHA-256 (32 bytes, a slice because of the by-value lint) and size.
	Commit() (hash []byte, size int64, err error)
	// Abort drops the file. It is safe after Commit.
	Abort()
}

// TableStore keeps the tables of a version by hash.
type TableStore interface {
	Create() (TableWriter, error)
	// Open returns the bytes of a committed table. The importer may map the file read-only instead of reading it, which is why
	// the category merge and the probe of 6.4 item 4 take their input from here and not from memory the build holds.
	Open(hash []byte) ([]byte, error)
}

// Overrides are the admin's overrides as the build applies them (3.2 item 8, 15.1). Each is a row of `catalog_overrides`
// already checked by its route, so the build applies and does not judge them, except that a name must be canonical to reach a set.
type Overrides struct {
	// Services are the services the admin added (origin admin), with their domains (origin admin).
	Services []check.Service
	// DomainAdd and DomainRemove are per slug, for a service of the base.
	DomainAdd    map[string][]check.Domain
	DomainRemove map[string][]string

	NoRedirectAdd    []check.Row
	NoRedirectRemove []string
	ProtectedAdd     []string
	ProtectedRemove  []string
	DenylistAdd      []string
	DenylistRemove   []string
}

// ImportRow is one import row of a service (8.2): a rule of its geosite lists after items 3 and 4.
type ImportRow struct {
	Kind    check.DomainKind
	Pattern string
}

func (r ImportRow) line() string { return string(r.Kind) + " " + r.Pattern }

// Drops counts what a rule left out, with at most check.MaxSamples names for the report (6.4: at most 20 names per rule).
type Drops struct {
	Count int      `json:"count"`
	Names []string `json:"names,omitempty"`
}

func (d *Drops) add(name string, sampleLimit int) {
	d.Count++
	if len(d.Names) < sampleLimit {
		d.Names = append(d.Names, name)
	}
}

// DropMap is a set of Drops by rule name.
type DropMap map[string]*Drops

func (m DropMap) add(rule, name string, sampleLimit int) {
	d := m[rule]
	if d == nil {
		d = &Drops{}
		m[rule] = d
	}
	d.add(name, sampleLimit)
}

// Total returns the count of one rule.
func (m DropMap) Total(rule string) int {
	if d := m[rule]; d != nil {
		return d.Count
	}
	return 0
}

// suffixes calls f with the name and each of its parents, longest first, until f returns true. A name is canonical here.
func suffixes(name string, f func(string) bool) bool {
	for name != "" {
		if f(name) {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
	return false
}

// matchesHost reports whether a list entry would match the host: a suffix entry at or above it, an exact entry equal to it.
func matchesHost(pattern string, exact bool, host string) bool {
	if exact {
		return pattern == host
	}
	return check.Under(host, pattern)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ModeFiles says which files of a source feed a mode: a source of one file feeds every mode with it; New Domains feeds Last Week
// with its first file (nrd7.txt) and every other mode with all four (7 item 1).
func ModeFiles(src source.Source, mode string, n int) []int {
	if len(src.URLs) <= 1 || mode != "last_week" {
		idx := make([]int, n)
		for i := range idx {
			idx[i] = i
		}
		return idx
	}
	return []int{0}
}
