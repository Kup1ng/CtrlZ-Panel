package rules

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// VersionWindow is how many of the newest versions the owed restore is looked for in (6.5).
const VersionWindow = 200

// revisionWindow bounds the revisions of one source a restore looks through.
const revisionWindow = 50

// TriggerRestore is catalog_versions.trigger of a version a restore built.
const TriggerRestore = "restore"

// PersonOnly says a restore never puts the source back by itself (6.5, last row): the base and the two import sources can take never-proxied names
// with them, so only a person decides, one source at a time.
func PersonOnly(id string) bool {
	return id == "base" || id == "bootmortis" || id == "geosite/category-ir"
}

// Reader is what PairReturns reads. The worker's and the admin API's transactions both satisfy it.
type Reader interface {
	CatalogSourceGet(id string) (store.CatalogSource, bool, error)
	CatalogRevisionsOf(sourceID string, limit int) ([]store.CatalogRevision, error)
}

// Return is one source a restore of a pair of versions puts back.
type Return struct {
	Source string
	Good   store.CatalogRevision  // the revision the good version used
	Bad    *store.CatalogRevision // the accepted revision it replaces, nil when none is accepted
}

// PairReturns lists the sources that go back when the version of the inputs `good` replaces the one of the inputs `bad`, judged on the rows: a
// source that differs between the two, is not a person's to decide, is switched on, and whose revision of the good version is still there and not
// rejected. The worker also needs the revision's files and drops a source that has lost them; the API cannot see the files.
func PairReturns(tx Reader, good, bad []byte) ([]Return, error) {
	gd, bd := sourcesOf(good), sourcesOf(bad)
	ids := make([]string, 0, len(bd))
	for id := range bd {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var out []Return
	for _, id := range ids {
		if PersonOnly(id) || gd[id] == "" || gd[id] == bd[id] {
			continue
		}
		want, err := hex.DecodeString(gd[id])
		if err != nil {
			continue
		}
		// A source that is off stays as it is (6.5).
		row, found, err := tx.CatalogSourceGet(id)
		if err != nil {
			return nil, err
		}
		if !found || !row.Enabled {
			continue
		}
		revs, err := tx.CatalogRevisionsOf(id, revisionWindow)
		if err != nil {
			return nil, err
		}
		var target, accepted *store.CatalogRevision
		for i := range revs {
			if bytes.Equal(revs[i].SHA256, want) {
				target = &revs[i]
			}
			if revs[i].State == "accepted" {
				accepted = &revs[i]
			}
		}
		if target == nil || target.State == "rejected" {
			continue
		}
		out = append(out, Return{Source: id, Good: *target, Bad: accepted})
	}
	return out, nil
}

// sourcesOf is the `sources` member of catalog_versions.inputs: the revision (hex SHA-256) each source had in that build.
func sourcesOf(inputs []byte) map[string]string {
	var d struct {
		Sources map[string]string `json:"sources"`
	}
	_ = json.Unmarshal(inputs, &d)
	return d.Sources
}

// CrashRetryOwed says the failed version crashed for the first time: its inputs are built once more with the same trigger (6.4).
func CrashRetryOwed(v store.CatalogVersion) bool {
	var r struct {
		Crashed bool `json:"crashed"`
		Crashes int  `json:"crashes"`
	}
	return json.Unmarshal(v.Report, &r) == nil && r.Crashed && r.Crashes == 1
}

// Swapped is 6.5's test of a restore that is owed, from the version rows newest first: the released version with the greatest number is `failed`,
// its trigger is not `restore`, and no version of trigger `restore` has a greater number. It answers that bad version, or nil. A restore that
// crashed once and was never released does not count as one, because it is built again by the same step, so the caller fills the Report of the
// rows Retriable names; every other report may be left out.
func Swapped(newestFirst []store.CatalogVersion) *store.CatalogVersion {
	var bad *store.CatalogVersion
	for i := range newestFirst {
		if newestFirst[i].ReleasedAt != nil {
			bad = &newestFirst[i]
			break
		}
	}
	if bad == nil || bad.State != "failed" || bad.Trigger == TriggerRestore {
		return nil
	}
	for _, v := range newestFirst {
		if v.Trigger == TriggerRestore && v.Version > bad.Version && !(Retriable(v) && CrashRetryOwed(v)) {
			return nil
		}
	}
	return bad
}

// Retriable says Swapped needs this row's report: a restore that ended failed and was never released.
func Retriable(v store.CatalogVersion) bool {
	return v.Trigger == TriggerRestore && v.State == "failed" && v.ReleasedAt == nil
}
